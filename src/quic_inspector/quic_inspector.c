#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <netinet/in.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#include <ctype.h>
#include <nghttp3/nghttp3.h>
#include <netinet/in.h>

#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_debug.h>
#include <rte_eal.h>
#include <rte_ether.h>
#include <rte_ethdev.h>
#include <rte_hash.h>
#include <rte_hash_crc.h>
#include <rte_ip.h>
#include <rte_lcore.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_tcp.h>
#include <rte_udp.h>

#define RX_DESC_DEFAULT 1024
#define TX_DESC_DEFAULT 1024
#define MBUF_CACHE_SIZE 256
#define MBUF_COUNT 8192
#define MAX_BURST 32
#define APP_PORT_COUNT 2
#define MAX_FLOWS 1024
#define FLOW_IDLE_TIMEOUT_TICKS 2ULL
#define FLOW_GC_INTERVAL_TICKS 1ULL
#define FLOW_SAMPLE_BYTES 20
#define FLOW_EVENT_PACKET_THRESHOLD 20
#define FLOW_PRINT_BUFFER_SIZE 4096
#define VHOST_SOCKET_PATH0 "/tmp/vhost-user1"
#define VHOST_SOCKET_PATH1 "/tmp/vhost-user2"

static volatile bool force_quit = false;
static uint64_t last_gc_tsc = 0;
static bool quic_inspector_debug = false;

#define QUIC_DEBUG(fmt, ...) do { if (quic_inspector_debug) fprintf(stdout, "[quic-debug] " fmt "\n", ##__VA_ARGS__); } while (0)
#define QUIC_KEY_SOCKET_PATH "/var/lib/quic-keys/dpdk.sock"
#define QUIC_PENDING_MAX 2048
#define QUIC_SESSION_MAX 512
#define QUIC_MAX_DCID_LEN 20
#define QUIC_MAX_PACKET_LEN 1500
#define QUIC_CRYPTO_MAX 4096

struct quic_gateway {
    uint32_t ip_be;
    uint16_t port_be;
};

static const struct quic_gateway quic_gateways[] = {
    { RTE_IPV4(192,168,250,10), RTE_BE16(443) },
};

struct quic_key_session {
    bool active;
    bool debug;
    uint8_t client_random[32];
    bool have_client_random;
    uint8_t client_secret[64];
    uint8_t server_secret[64];
    uint16_t client_secret_len;
    uint16_t server_secret_len;
    uint8_t dcid[QUIC_MAX_DCID_LEN];
    uint8_t dcid_len;
    uint8_t client_scid[QUIC_MAX_DCID_LEN];
    uint8_t client_scid_len;
    uint8_t server_scid[QUIC_MAX_DCID_LEN];
    uint8_t server_scid_len;
    uint8_t initial_dcid[QUIC_MAX_DCID_LEN];
    uint8_t initial_dcid_len;
    uint32_t client_ip;
    uint32_t server_ip;
    uint16_t client_port;
    uint16_t server_port;
    uint8_t crypto[QUIC_CRYPTO_MAX];
    uint16_t crypto_len;
    uint64_t largest_client_pn;
    uint64_t largest_server_pn;
};

struct quic_pending_packet {
    bool active;
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t len;
    uint64_t received_tsc;
    uint8_t decrypt_attempts;
    uint8_t data[QUIC_MAX_PACKET_LEN];
};

static struct quic_key_session quic_sessions[QUIC_SESSION_MAX];
static struct quic_pending_packet quic_pending[QUIC_PENDING_MAX];
static int quic_key_fd = -1;
static size_t quic_pending_count;

struct flow_key {
    uint8_t src_ip[16];
    uint8_t dst_ip[16];
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t proto;
    uint8_t ip_version;
    uint8_t reserved[2];
};

struct quic_conn_id_pair {
    uint8_t src_id[20];
    uint8_t dst_id[20];
    uint8_t src_len;
    uint8_t dst_len;
    uint32_t packet_count;
};

struct flow_features {
    struct flow_key key;
    uint32_t pkt_count;
    uint32_t total_bytes;
    uint32_t cumulative_tcp_flags;
    uint16_t pkt_sizes[16];
    uint64_t inter_arrival_tsc[16];
    uint64_t last_tsc;
    uint64_t last_seen_tsc;
    uint8_t first_20_bytes[FLOW_SAMPLE_BYTES];
    uint8_t first_20_len;
    uint8_t first_20_reported;
    uint8_t inference_state;
    uint8_t is_quic;
    uint8_t quic_src_id[20];
    uint8_t quic_dst_id[20];
    uint8_t quic_src_len;
    uint8_t quic_dst_len;
    struct quic_conn_id_pair quic_pairs[8];
    uint8_t quic_pair_count;
    bool active;
} __rte_cache_aligned;

/* Keep a DPDK-backed lookup table so flow keys map directly to their metadata entries. */
static struct rte_hash *flow_hash;
static struct flow_features flow_table[MAX_FLOWS];

/* Return the idle timeout in TSC ticks so we can expire stale flows after 2s. */
static uint64_t flow_idle_ticks(void)
{
    return FLOW_IDLE_TIMEOUT_TICKS * rte_get_tsc_hz();
}

/* Create the DPDK hash table used to find flow metadata by the 5-tuple key. */
static int
create_flow_hash(void)
{
    struct rte_hash_parameters params = {
        .name = "flow_feature_extractor_hash",
        .entries = MAX_FLOWS,
        .key_len = sizeof(struct flow_key),
        .hash_func = rte_hash_crc,
        .hash_func_init_val = 0,
        .socket_id = rte_socket_id(),
        .extra_flag = 0,
    };

    flow_hash = rte_hash_create(&params);
    if (flow_hash == NULL) {
        fprintf(stderr, "Unable to create flow hash table: %s\n", rte_strerror(rte_errno));
        return -1;
    }

    return 0;
}

/* Return the flow metadata for an existing key or create a new hash entry for it. */
static struct flow_features *
lookup_or_create_flow(const struct flow_key *key)
{
    void *data = NULL;
    int32_t hash_id = rte_hash_lookup_data(flow_hash, key, &data);
    uint32_t i;

    if (hash_id >= 0 && data != NULL) {
        return (struct flow_features *)data;
    }

    for (i = 0; i < MAX_FLOWS; ++i) {
        if (flow_table[i].active) {
            continue;
        }

        if (rte_hash_add_key_data(flow_hash, key, &flow_table[i]) == 0) {
            return &flow_table[i];
        }
    }

    return NULL;
}

/* Remove the socket files created for the vhost-user ports so a clean shutdown does not leave stale sockets behind. */
static void
cleanup_vhost_sockets(void)
{
    const char *paths[] = {VHOST_SOCKET_PATH0, VHOST_SOCKET_PATH1};
    size_t i;

    for (i = 0; i < RTE_DIM(paths); ++i) {
        if (unlink(paths[i]) == 0) {
            printf("[cleanup] removed vhost socket %s\n", paths[i]);
        }
    }
}

/* Handle Ctrl-C so the app can stop cleanly without leaving the bridge running. */
static void
sigint_handler(int signo)
{
    (void)signo;
    force_quit = true;
}

/* Convert the transport protocol value to a readable label for event messages. */
static const char *
proto_name(uint8_t proto)
{
    switch (proto) {
    case IPPROTO_TCP:
        return "TCP";
    case IPPROTO_UDP:
        return "UDP";
    case IPPROTO_ICMP:
        return "ICMP";
    case IPPROTO_ICMPV6:
        return "ICMPv6";
    case IPPROTO_SCTP:
        return "SCTP";
    default:
        return "OTHER";
    }
}

/* Format a flow key as a source/destination tuple for stdout logging. */
static void
print_flow_label(const struct flow_key *key, char *buf, size_t len)
{
    char src_ip[INET6_ADDRSTRLEN];
    char dst_ip[INET6_ADDRSTRLEN];

    if (key->ip_version == 6) {
        inet_ntop(AF_INET6, key->src_ip, src_ip, sizeof(src_ip));
        inet_ntop(AF_INET6, key->dst_ip, dst_ip, sizeof(dst_ip));
        snprintf(buf, len, "%s:%u->%s:%u/%s",
                 src_ip, rte_be_to_cpu_16(key->src_port),
                 dst_ip, rte_be_to_cpu_16(key->dst_port), proto_name(key->proto));
        return;
    }

    inet_ntop(AF_INET, key->src_ip, src_ip, sizeof(src_ip));
    inet_ntop(AF_INET, key->dst_ip, dst_ip, sizeof(dst_ip));
    snprintf(buf, len, "%s:%u->%s:%u/%s",
             src_ip, rte_be_to_cpu_16(key->src_port),
             dst_ip, rte_be_to_cpu_16(key->dst_port), proto_name(key->proto));
}

/* Reset the QUIC-specific tracking state so stale connection IDs are not carried across flow records. */
static void
reset_quic_tracking(struct flow_features *flow)
{
    memset(flow->quic_src_id, 0, sizeof(flow->quic_src_id));
    memset(flow->quic_dst_id, 0, sizeof(flow->quic_dst_id));
    memset(flow->quic_pairs, 0, sizeof(flow->quic_pairs));
    flow->is_quic = 0;
    flow->quic_src_len = 0;
    flow->quic_dst_len = 0;
    flow->quic_pair_count = 0;
}

/* Initialize a new flow entry with the current packet tuple and timestamp. */
static void
init_flow_entry(struct flow_features *flow, const struct flow_key *key, uint64_t now_tsc)
{
    memset(flow, 0, sizeof(*flow));
    flow->key = *key;
    flow->last_tsc = now_tsc;
    flow->last_seen_tsc = now_tsc;
    flow->inference_state = 0;
    flow->active = true;
    reset_quic_tracking(flow);
}

/* Convert an IPv4 packet into the canonical 5-tuple used for flow tracking. */
static void
build_ipv4_key(struct flow_key *key,
               const struct rte_ipv4_hdr *ip,
               const struct rte_tcp_hdr *tcp,
               const struct rte_udp_hdr *udp,
               uint8_t proto)
{
    memset(key, 0, sizeof(*key));
    key->ip_version = 4;
    key->proto = proto;
    memcpy(key->src_ip, &ip->src_addr, sizeof(ip->src_addr));
    memcpy(key->dst_ip, &ip->dst_addr, sizeof(ip->dst_addr));

    if (proto == IPPROTO_TCP) {
        key->src_port = tcp->src_port;
        key->dst_port = tcp->dst_port;
    } else if (proto == IPPROTO_UDP) {
        key->src_port = udp->src_port;
        key->dst_port = udp->dst_port;
    }
}

/* Convert an IPv6 packet into the canonical 5-tuple used for flow tracking. */
static void
build_ipv6_key(struct flow_key *key,
               const struct rte_ipv6_hdr *ip6,
               const struct rte_tcp_hdr *tcp,
               const struct rte_udp_hdr *udp,
               uint8_t proto)
{
    memset(key, 0, sizeof(*key));
    key->ip_version = 6;
    key->proto = proto;
    memcpy(key->src_ip, &ip6->src_addr, sizeof(ip6->src_addr));
    memcpy(key->dst_ip, &ip6->dst_addr, sizeof(ip6->dst_addr));

    if (proto == IPPROTO_TCP) {
        key->src_port = tcp->src_port;
        key->dst_port = tcp->dst_port;
    } else if (proto == IPPROTO_UDP) {
        key->src_port = udp->src_port;
        key->dst_port = udp->dst_port;
    }
}

/* Track the QUIC source/destination ID pair and count packets per pair. */
static void
append_quic_pair(struct flow_features *flow,
                 const uint8_t *src_id,
                 uint8_t src_len,
                 const uint8_t *dst_id,
                 uint8_t dst_len)
{
    uint8_t i;
    struct quic_conn_id_pair *pair;

    if (src_len == 0 || dst_len == 0) {
        return;
    }

    if (src_len > sizeof(flow->quic_src_id) || dst_len > sizeof(flow->quic_dst_id)) {
        return;
    }

    for (i = 0; i < flow->quic_pair_count && i < 8; ++i) {
        pair = &flow->quic_pairs[i];
        if (pair->src_len == src_len && pair->dst_len == dst_len &&
            memcmp(pair->src_id, src_id, src_len) == 0 &&
            memcmp(pair->dst_id, dst_id, dst_len) == 0) {
            pair->packet_count++;
            memcpy(flow->quic_src_id, src_id, src_len);
            memcpy(flow->quic_dst_id, dst_id, dst_len);
            flow->quic_src_len = src_len;
            flow->quic_dst_len = dst_len;
            return;
        }
    }

    if (flow->quic_pair_count >= 8) {
        return;
    }

    pair = &flow->quic_pairs[flow->quic_pair_count++];
    memset(pair, 0, sizeof(*pair));
    memcpy(pair->src_id, src_id, src_len);
    memcpy(pair->dst_id, dst_id, dst_len);
    pair->src_len = src_len;
    pair->dst_len = dst_len;
    pair->packet_count = 1;
    memcpy(flow->quic_src_id, src_id, src_len);
    memcpy(flow->quic_dst_id, dst_id, dst_len);
    flow->quic_src_len = src_len;
    flow->quic_dst_len = dst_len;
}

/* Parse QUIC long-header connection IDs when they are present in a UDP payload. */
static void
extract_quic_ids(struct flow_features *flow, const uint8_t *payload, uint32_t payload_len)
{
    uint8_t dst_len;
    uint8_t src_len;
    uint32_t offset;

    if (payload == NULL || payload_len < 7) {
        return;
    }

    if ((payload[0] & 0xC0) != 0xC0) {
        return;
    }

    flow->is_quic = 1;
    dst_len = payload[5];
    if (dst_len > sizeof(flow->quic_dst_id)) {
        return;
    }
    if (payload_len < 6u + dst_len + 1u) {
        return;
    }

    offset = 6u + dst_len;
    src_len = payload[offset];
    if (src_len > sizeof(flow->quic_src_id)) {
        return;
    }
    if (payload_len < offset + 1u + src_len) {
        return;
    }

    memcpy(flow->quic_dst_id, &payload[6], dst_len);
    memcpy(flow->quic_src_id, &payload[offset + 1], src_len);
    flow->quic_dst_len = dst_len;
    flow->quic_src_len = src_len;
    append_quic_pair(flow, flow->quic_src_id, src_len, flow->quic_dst_id, dst_len);
}

/* Safely append formatted output without letting pos exceed the size of the buffer. */
static size_t
append_formatted(char *buf, size_t buf_size, size_t pos, const char *fmt, ...)
{
    va_list args;
    int written;

    if (buf == NULL || buf_size == 0 || pos >= buf_size) {
        return pos;
    }

    va_start(args, fmt);
    written = vsnprintf(buf + pos, buf_size - pos, fmt, args);
    va_end(args);

    if (written < 0) {
        return pos;
    }

    if ((size_t)written >= buf_size - pos) {
        return buf_size - 1;
    }

    return pos + (size_t)written;
}

/* Print one consistent summary for all flow events so the same details are always visible. */
static void
print_flow_details(const struct flow_features *flow, const char *event)
{
    char label[128];
    size_t i;
    char buf[FLOW_PRINT_BUFFER_SIZE];
    size_t pos = 0;
    uint8_t pair_count = flow->quic_pair_count;

    memset(buf, 0, sizeof(buf));
    print_flow_label(&flow->key, label, sizeof(label));

    pos = append_formatted(buf, sizeof(buf), pos,
                           "flow:\n"
                           "  id: %s\n"
                           "  event: %s\n"
                           "  packet_count: %u\n"
                           "  total_bytes: %u\n"
                           "  tcp_flags: 0x%08x\n"
                           "  first_20_bytes: ",
                           label, event, flow->pkt_count, flow->total_bytes,
                           flow->cumulative_tcp_flags);

    if (flow->first_20_len == 0) {
        pos = append_formatted(buf, sizeof(buf), pos, "[]\n");
    } else {
        pos = append_formatted(buf, sizeof(buf), pos, "[ ");
        for (i = 0; i < flow->first_20_len && pos < sizeof(buf) - 5; ++i) {
            pos = append_formatted(buf, sizeof(buf), pos, "%02x%s",
                                   flow->first_20_bytes[i],
                                   (i + 1 < flow->first_20_len) ? " " : "");
        }
        pos = append_formatted(buf, sizeof(buf), pos, " ]\n");
    }

    if (flow->is_quic) {
        pos = append_formatted(buf, sizeof(buf), pos, "  quic_pairs_seen:\n");
        for (i = 0; i < pair_count && pos < sizeof(buf) - 32; ++i) {
            const struct quic_conn_id_pair *pair = &flow->quic_pairs[i];

            if (pair->src_len == 0 || pair->dst_len == 0) {
                continue;
            }

            pos = append_formatted(buf, sizeof(buf), pos, "    - source: ");
            for (size_t j = 0; j < pair->src_len && pos < sizeof(buf) - 5; ++j) {
                pos = append_formatted(buf, sizeof(buf), pos, "%02x%s",
                                       pair->src_id[j],
                                       (j + 1 < pair->src_len) ? " " : "");
            }
            pos = append_formatted(buf, sizeof(buf), pos, "\n");

            pos = append_formatted(buf, sizeof(buf), pos, "      destination: ");
            for (size_t j = 0; j < pair->dst_len && pos < sizeof(buf) - 5; ++j) {
                pos = append_formatted(buf, sizeof(buf), pos, "%02x%s",
                                       pair->dst_id[j],
                                       (j + 1 < pair->dst_len) ? " " : "");
            }
            pos = append_formatted(buf, sizeof(buf), pos, "\n");

            pos = append_formatted(buf, sizeof(buf), pos,
                                   "      packets: %u\n",
                                   pair->packet_count);
        }
    }

    pos = append_formatted(buf, sizeof(buf), pos,
                           "  last_seen_tsc: %llu\n"
                           "  last_tsc: %llu\n",
                           (unsigned long long)flow->last_seen_tsc,
                           (unsigned long long)flow->last_tsc);

    printf("%s", buf);
}

/* Update packet-level counters and keep the first 20 bytes of payload as a per-flow feature slice. */
static void
update_flow(struct flow_features *flow,
            const uint8_t *payload,
            uint32_t payload_len,
            uint64_t now_tsc,
            uint8_t tcp_flags,
            uint32_t pkt_len)
{
    uint32_t idx;

    flow->pkt_count++;
    flow->total_bytes += pkt_len;
    flow->cumulative_tcp_flags |= tcp_flags;
    flow->last_seen_tsc = now_tsc;

    if (flow->pkt_count <= 16) {
        flow->pkt_sizes[flow->pkt_count - 1] = (uint16_t)pkt_len;
    }

    if (flow->pkt_count > 1) {
        idx = flow->pkt_count - 2;
        if (idx < 16) {
            flow->inter_arrival_tsc[idx] = now_tsc - flow->last_tsc;
        }
    }

    if (payload_len > 0 && flow->first_20_len < FLOW_SAMPLE_BYTES) {
        uint8_t bytes_to_copy = FLOW_SAMPLE_BYTES - flow->first_20_len;
        if (bytes_to_copy > payload_len) {
            bytes_to_copy = (uint8_t)payload_len;
        }

        memcpy(flow->first_20_bytes + flow->first_20_len, payload, bytes_to_copy);
        flow->first_20_len += bytes_to_copy;
    }

    if (flow->pkt_count >= FLOW_EVENT_PACKET_THRESHOLD && !flow->first_20_reported) {
        print_flow_details(flow, "20_packets");
        flow->first_20_reported = 1;
        flow->inference_state = 1;

        if (flow_hash != NULL) {
            rte_hash_del_key(flow_hash, &flow->key);
        }
        memset(flow, 0, sizeof(*flow));
        flow->active = false;
    }

    if (flow->pkt_count == 1) {
        flow->last_tsc = now_tsc;
        return;
    }

    flow->last_tsc = now_tsc;
}

/* Remove a completed flow from the table and print the closure event. */
static void
close_flow(struct flow_features *flow, const char *reason)
{
    if (!flow->active) {
        return;
    }

    print_flow_details(flow, reason);
    if (flow_hash != NULL) {
        rte_hash_del_key(flow_hash, &flow->key);
    }
    flow->inference_state = 2;
    reset_quic_tracking(flow);
    flow->active = false;
}

/* Delete any flow whose last packet is older than 2 seconds and emit the idle event. */
static void
garbage_collect_flows(uint64_t now_tsc)
{
    uint64_t idle_limit = flow_idle_ticks();
    uint32_t i;

    for (i = 0; i < MAX_FLOWS; ++i) {
        struct flow_features *flow = &flow_table[i];

        if (!flow->active) {
            continue;
        }

        if (now_tsc - flow->last_seen_tsc >= idle_limit) {
            print_flow_details(flow, "idle_2s_gc");
            if (flow_hash != NULL) {
                rte_hash_del_key(flow_hash, &flow->key);
            }
            reset_quic_tracking(flow);
            flow->active = false;
        }
    }
}

static int hex2bytes(const char *hex, uint8_t *out, size_t out_cap)
{
    size_t i, len = strlen(hex);
    unsigned int v;
    if ((len & 1) || len / 2 > out_cap)
        return -1;
    for (i = 0; i < len / 2; ++i) {
        if (sscanf(hex + 2 * i, "%2x", &v) != 1)
            return -1;
        out[i] = (uint8_t)v;
    }
    return (int)(len / 2);
}

static struct quic_key_session *find_session_by_random(const uint8_t random[32])
{
    size_t i;
    for (i = 0; i < QUIC_SESSION_MAX; ++i)
        if (quic_sessions[i].active && quic_sessions[i].have_client_random &&
            memcmp(quic_sessions[i].client_random, random, 32) == 0)
            return &quic_sessions[i];
    return NULL;
}

static struct quic_key_session *new_quic_session(void)
{
    size_t i;
    for (i = 0; i < QUIC_SESSION_MAX; ++i) {
        if (!quic_sessions[i].active) {
            memset(&quic_sessions[i], 0, sizeof(quic_sessions[i]));
            quic_sessions[i].active = true;
            return &quic_sessions[i];
        }
    }
    return NULL;
}

static uint64_t quic_varint(const uint8_t *p, size_t len, size_t *pos)
{
    if (*pos >= len)
        return UINT64_MAX;
    uint8_t b0 = p[(*pos)++];
    size_t n = 1u << (b0 >> 6);
    if (*pos + n - 1 > len)
        return UINT64_MAX;
    uint64_t v = b0 & 0x3f;
    for (size_t i = 1; i < n; ++i)
        v = (v << 8) | p[(*pos)++];
    return v;
}

static void print_http3_fields(const uint8_t *data, size_t len, int64_t stream_id)
{
    size_t pos = 0;
    QUIC_DEBUG("HTTP/3 stream payload stream_id=%lld len=%zu", (long long)stream_id, len);

    while (pos < len) {
        uint64_t frame_type = quic_varint(data, len, &pos);
        if (frame_type == UINT64_MAX)
            break;
        uint64_t frame_len = quic_varint(data, len, &pos);
        if (frame_len == UINT64_MAX || pos + frame_len > len)
            break;

        QUIC_DEBUG("HTTP/3 frame stream_id=%lld type=0x%llx len=%llu",
                   (long long)stream_id, (unsigned long long)frame_type,
                   (unsigned long long)frame_len);

        if (frame_type == 0x01) { /* HEADERS */
            nghttp3_qpack_decoder *decoder = NULL;
            nghttp3_qpack_stream_context *ctx = NULL;
            if (nghttp3_qpack_decoder_new(&decoder, 4096, 16, nghttp3_mem_default()) != 0)
                return;
            if (nghttp3_qpack_stream_context_new(&ctx, stream_id, nghttp3_mem_default()) != 0) {
                nghttp3_qpack_decoder_del(decoder);
                return;
            }

            size_t qpos = pos;
            size_t qend = pos + (size_t)frame_len;
            while (qpos < qend) {
                nghttp3_qpack_nv nv;
                uint8_t flags = 0;
                nghttp3_ssize read = nghttp3_qpack_decoder_read_request(decoder, ctx,
                                                                        &nv, &flags,
                                                                        data + qpos,
                                                                        qend - qpos, 1);
                if (read <= 0)
                    break;
                qpos += (size_t)read;
                if (flags & NGHTTP3_QPACK_DECODE_FLAG_EMIT) {
                    nghttp3_vec name = nghttp3_rcbuf_get_buf(nv.name);
                    nghttp3_vec value = nghttp3_rcbuf_get_buf(nv.value);
                    printf("[quic-http3] %.*s: %.*s\n", (int)name.len,
                           (char *)name.base, (int)value.len, (char *)value.base);
                    nghttp3_rcbuf_decref(nv.name);
                    nghttp3_rcbuf_decref(nv.value);
                }
            }
            nghttp3_qpack_stream_context_del(ctx);
            nghttp3_qpack_decoder_del(decoder);
        }

        pos += (size_t)frame_len;
    }
}

static void quic_print_cid(const char *label, const uint8_t *cid, uint8_t len)
{
    if (!quic_inspector_debug)
        return;
    fprintf(stdout, "[quic-debug] %s=", label);
    for (uint8_t i = 0; i < len; ++i)
        fprintf(stdout, "%02x", cid[i]);
    fprintf(stdout, "\n");
}

static bool quic_hkdf_expand(const uint8_t *secret, size_t secret_len,
                             const char *label, uint8_t *out, size_t out_len)
{
    static const char prefix[] = "tls13 ";
    uint8_t info[128];
    size_t pos = 0;
    size_t label_len = strlen(label);

    info[pos++] = (uint8_t)(out_len >> 8);
    info[pos++] = (uint8_t)out_len;
    info[pos++] = (uint8_t)(sizeof(prefix) - 1 + label_len);
    memcpy(info + pos, prefix, sizeof(prefix) - 1);
    pos += sizeof(prefix) - 1;
    memcpy(info + pos, label, label_len);
    pos += label_len;
    info[pos++] = 0;

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (!ctx)
        return false;

    bool ok = EVP_PKEY_derive_init(ctx) > 0 &&
              EVP_PKEY_CTX_set_hkdf_mode(ctx, EVP_PKEY_HKDEF_MODE_EXPAND_ONLY) > 0 &&
              EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) > 0 &&
              EVP_PKEY_CTX_set1_hkdf_key(ctx, secret, (int)secret_len) > 0 &&
              EVP_PKEY_CTX_add1_hkdf_info(ctx, info, (int)pos) > 0;
    size_t derived_len = out_len;
    if (ok)
        ok = EVP_PKEY_derive(ctx, out, &derived_len) > 0 && derived_len == out_len;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static struct quic_key_session *quic_session_for_random_or_oldest(void)
{
    for (size_t i = 0; i < QUIC_SESSION_MAX; ++i) {
        if (quic_sessions[i].active && !quic_sessions[i].have_client_random)
            return &quic_sessions[i];
    }
    return new_quic_session();
}

static void quic_process_pending(void);
static uint8_t quic_exact_dcid_len(const struct quic_key_session *session,
                                   bool from_server,
                                   const uint8_t *packet,
                                   size_t packet_len)
{
    (void)packet;
    (void)packet_len;
    if (from_server)
        return session->client_scid_len > 0 ? session->client_scid_len
                                            : session->dcid_len;
    return session->server_scid_len > 0 ? session->server_scid_len
                                        : session->dcid_len;
}

static bool decrypt_quic_packet(const uint8_t *packet, size_t packet_len,
                                struct quic_key_session *session,
                                bool from_server, uint8_t *plaintext,
                                size_t *plaintext_len);
static void parse_quic_frames(const uint8_t *plaintext, size_t len,
                              struct quic_key_session *session);

static void quic_fill_direction_cids_from_pending(struct quic_key_session *session);

static void process_quic_key(const char *line)
{
    char label[32], random_hex[65], secret_hex[129];
    uint8_t random[32], secret[64];

    if (sscanf(line, "%31s %64s %128s", label, random_hex, secret_hex) != 3)
        return;

    int random_len = hex2bytes(random_hex, random, sizeof(random));
    int secret_len = hex2bytes(secret_hex, secret, sizeof(secret));
    if (random_len != 32 || secret_len <= 0) {
        QUIC_DEBUG("discarding malformed key datagram: label=%s", label);
        return;
    }

    QUIC_DEBUG("received key datagram label=%s client_random=%.*s secret_len=%d",
               label, 8, random_hex, secret_len);

    struct quic_key_session *session = find_session_by_random(random);
    if (!session)
        session = quic_session_for_random_or_oldest();
    if (!session)
        return;

    memcpy(session->client_random, random, 32);
    session->have_client_random = true;
    quic_fill_direction_cids_from_pending(session);

    if (strcmp(label, "CLIENT_TRAFFIC_SECRET_0") == 0) {
        memcpy(session->client_secret, secret, (size_t)secret_len);
        session->client_secret_len = (uint16_t)secret_len;
    } else if (strcmp(label, "SERVER_TRAFFIC_SECRET_0") == 0) {
        memcpy(session->server_secret, secret, (size_t)secret_len);
        session->server_secret_len = (uint16_t)secret_len;
    }

    quic_process_pending();
    printf("[quic] key %s client_random=%.*s dcid=", label, 8, random_hex);
    for (size_t i = 0; i < session->dcid_len; ++i)
        printf("%02x", session->dcid[i]);
    printf("\n");
}

static void quic_read_keys(void)
{
    char buf[4096];
    if (quic_key_fd < 0)
        return;

    for (;;) {
        ssize_t n = recv(quic_key_fd, buf, sizeof(buf) - 1, MSG_DONTWAIT);
        if (n <= 0)
            break;
        buf[n] = '\0';

        char *line = buf;
        char *newline;
        while ((newline = strchr(line, '\n')) != NULL) {
            *newline = '\0';
            process_quic_key(line);
            line = newline + 1;
        }
        if (*line)
            process_quic_key(line);
    }
}

static bool is_quic_gateway(const struct rte_ipv4_hdr *ip,
                            const struct rte_udp_hdr *udp)
{
    uint32_t src_ip = rte_be_to_cpu_32(ip->src_addr);
    uint32_t dst_ip = rte_be_to_cpu_32(ip->dst_addr);
    uint16_t src_port = rte_be_to_cpu_16(udp->src_port);
    uint16_t dst_port = rte_be_to_cpu_16(udp->dst_port);

    for (size_t i = 0; i < RTE_DIM(quic_gateways); ++i) {
        uint32_t gateway_ip = quic_gateways[i].ip_be;
        uint16_t gateway_port = rte_be_to_cpu_16(quic_gateways[i].port_be);
        if ((src_ip == gateway_ip || dst_ip == gateway_ip) &&
            (src_port == gateway_port || dst_port == gateway_port))
            return true;
    }
    return false;
}

static void quic_fill_direction_cids_from_pending(struct quic_key_session *session)
{
    for (size_t i = 0; i < QUIC_PENDING_MAX; ++i) {
        struct quic_pending_packet *p = &quic_pending[i];
        if (!p->active || p->len < 17 || (p->data[0] & 0x80) != 0)
            continue;

        bool from_server = p->src_ip == rte_cpu_to_be_32(quic_gateways[0].ip_be);
        uint8_t dcid_len = 16;
        if (dcid_len > QUIC_MAX_DCID_LEN)
            dcid_len = QUIC_MAX_DCID_LEN;

        if (from_server) {
            session->server_ip = p->src_ip;
            session->client_ip = p->dst_ip;
            session->server_port = p->src_port;
            session->client_port = p->dst_port;
            if (session->client_scid_len == 0) {
                memcpy(session->client_scid, p->data + 1, dcid_len);
                session->client_scid_len = dcid_len;
                QUIC_DEBUG("fallback client SCID from server Short Header");
                quic_print_cid("fallback_client_scid", session->client_scid, dcid_len);
            }
        } else {
            session->client_ip = p->src_ip;
            session->server_ip = p->dst_ip;
            session->client_port = p->src_port;
            session->server_port = p->dst_port;
            if (session->server_scid_len == 0) {
                memcpy(session->server_scid, p->data + 1, dcid_len);
                session->server_scid_len = dcid_len;
                QUIC_DEBUG("fallback server SCID from client Short Header");
                quic_print_cid("fallback_server_scid", session->server_scid, dcid_len);
            }
        }
    }

    if (session->dcid_len == 0) {
        if (session->server_scid_len > 0) {
            session->dcid_len = session->server_scid_len;
            memcpy(session->dcid, session->server_scid, session->server_scid_len);
        } else if (session->client_scid_len > 0) {
            session->dcid_len = session->client_scid_len;
            memcpy(session->dcid, session->client_scid, session->client_scid_len);
        }
    }
}

static bool quic_initial_hkdf_expand(const uint8_t *secret, size_t secret_len,
                                      const char *label, uint8_t *out,
                                      size_t out_len)
{
    uint8_t info[128];
    static const char prefix[] = "tls13 ";
    size_t pos = 0;
    size_t label_len = strlen(label);

    info[pos++] = (uint8_t)(out_len >> 8);
    info[pos++] = (uint8_t)out_len;
    info[pos++] = (uint8_t)(sizeof(prefix) - 1 + label_len);
    memcpy(info + pos, prefix, sizeof(prefix) - 1);
    pos += sizeof(prefix) - 1;
    memcpy(info + pos, label, label_len);
    pos += label_len;
    info[pos++] = 0;

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (!ctx)
        return false;

    bool ok = EVP_PKEY_derive_init(ctx) > 0 &&
              EVP_PKEY_CTX_set_hkdf_mode(ctx, EVP_PKEY_HKDEF_MODE_EXPAND_ONLY) > 0 &&
              EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) > 0 &&
              EVP_PKEY_CTX_set1_hkdf_key(ctx, secret, (int)secret_len) > 0 &&
              EVP_PKEY_CTX_add1_hkdf_info(ctx, info, (int)pos) > 0;
    size_t n = out_len;
    if (ok)
        ok = EVP_PKEY_derive(ctx, out, &n) > 0 && n == out_len;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static bool quic_initial_keys(const uint8_t *dcid, size_t dcid_len,
                              bool server, uint8_t *key, uint8_t *iv,
                              uint8_t *hp)
{
    static const uint8_t quic_v1_salt[20] = {
        0x38,0x76,0x2c,0xf7,0xf5,0x59,0x34,0xb3,0x4d,0x17,0x9a,
        0xe6,0xa4,0xc8,0x0c,0xad,0xcc,0xbb,0x7f,0x0a
    };
    uint8_t initial_secret[32], secret[32];
    unsigned int initial_len = 0;

    if (HMAC(EVP_sha256(), quic_v1_salt, sizeof(quic_v1_salt), dcid,
             (int)dcid_len, initial_secret, &initial_len) == NULL ||
        initial_len != sizeof(initial_secret))
        return false;

    if (!quic_initial_hkdf_expand(initial_secret, sizeof(initial_secret),
                                   server ? "server in" : "client in",
                                   secret, sizeof(secret)))
        return false;
    if (!quic_initial_hkdf_expand(secret, sizeof(secret), "quic key", key, 16) ||
        !quic_initial_hkdf_expand(secret, sizeof(secret), "quic iv", iv, 12) ||
        !quic_initial_hkdf_expand(secret, sizeof(secret), "quic hp", hp, 16))
        return false;
    return true;
}

static bool quic_extract_initial_client_random(const uint8_t *packet,
                                                size_t packet_len,
                                                bool server,
                                                const uint8_t *key_derivation_dcid,
                                                uint8_t key_derivation_dcid_len,
                                                uint8_t *random,
                                                uint8_t *dcid,
                                                uint8_t *dcid_len,
                                                uint8_t *scid,
                                                uint8_t *scid_len)
{
    QUIC_DEBUG("attempting Initial parse len=%zu header=0x%02x",
               packet_len, packet_len > 0 ? packet[0] : 0);
    if (packet_len < 21 || (packet[0] & 0x80) == 0 || packet[1] != 0x00 ||
        packet[2] != 0x00 || packet[3] != 0x00 || packet[4] != 0x01)
        return false;

    QUIC_DEBUG("Initial raw prefix:");
    for (size_t i = 0; i < (packet_len < 64 ? packet_len : 64); ++i) {
        QUIC_DEBUG("Initial raw[%02zu]=0x%02x", i, packet[i]);
    }

    size_t pos = 5;
    uint8_t packet_dcid_len = packet[pos++];
    if (packet_dcid_len > QUIC_MAX_DCID_LEN || pos + packet_dcid_len > packet_len)
        return false;

    memcpy(dcid, packet + pos, packet_dcid_len);
    *dcid_len = packet_dcid_len;
    pos += packet_dcid_len;

    if (pos >= packet_len)
        return false;
    uint8_t packet_scid_len = packet[pos++];
    if (packet_scid_len > QUIC_MAX_DCID_LEN || pos + packet_scid_len > packet_len)
        return false;

    memcpy(scid, packet + pos, packet_scid_len);
    *scid_len = packet_scid_len;
    pos += packet_scid_len;

    uint64_t token_len = quic_varint(packet, packet_len, &pos);
    if (token_len == UINT64_MAX || pos + token_len > packet_len)
        return false;
    pos += (size_t)token_len;

    if (pos >= packet_len)
        return false;
    QUIC_DEBUG("Initial pre-Length pos=%zu byte=0x%02x",
               pos, pos < packet_len ? packet[pos] : 0);
    /* The packet length field follows the Token field and precedes PN/Payload.
       pn_offset is therefore the offset immediately after this varint. */
    uint64_t packet_length = quic_varint(packet, packet_len, &pos);
    if (packet_length == UINT64_MAX)
        return false;

    QUIC_DEBUG("Initial header fields dcid_len=%u scid_len=%u packet_length_varint=%llu pn_offset=%zu",
               packet_dcid_len, packet_scid_len,
               (unsigned long long)packet_length, pos);
    size_t pn_offset = pos;
    /* packet_length includes the Packet Number and Payload fields, but not
       the preceding fixed parts of the Long Header. */
    size_t packet_end = pn_offset + (size_t)packet_length;
    if (packet_end > packet_len) {
        QUIC_DEBUG("Initial packet length exceeds UDP datagram packet_end=%zu packet_len=%zu packet_length=%llu",
                   packet_end, packet_len, (unsigned long long)packet_length);
        packet_end = packet_len;
    }
    if (pn_offset + 4 + 16 > packet_end)
        return false;

    uint8_t key[16], iv[12], hp[16], mask[16], aad[1500], nonce[12];
    uint8_t plaintext[4096];
    if (!quic_initial_keys(key_derivation_dcid ? key_derivation_dcid : dcid,
                           key_derivation_dcid ? key_derivation_dcid_len : packet_dcid_len,
                           server, key, iv, hp))
        return false;

    size_t sample_offset = pn_offset + 4;
    if (sample_offset + 16 > packet_end)
        return false;

    EVP_CIPHER_CTX *hpctx = EVP_CIPHER_CTX_new();
    if (!hpctx)
        return false;
    int mask_len = 0;
    bool hp_ok = EVP_EncryptInit_ex(hpctx, EVP_aes_128_ecb(), NULL, hp, NULL) == 1 &&
                 EVP_CIPHER_CTX_set_padding(hpctx, 0) == 1 &&
                 EVP_EncryptUpdate(hpctx, mask, &mask_len,
                                   packet + sample_offset, 16) == 1;
    EVP_CIPHER_CTX_free(hpctx);
    if (!hp_ok)
        return false;

    uint8_t first = packet[0] ^ (mask[0] & 0x0f);
    uint8_t pn_len = (first & 0x03) + 1;
    if (pn_offset + pn_len + 16 > packet_end)
        return false;

    memcpy(aad, packet, pn_offset + pn_len);
    aad[0] = first;
    uint32_t pn = 0;
    for (uint8_t i = 0; i < pn_len; ++i) {
        aad[pn_offset + i] = packet[pn_offset + i] ^ mask[i + 1];
        pn = (pn << 8) | aad[pn_offset + i];
    }

    memcpy(nonce, iv, sizeof(iv));
    for (uint8_t i = 0; i < 8; ++i)
        nonce[11 - i] ^= (uint8_t)(((uint64_t)pn >> (8 * i)) & 0xff);

    const uint8_t *ciphertext = packet + pn_offset + pn_len;
    size_t ciphertext_len = packet_end - pn_offset - pn_len;
    if (ciphertext_len < 16)
        return false;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return false;

    int out_len = 0, final_len = 0;
    bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
              EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) == 1 &&
              EVP_DecryptUpdate(ctx, NULL, &out_len, aad,
                                (int)(pn_offset + pn_len)) == 1 &&
              EVP_DecryptUpdate(ctx, plaintext, &out_len, ciphertext,
                                (int)(ciphertext_len - 16)) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16,
                                  (void *)(ciphertext + ciphertext_len - 16)) == 1 &&
              EVP_DecryptFinal_ex(ctx, plaintext + out_len, &final_len) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        QUIC_DEBUG("Initial packet AES-GCM decrypt failed dcid_len=%u scid_len=%u", packet_dcid_len, packet_scid_len);
        return false;
    }
    QUIC_DEBUG("Initial packet AES-GCM decrypt success dcid_len=%u scid_len=%u", packet_dcid_len, packet_scid_len);

    size_t plain_len = (size_t)(out_len + final_len);
    size_t cpos = 0;
    while (cpos < plain_len) {
        uint64_t frame_type = quic_varint(plaintext, plain_len, &cpos);
        if (frame_type == UINT64_MAX)
            break;
        if (frame_type == 0x06) {
            uint64_t offset = quic_varint(plaintext, plain_len, &cpos);
            uint64_t data_len = quic_varint(plaintext, plain_len, &cpos);
            if (offset == UINT64_MAX || data_len == UINT64_MAX || cpos + data_len > plain_len)
                break;

            const uint8_t *data = plaintext + cpos;
            for (size_t i = 0; i + 38 <= data_len; ++i) {
                if (data[i] == 0x01) {
                    uint32_t handshake_len = ((uint32_t)data[i + 1] << 16) |
                                             ((uint32_t)data[i + 2] << 8) |
                                             data[i + 3];
                    if (i + 4 + handshake_len <= data_len && i + 6 + 32 <= data_len) {
                        memcpy(random, data + i + 6, 32);
                        QUIC_DEBUG("extracted TLS ClientRandom from Initial CRYPTO frame");
                        return true;
                    }
                }
            }
            cpos += (size_t)data_len;
        } else {
            break;
        }
    }

    return false;
}

static void quic_record_pending(const uint8_t *udp_payload, size_t udp_len,
                                uint32_t src_ip, uint32_t dst_ip,
                                uint16_t src_port, uint16_t dst_port)
{
    if (udp_len == 0 || udp_len > QUIC_MAX_PACKET_LEN)
        return;

    QUIC_DEBUG("gateway UDP packet captured len=%zu src=%08x dst=%08x src_port=%u dst_port=%u first=0x%02x",
               udp_len, rte_be_to_cpu_32(src_ip), rte_be_to_cpu_32(dst_ip),
               rte_be_to_cpu_16(src_port), rte_be_to_cpu_16(dst_port), udp_payload[0]);

    if ((udp_payload[0] & 0x80) != 0 && udp_len >= 21) {
        uint8_t random[32], dcid[QUIC_MAX_DCID_LEN], scid[QUIC_MAX_DCID_LEN];
        uint8_t dcid_len = 0, scid_len = 0;
        bool initial_from_server = src_ip == rte_cpu_to_be_32(quic_gateways[0].ip_be);
        const uint8_t *key_derivation_dcid = NULL;
        uint8_t key_derivation_dcid_len = 0;
        if (initial_from_server) {
            for (size_t i = 0; i < QUIC_SESSION_MAX; ++i) {
                struct quic_key_session *candidate = &quic_sessions[i];
                if (candidate->active && candidate->initial_dcid_len > 0 &&
                    candidate->client_ip == dst_ip && candidate->server_ip == src_ip &&
                    candidate->client_port == dst_port && candidate->server_port == src_port) {
                    key_derivation_dcid = candidate->initial_dcid;
                    key_derivation_dcid_len = candidate->initial_dcid_len;
                    break;
                }
            }
        }
        if (quic_extract_initial_client_random(udp_payload, udp_len, initial_from_server,
                                               key_derivation_dcid, key_derivation_dcid_len,
                                               random, dcid, &dcid_len, scid, &scid_len)) {
            struct quic_key_session *session = find_session_by_random(random);
            if (!session)
                session = new_quic_session();
            if (session) {
                memcpy(session->client_random, random, sizeof(random));
                session->have_client_random = true;
                memcpy(session->initial_dcid, dcid, dcid_len);
                session->initial_dcid_len = dcid_len;
                memcpy(session->client_scid, scid, scid_len);
                session->client_scid_len = scid_len;
                session->client_ip = src_ip;
                session->server_ip = dst_ip;
                session->client_port = src_port;
                session->server_port = dst_port;
                QUIC_DEBUG("mapped Initial packet to ClientRandom and client SCID");
                quic_print_cid("initial_dcid", dcid, dcid_len);
                quic_print_cid("client_scid", scid, scid_len);
            }
        }
    }

    /* Capture Client/Server CIDs directly from cleartext QUIC long headers.
       This avoids guessing every Short Header DCID length as 16 bytes. */
    if ((udp_payload[0] & 0x80) != 0 && udp_len >= 7 &&
        udp_payload[1] == 0x00 && udp_payload[2] == 0x00 &&
        udp_payload[3] == 0x00 && udp_payload[4] == 0x01) {
        bool from_server = src_ip == rte_cpu_to_be_32(quic_gateways[0].ip_be);
        uint8_t dcid_len = udp_payload[5];
        if (dcid_len <= QUIC_MAX_DCID_LEN && 6u + dcid_len + 1u <= udp_len) {
            uint8_t scid_len_offset = 6u + dcid_len;
            uint8_t scid_len = udp_payload[scid_len_offset];

            if (scid_len <= QUIC_MAX_DCID_LEN &&
                scid_len_offset + 1u + scid_len <= udp_len) {
                struct quic_key_session *session = NULL;

                /* Client Initial: DCID=server-chosen route CID, SCID=client CID. */
                if (!from_server) {
                    for (size_t i = 0; i < QUIC_SESSION_MAX; ++i) {
                        if (quic_sessions[i].active &&
                            quic_sessions[i].client_ip == src_ip &&
                            quic_sessions[i].server_ip == dst_ip &&
                            quic_sessions[i].client_port == src_port &&
                            quic_sessions[i].server_port == dst_port) {
                            session = &quic_sessions[i];
                            break;
                        }
                    }
                    if (!session)
                        session = new_quic_session();
                    if (session) {
                        memcpy(session->initial_dcid, udp_payload + 6, dcid_len);
                        session->initial_dcid_len = dcid_len;
                        memcpy(session->client_scid, udp_payload + scid_len_offset + 1, scid_len);
                        session->client_scid_len = scid_len;
                        session->client_ip = src_ip;
                        session->server_ip = dst_ip;
                        session->client_port = src_port;
                        session->server_port = dst_port;
                        QUIC_DEBUG("captured client Initial DCID/SCID from cleartext header");
                        quic_print_cid("initial_dcid", session->initial_dcid, dcid_len);
                        quic_print_cid("client_scid", session->client_scid, scid_len);
                    }
                } else {
                    /* Server Initial/Handshake: DCID=client SCID, SCID=server SCID. */
                    for (size_t i = 0; i < QUIC_SESSION_MAX; ++i) {
                        struct quic_key_session *candidate = &quic_sessions[i];
                        if (candidate->active && candidate->client_scid_len == dcid_len &&
                            memcmp(candidate->client_scid, udp_payload + 6, dcid_len) == 0) {
                            session = candidate;
                            break;
                        }
                        if (candidate->active && candidate->client_ip == dst_ip &&
                            candidate->server_ip == src_ip &&
                            candidate->client_port == dst_port &&
                            candidate->server_port == src_port) {
                            session = candidate;
                            break;
                        }
                    }
                    if (!session)
                        session = new_quic_session();
                    if (session) {
                        memcpy(session->server_scid, udp_payload + scid_len_offset + 1, scid_len);
                        session->server_scid_len = scid_len;
                        session->client_ip = dst_ip;
                        session->server_ip = src_ip;
                        session->client_port = dst_port;
                        session->server_port = src_port;
                        QUIC_DEBUG("captured server SCID from cleartext long header");
                        quic_print_cid("server_scid", session->server_scid, scid_len);
                    }
                }
            }
        }
    }

    for (size_t i = 0; i < QUIC_PENDING_MAX; ++i) {
        if (!quic_pending[i].active) {
            struct quic_pending_packet *p = &quic_pending[i];
            memset(p, 0, sizeof(*p));
            p->active = true;
            p->src_ip = src_ip;
            p->dst_ip = dst_ip;
            p->src_port = src_port;
            p->dst_port = dst_port;
            p->len = (uint32_t)udp_len;
            p->received_tsc = rte_rdtsc();
            memcpy(p->data, udp_payload, udp_len);
            quic_pending_count++;
            return;
        }
    }
}


static void parse_quic_frames(const uint8_t *plaintext, size_t len,
                              struct quic_key_session *session)
{
    size_t pos = 0;
    QUIC_DEBUG("parsing plaintext QUIC frames len=%zu", len);

    while (pos < len) {
        uint64_t type = quic_varint(plaintext, len, &pos);
        if (type == UINT64_MAX)
            break;

        if (type == 0x00) {
            while (pos < len && plaintext[pos] == 0)
                ++pos;
            continue;
        }
        if (type == 0x01) {
            QUIC_DEBUG("frame=PING");
            continue;
        }
        if (type == 0x06) {
            uint64_t offset = quic_varint(plaintext, len, &pos);
            uint64_t data_len = quic_varint(plaintext, len, &pos);
            if (offset == UINT64_MAX || data_len == UINT64_MAX || pos + data_len > len)
                break;
            QUIC_DEBUG("frame=CRYPTO offset=%llu len=%llu",
                       (unsigned long long)offset,
                       (unsigned long long)data_len);
            pos += (size_t)data_len;
            continue;
        }
        if (type >= 0x08 && type <= 0x0f) {
            uint64_t stream_id = quic_varint(plaintext, len, &pos);
            if (stream_id == UINT64_MAX)
                break;

            uint64_t offset = 0;
            if ((type & 0x04) != 0) {
                offset = quic_varint(plaintext, len, &pos);
                if (offset == UINT64_MAX)
                    break;
            }

            uint64_t data_len;
            if ((type & 0x02) != 0) {
                data_len = quic_varint(plaintext, len, &pos);
                if (data_len == UINT64_MAX)
                    break;
            } else {
                data_len = len - pos;
            }

            if (pos + data_len > len)
                break;

            QUIC_DEBUG("frame=STREAM stream_id=%llu offset=%llu len=%llu",
                       (unsigned long long)stream_id,
                       (unsigned long long)offset,
                       (unsigned long long)data_len);
            print_http3_fields(plaintext + pos, (size_t)data_len,
                               (int64_t)stream_id);
            pos += (size_t)data_len;
            continue;
        }

        QUIC_DEBUG("frame=unknown type=0x%llx", (unsigned long long)type);
        break;
    }
    (void)session;
}

static void quic_process_pending(void)
{
    for (size_t i = 0; i < QUIC_PENDING_MAX; ++i) {
        struct quic_pending_packet *p = &quic_pending[i];
        if (!p->active || p->decrypt_attempts >= 3)
            continue;

        bool from_server = p->src_ip == rte_cpu_to_be_32(quic_gateways[0].ip_be);
        struct quic_key_session *session = NULL;

        if ((p->data[0] & 0x80) == 0) {
            /* Prefer exact 5-tuple session correlation before relying on CID fallback. */
            for (size_t j = 0; j < QUIC_SESSION_MAX; ++j) {
                struct quic_key_session *candidate = &quic_sessions[j];
                if (!candidate->active || !candidate->have_client_random)
                    continue;
                if (from_server) {
                    if (p->src_ip == candidate->server_ip && p->dst_ip == candidate->client_ip &&
                        p->src_port == candidate->server_port && p->dst_port == candidate->client_port) {
                        session = candidate;
                        QUIC_DEBUG("session matched by 5-tuple direction=server->client");
                        break;
                    }
                } else {
                    if (p->src_ip == candidate->client_ip && p->dst_ip == candidate->server_ip &&
                        p->src_port == candidate->client_port && p->dst_port == candidate->server_port) {
                        session = candidate;
                        QUIC_DEBUG("session matched by 5-tuple direction=client->server");
                        break;
                    }
                }
            }

            if (!session) {
            for (size_t j = 0; j < QUIC_SESSION_MAX; ++j) {
                struct quic_key_session *candidate = &quic_sessions[j];
                uint8_t *expected = from_server ? candidate->client_scid : candidate->server_scid;
                uint8_t expected_len = from_server ? candidate->client_scid_len : candidate->server_scid_len;

                if (candidate->active && candidate->have_client_random && expected_len > 0 &&
                    p->len >= 1u + expected_len &&
                    memcmp(p->data + 1, expected, expected_len) == 0) {
                    session = candidate;
                    break;
                }
            }
            }
        }

        if (!session)
            continue;

        if ((from_server ? session->server_secret_len : session->client_secret_len) == 0)
            continue;

        uint8_t plaintext[QUIC_MAX_PACKET_LEN];
        size_t plaintext_len = 0;
        p->decrypt_attempts++;

        if (decrypt_quic_packet(p->data, p->len, session, from_server,
                                plaintext, &plaintext_len)) {
            parse_quic_frames(plaintext, plaintext_len, session);
            p->active = false;
            quic_pending_count--;
        }
    }

    for (size_t i = 0; i < QUIC_PENDING_MAX; ++i) {
        struct quic_pending_packet *p = &quic_pending[i];
        if (p->active && p->decrypt_attempts >= 3) {
            QUIC_DEBUG("discarding pending packet after 3 decrypt attempts len=%u", p->len);
            p->active = false;
            quic_pending_count--;
        }
    }
}
static bool decrypt_quic_packet(const uint8_t *packet, size_t packet_len,
                                struct quic_key_session *session,
                                bool from_server, uint8_t *plaintext,
                                size_t *plaintext_len)
{
    if (packet_len < 21 || (packet[0] & 0x80) != 0 || session == NULL)
        return false;

    const uint8_t *secret = from_server ? session->server_secret : session->client_secret;
    size_t secret_len = from_server ? session->server_secret_len : session->client_secret_len;
    if (secret_len == 0)
        return false;

    uint8_t dcid_len = quic_exact_dcid_len(session, from_server, packet, packet_len);
    if (dcid_len == 0)
        dcid_len = session->dcid_len;

    size_t pn_offset = 1 + dcid_len;
    if (pn_offset + 4 + 16 > packet_len)
        return false;

    QUIC_DEBUG("1-RTT decrypt attempt direction=%s dcid_len=%u packet_len=%zu",
               from_server ? "server->client" : "client->server", dcid_len, packet_len);
    QUIC_DEBUG("1-RTT raw DCID:");
    for (uint8_t i = 0; i < dcid_len; ++i)
        QUIC_DEBUG("1-RTT DCID[%02u]=0x%02x", i, packet[1 + i]);

    size_t key_len = secret_len >= 48 ? 32 : 16;
    uint8_t key[32], iv[12], hp[32], mask[16], nonce[12];
    if (!quic_hkdf_expand(secret, secret_len, "quic key", key, key_len) ||
        !quic_hkdf_expand(secret, secret_len, "quic iv", iv, sizeof(iv)) ||
        !quic_hkdf_expand(secret, secret_len, "quic hp", hp, key_len))
        return false;

    size_t sample_offset = pn_offset + 4;
    if (sample_offset + 16 > packet_len)
        return false;

    EVP_CIPHER_CTX *hpctx = EVP_CIPHER_CTX_new();
    if (!hpctx)
        return false;

    const EVP_CIPHER *hpcipher = key_len == 32 ? EVP_aes_256_ecb() : EVP_aes_128_ecb();
    int mask_len = 0;
    bool hp_ok = EVP_EncryptInit_ex(hpctx, hpcipher, NULL, hp, NULL) == 1 &&
                 EVP_CIPHER_CTX_set_padding(hpctx, 0) == 1 &&
                 EVP_EncryptUpdate(hpctx, mask, &mask_len,
                                   packet + sample_offset, 16) == 1;
    EVP_CIPHER_CTX_free(hpctx);
    if (!hp_ok)
        return false;

    uint8_t first = packet[0] ^ (mask[0] & 0x1f);
    uint8_t pn_len = (first & 0x03) + 1;
    if (pn_offset + pn_len + 16 > packet_len)
        return false;

    QUIC_DEBUG("1-RTT header aid pn_offset=%zu cid_len=%u pn_len_hint=%u first_cipher=0x%02x",
               pn_offset, dcid_len, (packet[0] & 0x03) + 1, packet[0]);

    uint8_t aad[1500];
    memcpy(aad, packet, pn_offset + pn_len);
    aad[0] = first;

    uint32_t truncated_pn = 0;
    for (uint8_t i = 0; i < pn_len; ++i) {
        aad[pn_offset + i] = packet[pn_offset + i] ^ mask[i + 1];
        truncated_pn = (truncated_pn << 8) | aad[pn_offset + i];
    }

    uint64_t largest = from_server ? session->largest_server_pn : session->largest_client_pn;
    uint64_t window = 1ULL << (8 * pn_len);
    uint64_t pn = (largest & ~(window - 1)) | truncated_pn;
    if (largest != 0) {
        if (pn + (window >> 1) <= largest)
            pn += window;
        else if (largest + (window >> 1) < pn)
            pn -= window;
    }

    const uint8_t *ciphertext = packet + pn_offset + pn_len;
    size_t ciphertext_len = packet_len - pn_offset - pn_len;
    if (ciphertext_len < 16)
        return false;

    QUIC_DEBUG("1-RTT crypto candidates: secret_len=%zu aes_gcm=%s",
               secret_len, key_len == 32 ? "aes-256-gcm" : "aes-128-gcm");
    bool decrypted = false;
    size_t plaintext_len_out = 0;

    for (int64_t delta = -64; delta <= 64 && !decrypted; ++delta) {
        int64_t candidate = (int64_t)pn + delta;
        if (candidate < 0)
            continue;

        memcpy(nonce, iv, sizeof(iv));
        for (uint8_t i = 0; i < 8; ++i)
            nonce[11 - i] ^= (uint8_t)(((uint64_t)pn >> (8 * i)) & 0xff);

        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        if (!ctx)
            break;

        const EVP_CIPHER *cipher = key_len == 32 ? EVP_aes_256_gcm() : EVP_aes_128_gcm();
        int out_len = 0, final_len = 0;
        bool ok = EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1 &&
                  EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
                  EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) == 1 &&
                  EVP_DecryptUpdate(ctx, NULL, &out_len, aad,
                                    (int)(pn_offset + pn_len)) == 1 &&
                  EVP_DecryptUpdate(ctx, plaintext, &out_len, ciphertext,
                                    (int)(ciphertext_len - 16)) == 1 &&
                  EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16,
                                      (void *)(ciphertext + ciphertext_len - 16)) == 1 &&
                  EVP_DecryptFinal_ex(ctx, plaintext + out_len, &final_len) == 1;
        EVP_CIPHER_CTX_free(ctx);

        if (ok) {
            pn = (uint64_t)candidate;
            plaintext_len_out = (size_t)(out_len + final_len);
            decrypted = true;
        }
    }

    if (!decrypted) {
        QUIC_DEBUG("1-RTT AES-GCM decrypt failed direction=%s header=0x%02x dcid_len=%u pn_len=%u truncated_pn=%u",
                   from_server ? "server->client" : "client->server",
                   packet[0], dcid_len, pn_len, truncated_pn);
        return false;
    }

    if (from_server) {
        if (pn > session->largest_server_pn)
            session->largest_server_pn = pn;
    } else if (pn > session->largest_client_pn) {
        session->largest_client_pn = pn;
    }

    *plaintext_len = plaintext_len_out;
    QUIC_DEBUG("1-RTT AES-GCM decrypt success direction=%s pn=%llu plaintext_len=%zu",
               from_server ? "server->client" : "client->server",
               (unsigned long long)pn, plaintext_len_out);
    return true;
}

/* Parse one packet, identify the 5-tuple, and update the flow state. */
static void
inspect_packet(struct rte_mbuf *mbuf, uint16_t port_id)
{
    const struct rte_ether_hdr *eth = rte_pktmbuf_mtod(mbuf, struct rte_ether_hdr *);
    const uint8_t *packet = rte_pktmbuf_mtod(mbuf, const uint8_t *);
    const uint8_t *payload = packet + sizeof(struct rte_ether_hdr);
    uint64_t now_tsc = rte_rdtsc();
    uint16_t ether_type = rte_be_to_cpu_16(eth->ether_type);
    uint8_t tcp_flags = 0;
    struct flow_key key;
    struct flow_features *flow;
    uint32_t packet_bytes = mbuf->pkt_len;
    const struct rte_ipv4_hdr *ip = NULL;
    const struct rte_ipv6_hdr *ip6 = NULL;
    const struct rte_tcp_hdr *tcp = NULL;
    const struct rte_udp_hdr *udp = NULL;
    uint8_t proto = 0;
    const uint8_t *l4 = NULL;
    uint32_t l4_offset = 0;
    uint32_t payload_len = 0;
    uint32_t ip_hlen = 0;
    uint8_t raw_tcp_flags = 0;

    (void)port_id;

    if (ether_type == RTE_ETHER_TYPE_IPV4) {
        if (packet_bytes < sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr)) {
            return;
        }

        ip = (const struct rte_ipv4_hdr *)payload;
        ip_hlen = (ip->version_ihl & 0x0f) * 4;
        if (ip_hlen < sizeof(struct rte_ipv4_hdr) || packet_bytes < sizeof(struct rte_ether_hdr) + ip_hlen) {
            return;
        }

        l4 = (const uint8_t *)ip + ip_hlen;
        proto = ip->next_proto_id;
        payload_len = packet_bytes - sizeof(struct rte_ether_hdr) - ip_hlen;

        if (proto == IPPROTO_TCP) {
            if (payload_len < sizeof(struct rte_tcp_hdr)) {
                return;
            }
            tcp = (const struct rte_tcp_hdr *)l4;
            raw_tcp_flags = tcp->tcp_flags;
            tcp_flags = raw_tcp_flags;
            l4_offset = ((uint32_t)tcp->data_off >> 4) * 4;
            if (l4_offset < sizeof(struct rte_tcp_hdr) || payload_len < l4_offset) {
                return;
            }
            payload_len = packet_bytes - sizeof(struct rte_ether_hdr) - ip_hlen - l4_offset;
            build_ipv4_key(&key, ip, tcp, NULL, proto);
        } else if (proto == IPPROTO_UDP) {
            if (payload_len < sizeof(struct rte_udp_hdr)) {
                return;
            }
            udp = (const struct rte_udp_hdr *)l4;
            l4_offset = sizeof(struct rte_udp_hdr);
            uint16_t udp_len = rte_be_to_cpu_16(udp->dgram_len);
            if (udp_len < sizeof(struct rte_udp_hdr) || udp_len > payload_len)
                return;
            payload_len = udp_len - sizeof(struct rte_udp_hdr);
            build_ipv4_key(&key, ip, NULL, udp, proto);
        } else {
            build_ipv4_key(&key, ip, NULL, NULL, proto);
        }
    } else if (ether_type == RTE_ETHER_TYPE_IPV6) {
        if (packet_bytes < sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv6_hdr)) {
            return;
        }

        ip6 = (const struct rte_ipv6_hdr *)payload;
        l4 = (const uint8_t *)ip6 + sizeof(struct rte_ipv6_hdr);
        proto = ip6->proto;
        payload_len = packet_bytes - sizeof(struct rte_ether_hdr) - sizeof(struct rte_ipv6_hdr);

        if (proto == IPPROTO_TCP) {
            if (payload_len < sizeof(struct rte_tcp_hdr)) {
                return;
            }
            tcp = (const struct rte_tcp_hdr *)l4;
            raw_tcp_flags = tcp->tcp_flags;
            tcp_flags = raw_tcp_flags;
            l4_offset = ((uint32_t)tcp->data_off >> 4) * 4;
            if (l4_offset < sizeof(struct rte_tcp_hdr) || payload_len < l4_offset) {
                return;
            }
            payload_len = packet_bytes - sizeof(struct rte_ether_hdr) - sizeof(struct rte_ipv6_hdr) - l4_offset;
            build_ipv6_key(&key, ip6, tcp, NULL, proto);
        } else if (proto == IPPROTO_UDP) {
            if (payload_len < sizeof(struct rte_udp_hdr)) {
                return;
            }
            udp = (const struct rte_udp_hdr *)l4;
            l4_offset = sizeof(struct rte_udp_hdr);
            uint16_t udp_len = rte_be_to_cpu_16(udp->dgram_len);
            if (udp_len < sizeof(struct rte_udp_hdr) || udp_len > payload_len)
                return;
            payload_len = udp_len - sizeof(struct rte_udp_hdr);
            build_ipv6_key(&key, ip6, NULL, udp, proto);
        } else {
            build_ipv6_key(&key, ip6, NULL, NULL, proto);
        }
    } else {
        return;
    }

    /* Use the DPDK hash to locate flow metadata by the 5-tuple key. */
    flow = lookup_or_create_flow(&key);
    if (flow == NULL) {
        printf("[flow] flow table full; dropping %s\n", proto_name(proto));
        return;
    }

    if (!flow->active) {
        init_flow_entry(flow, &key, now_tsc);
    }

    if (proto == IPPROTO_UDP) {
        const uint8_t *udp_payload = l4 + l4_offset;
        extract_quic_ids(flow, udp_payload, payload_len);
        if (ip != NULL && is_quic_gateway(ip, udp))
            quic_record_pending(udp_payload, payload_len,
                                ip->src_addr, ip->dst_addr,
                                udp->src_port, udp->dst_port);
    }

    if (proto == IPPROTO_TCP && (tcp_flags & (RTE_TCP_FIN_FLAG | RTE_TCP_RST_FLAG))) {
        const uint8_t *data_ptr = l4 + l4_offset;
        update_flow(flow, data_ptr, payload_len, now_tsc, tcp_flags, packet_bytes);
        close_flow(flow, "TCP FIN/RST received");
        return;
    }

    if (l4 != NULL && payload_len > 0) {
        const uint8_t *data_ptr = l4 + l4_offset;
        update_flow(flow, data_ptr, payload_len, now_tsc, tcp_flags, packet_bytes);
    } else {
        update_flow(flow, NULL, 0, now_tsc, tcp_flags, packet_bytes);
    }

}

static int
init_port(uint16_t port_id, struct rte_mempool *mp)
{
    struct rte_eth_conf port_conf = {0};
    struct rte_eth_rxconf rxconf;
    struct rte_eth_txconf txconf;
    int ret;

    ret = rte_eth_dev_configure(port_id, 1, 1, &port_conf);
    if (ret != 0) {
        rte_exit(EXIT_FAILURE, "rte_eth_dev_configure(port %u) failed: %d\n", port_id, ret);
    }

    memset(&rxconf, 0, sizeof(rxconf));
    memset(&txconf, 0, sizeof(txconf));

    ret = rte_eth_rx_queue_setup(port_id, 0, RX_DESC_DEFAULT,
                                rte_eth_dev_socket_id(port_id), &rxconf, mp);
    if (ret != 0) {
        rte_exit(EXIT_FAILURE, "rte_eth_rx_queue_setup(port %u) failed: %d\n", port_id, ret);
    }

    ret = rte_eth_tx_queue_setup(port_id, 0, TX_DESC_DEFAULT,
                                rte_eth_dev_socket_id(port_id), &txconf);
    if (ret != 0) {
        rte_exit(EXIT_FAILURE, "rte_eth_tx_queue_setup(port %u) failed: %d\n", port_id, ret);
    }

    ret = rte_eth_promiscuous_enable(port_id);
    if (ret != 0) {
        fprintf(stderr, "Enable promiscuous mode on port %u failed: %d\n", port_id, ret);
    }

    ret = rte_eth_dev_start(port_id);
    if (ret != 0) {
        rte_exit(EXIT_FAILURE, "rte_eth_dev_start(port %u) failed: %d\n", port_id, ret);
    }

    return 0;
}

static int quic_socket_init(void)
{
    struct sockaddr_un addr;

    unlink(QUIC_KEY_SOCKET_PATH);
    quic_key_fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (quic_key_fd < 0)
        return -1;

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", QUIC_KEY_SOCKET_PATH);
    if (bind(quic_key_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
        return -1;
    if (chmod(QUIC_KEY_SOCKET_PATH, 0666) < 0)
        return -1;

    printf("[quic] listening for TLS secrets on %s\n", QUIC_KEY_SOCKET_PATH);
    QUIC_DEBUG("AF_UNIX datagram socket created and chmod 0666: %s", QUIC_KEY_SOCKET_PATH);
    return 0;
}

static void quic_socket_cleanup(void)
{
    if (quic_key_fd >= 0) {
        close(quic_key_fd);
        quic_key_fd = -1;
    }
    unlink(QUIC_KEY_SOCKET_PATH);
    QUIC_DEBUG("AF_UNIX key socket closed and removed: %s", QUIC_KEY_SOCKET_PATH);
}

/* Receive bursts, run the flow feature extractor, and periodically expire stale entries. */
static void
forward_packets(void)
{
    struct rte_mbuf *rx_pkts[MAX_BURST];
    uint16_t port_id;
    uint16_t tx_port;
    uint16_t nb_rx;
    uint16_t nb_tx;
    unsigned int i;
    uint64_t now_tsc;

    while (!force_quit) {
        quic_read_keys();
        quic_process_pending();
        now_tsc = rte_rdtsc();
        if (last_gc_tsc == 0 || (now_tsc - last_gc_tsc) >= FLOW_GC_INTERVAL_TICKS * rte_get_tsc_hz()) {
            garbage_collect_flows(now_tsc);
            last_gc_tsc = now_tsc;
        }

        for (port_id = 0; port_id < APP_PORT_COUNT; ++port_id) {
            tx_port = (port_id == 0) ? 1 : 0;
            nb_rx = rte_eth_rx_burst(port_id, 0, rx_pkts, MAX_BURST);
            if (nb_rx == 0) {
                continue;
            }

            for (i = 0; i < nb_rx; ++i) {
                inspect_packet(rx_pkts[i], port_id);
            }

            nb_tx = rte_eth_tx_burst(tx_port, 0, rx_pkts, nb_rx);
            if (nb_tx < nb_rx) {
                rte_pktmbuf_free_bulk(&rx_pkts[nb_tx], nb_rx - nb_tx);
            }
        }
    }
}

/* Main entry point: start the DPDK EAL, create the flow table, and forward traffic while tracking feature events. */
int
main(int argc, char **argv)
{
    struct rte_mempool *mp;
    uint16_t port_id;
    int ret;

    signal(SIGINT, sigint_handler);
    signal(SIGTERM, sigint_handler);

    const char *debug_env = getenv("QUIC_INSPECTOR_DEBUG");
    quic_inspector_debug = debug_env != NULL && debug_env[0] != '\0';
    QUIC_DEBUG("debug enabled by QUIC_INSPECTOR_DEBUG");
    QUIC_DEBUG("gateway filter = 192.168.250.10:443");


    ret = rte_eal_init(argc, argv);
    if (ret < 0) {
        rte_exit(EXIT_FAILURE, "Error with EAL initialization\n");
    }

    mp = rte_pktmbuf_pool_create("FLOW_FEATURE_POOL",
                                 MBUF_COUNT,
                                 MBUF_CACHE_SIZE,
                                 0,
                                 RTE_MBUF_DEFAULT_BUF_SIZE,
                                 rte_socket_id());
    if (mp == NULL) {
        rte_exit(EXIT_FAILURE, "Could not create mbuf pool\n");
    }

    if (rte_eth_dev_count_avail() < APP_PORT_COUNT) {
        rte_exit(EXIT_FAILURE, "Not enough Ethernet ports, need at least %d\n", APP_PORT_COUNT);
    }

    ret = create_flow_hash();
    if (ret < 0) {
        rte_exit(EXIT_FAILURE, "Flow hash creation failed\n");
    }

    for (port_id = 0; port_id < APP_PORT_COUNT; ++port_id) {
        ret = init_port(port_id, mp);
        if (ret != 0) {
            rte_exit(EXIT_FAILURE, "Port initialization failed for port %u\n", port_id);
        }
    }

    ret = quic_socket_init();
    if (ret < 0) {
        rte_exit(EXIT_FAILURE, "QUIC key socket initialization failed\n");
    }

    printf("flow_feature_extractor running. Tracking flows and reporting events at 20 packets, 2s idle expiry, and FIN closure.\n");
    forward_packets();
    cleanup_vhost_sockets();
    rte_hash_free(flow_hash);
    quic_socket_cleanup();

    return 0;
}
