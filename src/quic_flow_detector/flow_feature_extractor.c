#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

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
            payload_len = packet_bytes - sizeof(struct rte_ether_hdr) - ip_hlen - l4_offset;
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
            payload_len = packet_bytes - sizeof(struct rte_ether_hdr) - sizeof(struct rte_ipv6_hdr) - l4_offset;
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
        extract_quic_ids(flow, l4 + (l4_offset > 0 ? l4_offset : 0), payload_len);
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

    printf("flow_feature_extractor running. Tracking flows and reporting events at 20 packets, 2s idle expiry, and FIN closure.\n");
    forward_packets();
    cleanup_vhost_sockets();
    rte_hash_free(flow_hash);

    return 0;
}
