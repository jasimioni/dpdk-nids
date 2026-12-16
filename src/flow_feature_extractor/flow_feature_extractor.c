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

#include "features_m1/m1_pipeline.h"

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
static m1_ctx_t *m1_ctx;

#if 0
static uint64_t flow_idle_ticks(void)
{
    return FLOW_IDLE_TIMEOUT_TICKS * rte_get_tsc_hz();
}

static int __attribute__((unused))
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
#endif /* legacy prototype table helpers */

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

static void
sigint_handler(int signo)
{
    (void)signo;
    force_quit = true;
}

#if 0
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
static void __attribute__((unused))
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

#endif
/* Parse one packet, identify the 5-tuple, and update the flow state. */
static void
inspect_packet(struct rte_mbuf *mbuf, uint16_t port_id)
{
    (void)port_id;
    m1_process_packet(m1_ctx, mbuf, rte_rdtsc());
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
            m1_periodic_flush(m1_ctx, now_tsc);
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
    m1_config_t m1_cfg;
    m1_export_stats_t export_stats;
    int eal_argc;
    int ret;

    signal(SIGINT, sigint_handler);
    signal(SIGTERM, sigint_handler);

    ret = rte_eal_init(argc, argv);
    if (ret < 0) {
        rte_exit(EXIT_FAILURE, "Error with EAL initialization\n");
    }
    eal_argc = ret;
    m1_config_defaults(&m1_cfg);
    argc -= eal_argc;
    argv += eal_argc;
    ret = m1_config_parse_app_args(&m1_cfg, argc, argv);
    if (ret > 0)
        return 0;
    if (ret < 0)
        rte_exit(EXIT_FAILURE, "Invalid Mode 1 command-line options; use --m1-help\n");
    m1_ctx = m1_init(&m1_cfg);
    if (m1_ctx == NULL)
        rte_exit(EXIT_FAILURE, "Mode 1 pipeline initialization failed\n");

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

    for (port_id = 0; port_id < APP_PORT_COUNT; ++port_id) {
        ret = init_port(port_id, mp);
        if (ret != 0) {
            rte_exit(EXIT_FAILURE, "Port initialization failed for port %u\n", port_id);
        }
    }

    printf("flow_feature_extractor running: Mode 1 modules=0x%08x, CSV directory=%s\n",
           m1_cfg.enabled_modules, m1_cfg.export_dir);
    forward_packets();
    for (port_id = 0; port_id < APP_PORT_COUNT; ++port_id)
        (void)rte_eth_dev_stop(port_id);
    m1_get_export_stats(m1_ctx, &export_stats);
    m1_destroy(m1_ctx);
    printf("Mode 1 export: enqueued=%llu written=%llu ring_drops=%llu pool_drops=%llu\n",
           (unsigned long long)export_stats.enqueued,
           (unsigned long long)export_stats.written,
           (unsigned long long)export_stats.dropped_ring_full,
           (unsigned long long)export_stats.dropped_pool_empty);
    m1_ctx = NULL;
    cleanup_vhost_sockets();
    (void)rte_eal_cleanup();

    return 0;
}
