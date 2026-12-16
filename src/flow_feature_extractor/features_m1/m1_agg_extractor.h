#ifndef M1_AGG_EXTRACTOR_H
#define M1_AGG_EXTRACTOR_H

#include <stdint.h>
#include "m1_config.h"
#include "m1_flow_extractor.h"
#include "m1_pkt_extractor.h"
#include "m1_quic_parser.h"

typedef enum m1_agg_scope {
    M1_AGG_SCOPE_SRC = 1,
    M1_AGG_SCOPE_DST,
    M1_AGG_SCOPE_PAIR
} m1_agg_scope_t;

typedef struct m1_agg_features {
    uint64_t window_start_ns;
    uint64_t window_end_ns;
    uint32_t window_sec;
    uint8_t scope;
    uint8_t ip_version;
    uint8_t src_ip[16];
    uint8_t dst_ip[16];
    uint64_t packets;
    uint32_t distinct_dst_ports_udp;
    uint32_t distinct_dst_ports_tcp;
    uint32_t distinct_dst_ips;
    double udp_unreplied_ratio;
    double non_quic_udp443_pps;
    double initial_pps;
    double total_udp443_pps;
    double initial_under_1200_pps;
    uint32_t distinct_src_ips_count;
    uint32_t distinct_dcids_count;
    double ratio_hs_to_initial;
    double ratio_1rtt_to_initial;
    double retry_pps;
    double avg_amplification_ratio_pre_hs;
    uint32_t concurrent_0rtt_dcids;
    double ratio_0rtt_to_total;
    uint32_t parallel_short_hs_drops_30s;
    uint32_t wave_burst_count_60s;
    double new_initial_rate_per_src;
    uint32_t dcid_reuse_across_flows_count;
    uint32_t distinct_scids_received_per_src;
    double ratio_sessions_without_1rtt;
    uint32_t short_aborted_hs_burst_count;
    uint32_t quic_fail_to_tcp443_count;
    uint32_t udp_to_unexpected_tcp_resp_count;
    double concurrent_tcp_syn_pps;
    double concurrent_icmp_pps;
    uint32_t dual_role_same_host_flows;
    double avg_server_resp_latency_us;
} m1_agg_features_t;

struct m1_agg_state;
typedef struct m1_agg_state m1_agg_state_t;
typedef void (*m1_agg_emit_cb_t)(void *opaque,
                                 const m1_agg_features_t *features);

m1_agg_state_t *m1_agg_init(const m1_config_t *cfg, uint64_t tsc_hz,
                            m1_agg_emit_cb_t emit, void *emit_opaque);
void m1_agg_destroy(m1_agg_state_t *state);
void m1_agg_process(m1_agg_state_t *state, const m1_packet_view_t *view,
                    const m1_pkt_features_t *pkt, uint64_t now_tsc);
void m1_agg_periodic(m1_agg_state_t *state, uint64_t now_tsc);
void m1_agg_flow_closed(m1_agg_state_t *state,
                        const m1_flow_features_t *flow, uint64_t now_tsc);

#endif
