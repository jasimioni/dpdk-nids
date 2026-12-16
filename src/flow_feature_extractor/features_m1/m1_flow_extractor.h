#ifndef M1_FLOW_EXTRACTOR_H
#define M1_FLOW_EXTRACTOR_H

#include <stdint.h>
#include "m1_config.h"
#include "m1_pkt_extractor.h"
#include "m1_quic_parser.h"

typedef struct m1_online_stats {
    uint64_t count;
    double mean;
    double m2;
    double min;
    double max;
} m1_online_stats_t;

typedef struct m1_flow_features {
    uint64_t emitted_ns;
    uint64_t flow_id;
    uint8_t client_ip[16];
    uint8_t server_ip[16];
    uint8_t client_ip_version;
    uint8_t server_ip_version;
    uint64_t flow_duration_us;
    uint64_t pkts_c2s;
    uint64_t pkts_s2c;
    uint64_t bytes_c2s;
    uint64_t bytes_s2c;
    uint64_t bytes_pre_hs_c2s;
    uint64_t bytes_pre_hs_s2c;
    double amplification_ratio_pre_hs;
    double pkts_ratio_s2c_c2s;
    uint64_t cnt_initial;
    uint64_t cnt_0rtt;
    uint64_t cnt_handshake;
    uint64_t cnt_1rtt;
    uint64_t cnt_retry;
    uint64_t cnt_vn;
    uint64_t cnt_coalesced_total;
    uint64_t cnt_malformed;
    double pkt_len_mean_c2s;
    double pkt_len_var_c2s;
    double pkt_len_min_c2s;
    double pkt_len_max_c2s;
    double pkt_len_mean_s2c;
    double pkt_len_var_s2c;
    double pkt_len_min_s2c;
    double pkt_len_max_s2c;
    double iat_mean_us_c2s;
    double iat_var_us_c2s;
    double iat_min_us_c2s;
    double iat_max_us_c2s;
    double iat_mean_us_s2c;
    double iat_var_us_s2c;
    double iat_min_us_s2c;
    double iat_max_us_s2c;
    uint64_t initial_to_srv_resp_us;
    uint8_t handshake_completed;
    uint8_t dropped_shortly_after_hs;
    uint64_t ip_migration_count;
    uint8_t distinct_src_ips;
    uint8_t distinct_src_ip_values[M1_DISTINCT_IP_CAP][16];
    uint8_t ttl_min_c2s;
    uint8_t ttl_max_c2s;
    uint8_t ttl_min_s2c;
    uint8_t ttl_max_s2c;
    uint64_t ttl_divergence_count;
    uint64_t conflicting_initial_resp_count;
    uint64_t dup_0rtt_payload_count;
    uint8_t token_present;
    uint64_t spin_bit_transitions;
    uint64_t table_full_drops;
    uint64_t close_reason;
} m1_flow_features_t;

struct m1_flow_state;
typedef struct m1_flow_state m1_flow_state_t;
typedef void (*m1_flow_emit_cb_t)(void *opaque,
                                  const m1_flow_features_t *features);

m1_flow_state_t *m1_flow_init(const m1_config_t *cfg,
                              uint64_t tsc_hz,
                              m1_flow_emit_cb_t emit,
                              void *emit_opaque);
void m1_flow_destroy(m1_flow_state_t *state);
void m1_flow_process(m1_flow_state_t *state, const m1_packet_view_t *view,
                     const m1_pkt_features_t *pkt, uint64_t now_tsc);
void m1_flow_periodic(m1_flow_state_t *state, uint64_t now_tsc);

#endif
