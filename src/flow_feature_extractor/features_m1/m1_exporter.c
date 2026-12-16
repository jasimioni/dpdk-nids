#include "m1_exporter.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <rte_branch_prediction.h>
#include <rte_lcore.h>
#include <rte_malloc.h>
#include <rte_mempool.h>
#include <rte_pause.h>
#include <rte_ring.h>

const char m1_pkt_csv_header[] =
    "timestamp_ns,src_ip,dst_ip,src_port,dst_port,ip_version,ip_proto,ip_ttl,udp_len,direction,is_valid_quic,is_gquic,header_form,fixed_bit,spin_bit,quic_version,pkt_type,dcid_len,scid_len,token_len,coalesced_pkt_count,trailing_bytes_after_length,initial_under_1200,invalid_cid_len,malformed_varint,truncated_header,non_quic_on_udp443,nested_ip_tcp_udp_sig,header_entropy,payload_hash64,has_sni,has_psk_ext,has_post_hs_auth,has_fallback_scsv,missing_mandatory_tp,forbidden_frame_in_initial,crypto_offset_overlap,has_app_close_0x1d";

const char m1_flow_csv_header[] =
    "emitted_ns,flow_id,client_ip,server_ip,client_ip_version,flow_duration_us,pkts_c2s,pkts_s2c,bytes_c2s,bytes_s2c,bytes_pre_hs_c2s,bytes_pre_hs_s2c,amplification_ratio_pre_hs,pkts_ratio_s2c_c2s,cnt_initial,cnt_0rtt,cnt_handshake,cnt_1rtt,cnt_retry,cnt_vn,cnt_coalesced_total,cnt_malformed,pkt_len_mean_c2s,pkt_len_var_c2s,pkt_len_min_c2s,pkt_len_max_c2s,pkt_len_mean_s2c,pkt_len_var_s2c,pkt_len_min_s2c,pkt_len_max_s2c,iat_mean_us_c2s,iat_var_us_c2s,iat_min_us_c2s,iat_max_us_c2s,iat_mean_us_s2c,iat_var_us_s2c,iat_min_us_s2c,iat_max_us_s2c,initial_to_srv_resp_us,handshake_completed,dropped_shortly_after_hs,ip_migration_count,distinct_src_ips,distinct_src_ip_values,ttl_min_c2s,ttl_max_c2s,ttl_min_s2c,ttl_max_s2c,ttl_divergence_count,conflicting_initial_resp_count,dup_0rtt_payload_count,token_present,spin_bit_transitions,table_full_drops,close_reason";

const char m1_agg_csv_header[] =
    "window_start_ns,window_end_ns,window_sec,scope,ip_version,src_ip,dst_ip,packets,distinct_dst_ports_udp,distinct_dst_ports_tcp,distinct_dst_ips,udp_unreplied_ratio,non_quic_udp443_pps,initial_pps,total_udp443_pps,initial_under_1200_pps,distinct_src_ips_count,distinct_dcids_count,ratio_hs_to_initial,ratio_1rtt_to_initial,retry_pps,avg_amplification_ratio_pre_hs,concurrent_0rtt_dcids,ratio_0rtt_to_total,parallel_short_hs_drops_30s,wave_burst_count_60s,new_initial_rate_per_src,dcid_reuse_across_flows_count,distinct_scids_received_per_src,ratio_sessions_without_1rtt,short_aborted_hs_burst_count,quic_fail_to_tcp443_count,udp_to_unexpected_tcp_resp_count,concurrent_tcp_syn_pps,concurrent_icmp_pps,dual_role_same_host_flows,avg_server_resp_latency_us";

typedef enum m1_record_type {
    M1_RECORD_PKT = 1,
    M1_RECORD_FLOW,
    M1_RECORD_AGG
} m1_record_type_t;

typedef struct m1_export_record {
    uint8_t type;
    union {
        m1_pkt_features_t pkt;
        m1_flow_features_t flow;
        m1_agg_features_t agg;
    } data;
} m1_export_record_t;

struct m1_exporter {
    struct rte_ring *pkt_ring;
    struct rte_ring *flow_ring;
    struct rte_ring *agg_ring;
    struct rte_mempool *record_pool;
    FILE *pkt_file;
    FILE *flow_file;
    FILE *agg_file;
    unsigned int worker_lcore;
    _Atomic int running;
    _Atomic int started;
    _Atomic uint64_t enqueued;
    _Atomic uint64_t written;
    _Atomic uint64_t dropped_ring_full;
    _Atomic uint64_t dropped_pool_empty;
} __rte_cache_aligned;

static const char *
m1_ip(const uint8_t bytes[16], uint8_t version, char out[INET6_ADDRSTRLEN])
{
    int af = version == 6 ? AF_INET6 : AF_INET;
    if (inet_ntop(af, bytes, out, INET6_ADDRSTRLEN) == NULL)
        snprintf(out, INET6_ADDRSTRLEN, "invalid");
    return out;
}

static const char *
m1_optional_ip(const uint8_t bytes[16], uint8_t version,
                char out[INET6_ADDRSTRLEN])
{
    if (version != 4 && version != 6) {
        out[0] = '\0';
        return out;
    }
    return m1_ip(bytes, version, out);
}

static void
m1_write_pkt(FILE *file, const m1_pkt_features_t *f)
{
    char src[INET6_ADDRSTRLEN];
    char dst[INET6_ADDRSTRLEN];
    fprintf(file,
        "%llu,%s,%s,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%llu,%u,%u,%u,%u,%u,%u,%u,%u,%.8f,%llu,%u,%u,%u,%u,%u,%u,%u,%u\n",
        (unsigned long long)f->timestamp_ns,
        m1_ip(f->src_ip, f->ip_version, src),
        m1_ip(f->dst_ip, f->ip_version, dst),
        f->src_port, f->dst_port, f->ip_version, f->ip_proto, f->ip_ttl,
        f->udp_len, f->direction, f->is_valid_quic, f->is_gquic,
        f->header_form, f->fixed_bit, f->spin_bit, f->quic_version,
        f->pkt_type, f->dcid_len, f->scid_len,
        (unsigned long long)f->token_len, f->coalesced_pkt_count,
        f->trailing_bytes_after_length, f->initial_under_1200,
        f->invalid_cid_len, f->malformed_varint, f->truncated_header,
        f->non_quic_on_udp443, f->nested_ip_tcp_udp_sig, f->header_entropy,
        (unsigned long long)f->payload_hash64, f->has_sni, f->has_psk_ext,
        f->has_post_hs_auth, f->has_fallback_scsv, f->missing_mandatory_tp,
        f->forbidden_frame_in_initial, f->crypto_offset_overlap,
        f->has_app_close_0x1d);
}

static void
m1_write_flow(FILE *file, const m1_flow_features_t *f)
{
    char client[INET6_ADDRSTRLEN];
    char server[INET6_ADDRSTRLEN];
    char ips[512];
    char one[INET6_ADDRSTRLEN];
    size_t pos = 0;
    uint32_t i;
    memset(ips, 0, sizeof(ips));
    for (i = 0; i < f->distinct_src_ips; ++i) {
        int n = snprintf(ips + pos, sizeof(ips) - pos, "%s%s", i ? "|" : "",
                         m1_ip(f->distinct_src_ip_values[i], f->client_ip_version, one));
        if (n < 0 || (size_t)n >= sizeof(ips) - pos)
            break;
        pos += (size_t)n;
    }
    fprintf(file,
        "%llu,%llu,%s,%s,%u,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%.8f,%.8f,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%.8f,%.8f,%.8f,%.8f,%.8f,%.8f,%.8f,%.8f,%.8f,%.8f,%.8f,%.8f,%.8f,%.8f,%.8f,%.8f,%llu,%u,%u,%llu,%u,\"%s\",%u,%u,%u,%u,%llu,%llu,%llu,%u,%llu,%llu,%llu\n",
        (unsigned long long)f->emitted_ns, (unsigned long long)f->flow_id,
        m1_ip(f->client_ip, f->client_ip_version, client),
        m1_optional_ip(f->server_ip, f->server_ip_version, server),
        f->client_ip_version,
        (unsigned long long)f->flow_duration_us,
        (unsigned long long)f->pkts_c2s, (unsigned long long)f->pkts_s2c,
        (unsigned long long)f->bytes_c2s, (unsigned long long)f->bytes_s2c,
        (unsigned long long)f->bytes_pre_hs_c2s,
        (unsigned long long)f->bytes_pre_hs_s2c,
        f->amplification_ratio_pre_hs, f->pkts_ratio_s2c_c2s,
        (unsigned long long)f->cnt_initial, (unsigned long long)f->cnt_0rtt,
        (unsigned long long)f->cnt_handshake, (unsigned long long)f->cnt_1rtt,
        (unsigned long long)f->cnt_retry, (unsigned long long)f->cnt_vn,
        (unsigned long long)f->cnt_coalesced_total,
        (unsigned long long)f->cnt_malformed,
        f->pkt_len_mean_c2s, f->pkt_len_var_c2s, f->pkt_len_min_c2s,
        f->pkt_len_max_c2s, f->pkt_len_mean_s2c, f->pkt_len_var_s2c,
        f->pkt_len_min_s2c, f->pkt_len_max_s2c,
        f->iat_mean_us_c2s, f->iat_var_us_c2s, f->iat_min_us_c2s,
        f->iat_max_us_c2s, f->iat_mean_us_s2c, f->iat_var_us_s2c,
        f->iat_min_us_s2c, f->iat_max_us_s2c,
        (unsigned long long)f->initial_to_srv_resp_us,
        f->handshake_completed, f->dropped_shortly_after_hs,
        (unsigned long long)f->ip_migration_count, f->distinct_src_ips, ips,
        f->ttl_min_c2s, f->ttl_max_c2s, f->ttl_min_s2c, f->ttl_max_s2c,
        (unsigned long long)f->ttl_divergence_count,
        (unsigned long long)f->conflicting_initial_resp_count,
        (unsigned long long)f->dup_0rtt_payload_count, f->token_present,
        (unsigned long long)f->spin_bit_transitions,
        (unsigned long long)f->table_full_drops,
        (unsigned long long)f->close_reason);
}

static void
m1_write_agg(FILE *file, const m1_agg_features_t *f)
{
    char src[INET6_ADDRSTRLEN];
    char dst[INET6_ADDRSTRLEN];
    fprintf(file,
        "%llu,%llu,%u,%u,%u,%s,%s,%llu,%u,%u,%u,%.8f,%.8f,%.8f,%.8f,%.8f,%u,%u,%.8f,%.8f,%.8f,%.8f,%u,%.8f,%u,%u,%.8f,%u,%u,%.8f,%u,%u,%u,%.8f,%.8f,%u,%.8f\n",
        (unsigned long long)f->window_start_ns,
        (unsigned long long)f->window_end_ns, f->window_sec, f->scope,
        f->ip_version, m1_ip(f->src_ip, f->ip_version, src),
        m1_ip(f->dst_ip, f->ip_version, dst),
        (unsigned long long)f->packets, f->distinct_dst_ports_udp,
        f->distinct_dst_ports_tcp, f->distinct_dst_ips,
        f->udp_unreplied_ratio, f->non_quic_udp443_pps, f->initial_pps,
        f->total_udp443_pps, f->initial_under_1200_pps,
        f->distinct_src_ips_count, f->distinct_dcids_count,
        f->ratio_hs_to_initial, f->ratio_1rtt_to_initial, f->retry_pps,
        f->avg_amplification_ratio_pre_hs, f->concurrent_0rtt_dcids,
        f->ratio_0rtt_to_total, f->parallel_short_hs_drops_30s,
        f->wave_burst_count_60s, f->new_initial_rate_per_src,
        f->dcid_reuse_across_flows_count, f->distinct_scids_received_per_src,
        f->ratio_sessions_without_1rtt, f->short_aborted_hs_burst_count,
        f->quic_fail_to_tcp443_count, f->udp_to_unexpected_tcp_resp_count,
        f->concurrent_tcp_syn_pps, f->concurrent_icmp_pps,
        f->dual_role_same_host_flows, f->avg_server_resp_latency_us);
}

static int
m1_drain_ring(m1_exporter_t *e, struct rte_ring *ring, uint32_t max)
{
    uint32_t n = 0;
    void *ptr;
    if (ring == NULL)
        return 0;
    while (n < max && rte_ring_dequeue(ring, &ptr) == 0) {
        m1_export_record_t *record = ptr;
        if (record->type == M1_RECORD_PKT)
            m1_write_pkt(e->pkt_file, &record->data.pkt);
        else if (record->type == M1_RECORD_FLOW)
            m1_write_flow(e->flow_file, &record->data.flow);
        else if (record->type == M1_RECORD_AGG)
            m1_write_agg(e->agg_file, &record->data.agg);
        rte_mempool_put(e->record_pool, record);
        atomic_fetch_add_explicit(&e->written, 1, memory_order_relaxed);
        n++;
    }
    return (int)n;
}

static int
m1_export_worker(void *opaque)
{
    m1_exporter_t *e = opaque;
    while (atomic_load_explicit(&e->running, memory_order_acquire)) {
        uint32_t done = 0;
        done += (uint32_t)m1_drain_ring(e, e->pkt_ring, M1_EXPORT_BURST);
        done += (uint32_t)m1_drain_ring(e, e->flow_ring, M1_EXPORT_BURST);
        done += (uint32_t)m1_drain_ring(e, e->agg_ring, M1_EXPORT_BURST);
        if (done == 0)
            rte_pause();
    }
    m1_drain_ring(e, e->pkt_ring, UINT32_MAX);
    m1_drain_ring(e, e->flow_ring, UINT32_MAX);
    m1_drain_ring(e, e->agg_ring, UINT32_MAX);
    if (e->pkt_file != NULL) fflush(e->pkt_file);
    if (e->flow_file != NULL) fflush(e->flow_file);
    if (e->agg_file != NULL) fflush(e->agg_file);
    return 0;
}

static int
m1_open_files(m1_exporter_t *e, const m1_config_t *cfg)
{
    char path[512];
    struct stat st;
    if (stat(cfg->export_dir, &st) != 0 && mkdir(cfg->export_dir, 0750) != 0 &&
        errno != EEXIST)
        return -1;
    if (cfg->enabled_modules & M1_MOD_PKT) {
        if (snprintf(path, sizeof(path), "%s/m1_packets.csv", cfg->export_dir) >=
            (int)sizeof(path) || (e->pkt_file = fopen(path, "w")) == NULL)
            return -1;
        setvbuf(e->pkt_file, NULL, _IOLBF, 0);
        fprintf(e->pkt_file, "%s\n", m1_pkt_csv_header);
    }
    if (cfg->enabled_modules & M1_MOD_FLOW_CID) {
        if (snprintf(path, sizeof(path), "%s/m1_flows.csv", cfg->export_dir) >=
            (int)sizeof(path) || (e->flow_file = fopen(path, "w")) == NULL)
            return -1;
        setvbuf(e->flow_file, NULL, _IOLBF, 0);
        fprintf(e->flow_file, "%s\n", m1_flow_csv_header);
    }
    if (cfg->enabled_modules & M1_MOD_AGG_NOCID) {
        if (snprintf(path, sizeof(path), "%s/m1_aggregates.csv", cfg->export_dir) >=
            (int)sizeof(path) || (e->agg_file = fopen(path, "w")) == NULL)
            return -1;
        setvbuf(e->agg_file, NULL, _IOLBF, 0);
        fprintf(e->agg_file, "%s\n", m1_agg_csv_header);
    }
    return 0;
}

m1_exporter_t *
m1_exporter_init(const m1_config_t *cfg, int socket_id)
{
    m1_exporter_t *e;
    uint32_t active = 0;
    if (cfg == NULL ||
        !(cfg->enabled_modules & (M1_MOD_PKT | M1_MOD_FLOW_CID | M1_MOD_AGG_NOCID)))
        return NULL;
    active += (cfg->enabled_modules & M1_MOD_PKT) != 0;
    active += (cfg->enabled_modules & M1_MOD_FLOW_CID) != 0;
    active += (cfg->enabled_modules & M1_MOD_AGG_NOCID) != 0;
    e = rte_zmalloc_socket("m1_exporter", sizeof(*e), RTE_CACHE_LINE_SIZE,
                           socket_id);
    if (e == NULL)
        return NULL;
    e->worker_lcore = UINT32_MAX;
    e->record_pool = rte_mempool_create("m1_export_records",
        M1_EXPORT_RING_SIZE * active, sizeof(m1_export_record_t), 0, 0,
        NULL, NULL, NULL, NULL, socket_id, 0);
    if (cfg->enabled_modules & M1_MOD_PKT)
        e->pkt_ring = rte_ring_create("m1_pkt_ring", M1_EXPORT_RING_SIZE,
            socket_id, RING_F_SC_DEQ);
    if (cfg->enabled_modules & M1_MOD_FLOW_CID)
        e->flow_ring = rte_ring_create("m1_flow_ring", M1_EXPORT_RING_SIZE,
            socket_id, RING_F_SC_DEQ);
    if (cfg->enabled_modules & M1_MOD_AGG_NOCID)
        e->agg_ring = rte_ring_create("m1_agg_ring", M1_EXPORT_RING_SIZE,
            socket_id, RING_F_SC_DEQ);
    if (e->record_pool == NULL ||
        ((cfg->enabled_modules & M1_MOD_PKT) && e->pkt_ring == NULL) ||
        ((cfg->enabled_modules & M1_MOD_FLOW_CID) && e->flow_ring == NULL) ||
        ((cfg->enabled_modules & M1_MOD_AGG_NOCID) && e->agg_ring == NULL) ||
        m1_open_files(e, cfg) != 0) {
        m1_exporter_destroy(e);
        return NULL;
    }
    return e;
}

int
m1_exporter_start(m1_exporter_t *e)
{
    unsigned int lcore;
    if (e == NULL)
        return -1;
    lcore = rte_get_next_lcore(rte_lcore_id(), 1, 0);
    if (lcore >= RTE_MAX_LCORE)
        return 0;
    atomic_store_explicit(&e->running, 1, memory_order_release);
    if (rte_eal_remote_launch(m1_export_worker, e, lcore) != 0) {
        atomic_store_explicit(&e->running, 0, memory_order_release);
        return -1;
    }
    e->worker_lcore = lcore;
    atomic_store_explicit(&e->started, 1, memory_order_release);
    return 0;
}

void
m1_exporter_stop(m1_exporter_t *e)
{
    if (e == NULL)
        return;
    atomic_store_explicit(&e->running, 0, memory_order_release);
    if (e->worker_lcore < RTE_MAX_LCORE &&
        atomic_load_explicit(&e->started, memory_order_acquire)) {
        (void)rte_eal_wait_lcore(e->worker_lcore);
    } else {
        m1_drain_ring(e, e->pkt_ring, UINT32_MAX);
        m1_drain_ring(e, e->flow_ring, UINT32_MAX);
        m1_drain_ring(e, e->agg_ring, UINT32_MAX);
    }
    atomic_store_explicit(&e->started, 0, memory_order_release);
}

void
m1_exporter_destroy(m1_exporter_t *e)
{
    if (e == NULL)
        return;
    if (e->pkt_file != NULL) fclose(e->pkt_file);
    if (e->flow_file != NULL) fclose(e->flow_file);
    if (e->agg_file != NULL) fclose(e->agg_file);
    if (e->pkt_ring != NULL) rte_ring_free(e->pkt_ring);
    if (e->flow_ring != NULL) rte_ring_free(e->flow_ring);
    if (e->agg_ring != NULL) rte_ring_free(e->agg_ring);
    if (e->record_pool != NULL) rte_mempool_free(e->record_pool);
    rte_free(e);
}

static int
m1_enqueue(m1_exporter_t *e, struct rte_ring *ring, m1_record_type_t type,
           const void *data, size_t size)
{
    m1_export_record_t *record;
    if (unlikely(e == NULL || ring == NULL))
        return -1;
    if (rte_mempool_get(e->record_pool, (void **)&record) != 0) {
        atomic_fetch_add_explicit(&e->dropped_pool_empty, 1, memory_order_relaxed);
        return -1;
    }
    record->type = (uint8_t)type;
    memcpy(&record->data, data, size);
    if (rte_ring_enqueue(ring, record) != 0) {
        rte_mempool_put(e->record_pool, record);
        atomic_fetch_add_explicit(&e->dropped_ring_full, 1, memory_order_relaxed);
        return -1;
    }
    atomic_fetch_add_explicit(&e->enqueued, 1, memory_order_relaxed);
    return 0;
}

int
m1_exporter_enqueue_pkt(m1_exporter_t *e, const m1_pkt_features_t *f)
{
    return e != NULL && f != NULL ?
        m1_enqueue(e, e->pkt_ring, M1_RECORD_PKT, f, sizeof(*f)) : -1;
}

int
m1_exporter_enqueue_flow(m1_exporter_t *e, const m1_flow_features_t *f)
{
    return e != NULL && f != NULL ?
        m1_enqueue(e, e->flow_ring, M1_RECORD_FLOW, f, sizeof(*f)) : -1;
}

int
m1_exporter_enqueue_agg(m1_exporter_t *e, const m1_agg_features_t *f)
{
    return e != NULL && f != NULL ?
        m1_enqueue(e, e->agg_ring, M1_RECORD_AGG, f, sizeof(*f)) : -1;
}

void
m1_exporter_drain_control(m1_exporter_t *e, uint32_t max_records)
{
    uint32_t share;
    if (e == NULL || atomic_load_explicit(&e->started, memory_order_acquire))
        return;
    share = max_records / 3u;
    if (share == 0)
        share = 1;
    m1_drain_ring(e, e->pkt_ring, share);
    m1_drain_ring(e, e->flow_ring, share);
    m1_drain_ring(e, e->agg_ring, share);
}

void
m1_exporter_get_stats(const m1_exporter_t *e, m1_export_stats_t *stats)
{
    if (e == NULL || stats == NULL)
        return;
    stats->enqueued = atomic_load_explicit(&e->enqueued, memory_order_relaxed);
    stats->written = atomic_load_explicit(&e->written, memory_order_relaxed);
    stats->dropped_ring_full = atomic_load_explicit(&e->dropped_ring_full,
                                                     memory_order_relaxed);
    stats->dropped_pool_empty = atomic_load_explicit(&e->dropped_pool_empty,
                                                      memory_order_relaxed);
}
