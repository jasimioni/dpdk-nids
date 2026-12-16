#include "m1_agg_extractor.h"

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include <rte_branch_prediction.h>
#include <rte_common.h>
#include <rte_malloc.h>
#include <rte_pause.h>
#include <rte_tcp.h>

#define M1_SKETCH_CAP 64u
#define M1_WINDOW_COUNT 3u

typedef struct m1_agg_key {
    uint8_t scope;
    uint8_t ip_version;
    uint8_t src[16];
    uint8_t dst[16];
} m1_agg_key_t;

typedef struct m1_agg_entry {
    bool active;
    m1_agg_key_t key;
    uint64_t start_tsc;
    uint64_t packets;
    uint64_t udp_packets;
    uint64_t udp_s2c_packets;
    uint64_t udp443;
    uint64_t non_quic_udp443;
    uint64_t initial;
    uint64_t under1200;
    uint64_t handshake;
    uint64_t one_rtt;
    uint64_t retry;
    uint64_t zero_rtt;
    uint64_t tcp_syn;
    uint64_t icmp;
    uint16_t udp_ports[M1_SKETCH_CAP];
    uint16_t tcp_ports[M1_SKETCH_CAP];
    uint64_t dst_ips[M1_SKETCH_CAP];
    uint64_t src_ips[M1_SKETCH_CAP];
    uint64_t dcids[M1_SKETCH_CAP];
    uint64_t scids[M1_SKETCH_CAP];
    uint64_t zero_rtt_dcids[M1_SKETCH_CAP];
    uint16_t udp_port_count;
    uint16_t tcp_port_count;
    uint16_t dst_ip_count;
    uint16_t src_ip_count;
    uint16_t dcid_count;
    uint16_t scid_count;
    uint16_t zero_rtt_dcid_count;
    uint64_t dcid_reuse;
    uint64_t quic_fail_tsc;
    uint64_t unexpected_udp_tsc;
    uint64_t downgrade;
    uint64_t unexpected_tcp;
    uint64_t short_drops;
    uint64_t aborted_hs;
    uint64_t closed_without_1rtt;
    uint64_t closed_flows;
    uint64_t wave_bursts;
    double amp_sum;
    uint64_t amp_count;
    uint64_t latency_sum;
    uint64_t latency_count;
    bool has_client_role;
    bool has_server_role;
} __rte_cache_aligned m1_agg_entry_t;

typedef struct m1_agg_window {
    uint32_t seconds;
    m1_agg_entry_t *entries;
} m1_agg_window_t;

struct m1_agg_state {
    const m1_config_t *cfg;
    uint64_t tsc_hz;
    m1_agg_emit_cb_t emit;
    void *emit_opaque;
    m1_agg_window_t windows[M1_WINDOW_COUNT];
} __rte_cache_aligned;

static uint64_t
m1_hash_bytes(const uint8_t *p, uint32_t len)
{
    uint64_t h = UINT64_C(1469598103934665603);
    uint32_t i;
    for (i = 0; i < len; ++i) {
        h ^= p[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

static uint64_t
m1_ns(const m1_agg_state_t *state, uint64_t tsc)
{
    return state->tsc_hz ?
        (uint64_t)((__uint128_t)tsc * UINT64_C(1000000000) / state->tsc_hz) : 0;
}

static uint32_t
m1_bucket(const m1_agg_key_t *key)
{
    return (uint32_t)m1_hash_bytes((const uint8_t *)key, sizeof(*key)) &
           (M1_AGG_CAPACITY - 1u);
}

static bool
m1_key_equal(const m1_agg_key_t *a, const m1_agg_key_t *b)
{
    return memcmp(a, b, sizeof(*a)) == 0;
}

static void
m1_init_key(m1_agg_key_t *key, uint8_t scope, uint8_t version,
            const uint8_t *src, const uint8_t *dst)
{
    memset(key, 0, sizeof(*key));
    key->scope = scope;
    key->ip_version = version;
    if (src != NULL)
        memcpy(key->src, src, 16);
    if (dst != NULL)
        memcpy(key->dst, dst, 16);
}

static bool
m1_add_u16(uint16_t *set, uint16_t *count, uint16_t value)
{
    uint16_t i;
    for (i = 0; i < *count; ++i)
        if (set[i] == value)
            return false;
    if (*count >= M1_SKETCH_CAP)
        return false;
    set[(*count)++] = value;
    return true;
}

static bool
m1_add_u64(uint64_t *set, uint16_t *count, uint64_t value)
{
    uint16_t i;
    for (i = 0; i < *count; ++i)
        if (set[i] == value)
            return false;
    if (*count >= M1_SKETCH_CAP)
        return false;
    set[(*count)++] = value;
    return true;
}

static m1_agg_entry_t *
m1_find_slot(m1_agg_window_t *window, const m1_agg_key_t *key,
             bool create)
{
    uint32_t start = m1_bucket(key);
    uint32_t i;
    for (i = 0; i < M1_AGG_CAPACITY; ++i) {
        uint32_t index = (start + i) & (M1_AGG_CAPACITY - 1u);
        m1_agg_entry_t *entry = &window->entries[index];
        if (entry->active && m1_key_equal(&entry->key, key))
            return entry;
        if (!entry->active && create) {
            entry->key = *key;
            return entry;
        }
    }
    return NULL;
}

static void
m1_emit_window(m1_agg_state_t *state, m1_agg_window_t *window,
               m1_agg_entry_t *entry, uint64_t now_tsc)
{
    m1_agg_features_t out;
    double seconds = (double)window->seconds;
    if (!entry->active || state->emit == NULL)
        return;
    memset(&out, 0, sizeof(out));
    out.window_start_ns = m1_ns(state, entry->start_tsc);
    out.window_end_ns = m1_ns(state, now_tsc);
    out.window_sec = window->seconds;
    out.scope = entry->key.scope;
    out.ip_version = entry->key.ip_version;
    memcpy(out.src_ip, entry->key.src, 16);
    memcpy(out.dst_ip, entry->key.dst, 16);
    out.packets = entry->packets;
    out.distinct_dst_ports_udp = entry->udp_port_count;
    out.distinct_dst_ports_tcp = entry->tcp_port_count;
    out.distinct_dst_ips = entry->dst_ip_count;
    out.udp_unreplied_ratio = entry->udp_packets ?
        1.0 - (double)entry->udp_s2c_packets / (double)entry->udp_packets : 0.0;
    if (out.udp_unreplied_ratio < 0.0) out.udp_unreplied_ratio = 0.0;
    out.non_quic_udp443_pps = (double)entry->non_quic_udp443 / seconds;
    out.initial_pps = (double)entry->initial / seconds;
    out.total_udp443_pps = (double)entry->udp443 / seconds;
    out.initial_under_1200_pps = (double)entry->under1200 / seconds;
    out.distinct_src_ips_count = entry->src_ip_count;
    out.distinct_dcids_count = entry->dcid_count;
    out.ratio_hs_to_initial = (double)entry->handshake /
                               (double)(entry->initial ? entry->initial : 1u);
    out.ratio_1rtt_to_initial = (double)entry->one_rtt /
                                (double)(entry->initial ? entry->initial : 1u);
    out.retry_pps = (double)entry->retry / seconds;
    out.avg_amplification_ratio_pre_hs = entry->amp_count ?
        entry->amp_sum / (double)entry->amp_count : 0.0;
    out.concurrent_0rtt_dcids = entry->zero_rtt_dcid_count;
    out.ratio_0rtt_to_total = entry->packets ?
        (double)entry->zero_rtt / (double)entry->packets : 0.0;
    out.parallel_short_hs_drops_30s = (uint32_t)entry->short_drops;
    out.wave_burst_count_60s = (uint32_t)entry->wave_bursts;
    out.new_initial_rate_per_src = (double)entry->initial / seconds;
    out.dcid_reuse_across_flows_count = (uint32_t)entry->dcid_reuse;
    out.distinct_scids_received_per_src = entry->scid_count;
    out.ratio_sessions_without_1rtt = entry->closed_flows ?
        (double)entry->closed_without_1rtt / (double)entry->closed_flows : 0.0;
    out.short_aborted_hs_burst_count = (uint32_t)entry->aborted_hs;
    out.quic_fail_to_tcp443_count = (uint32_t)entry->downgrade;
    out.udp_to_unexpected_tcp_resp_count = (uint32_t)entry->unexpected_tcp;
    out.concurrent_tcp_syn_pps = (double)entry->tcp_syn / seconds;
    out.concurrent_icmp_pps = (double)entry->icmp / seconds;
    out.dual_role_same_host_flows = entry->has_client_role && entry->has_server_role;
    out.avg_server_resp_latency_us = entry->latency_count ?
        (double)entry->latency_sum / (double)entry->latency_count : 0.0;
    state->emit(state->emit_opaque, &out);
}

static void
m1_activate_or_roll(m1_agg_state_t *state, m1_agg_window_t *window,
                    m1_agg_entry_t *entry, uint64_t now_tsc)
{
    uint64_t duration = (uint64_t)window->seconds * state->tsc_hz;
    if (!entry->active) {
        entry->active = true;
        entry->start_tsc = now_tsc;
        return;
    }
    if (now_tsc - entry->start_tsc >= duration) {
        m1_emit_window(state, window, entry, now_tsc);
        m1_agg_key_t key = entry->key;
        memset(entry, 0, sizeof(*entry));
        entry->key = key;
        entry->active = true;
        entry->start_tsc = now_tsc;
    }
}

static void
m1_update_entry(m1_agg_state_t *state, m1_agg_window_t *window,
                m1_agg_entry_t *entry, const m1_packet_view_t *view,
                const m1_pkt_features_t *pkt, uint64_t now_tsc)
{
    uint64_t src_hash = m1_hash_bytes(view->src_ip, 16);
    uint64_t dst_hash = m1_hash_bytes(view->dst_ip, 16);
    m1_activate_or_roll(state, window, entry, now_tsc);
    entry->packets++;
    m1_add_u64(entry->src_ips, &entry->src_ip_count, src_hash);
    m1_add_u64(entry->dst_ips, &entry->dst_ip_count, dst_hash);
    entry->has_client_role |= pkt->direction == M1_DIR_C2S;
    entry->has_server_role |= pkt->direction == M1_DIR_S2C;

    if (view->ip_proto == IPPROTO_UDP) {
        if (pkt->direction != M1_DIR_S2C)
            entry->udp_packets++;
        m1_add_u16(entry->udp_ports, &entry->udp_port_count, view->dst_port);
        if (view->src_port == state->cfg->quic_port ||
            view->dst_port == state->cfg->quic_port) {
            entry->udp443++;
            if (!view->quic.is_valid_quic)
                entry->non_quic_udp443++;
        }
        if (view->quic.pkt_type == M1_QUIC_INITIAL) {
            entry->initial++;
            if (pkt->initial_under_1200) entry->under1200++;
        } else if (view->quic.pkt_type == M1_QUIC_HANDSHAKE) {
            entry->handshake++;
        } else if (view->quic.pkt_type == M1_QUIC_SHORT_1RTT) {
            entry->one_rtt++;
        } else if (view->quic.pkt_type == M1_QUIC_RETRY) {
            entry->retry++;
        } else if (view->quic.pkt_type == M1_QUIC_ZERO_RTT) {
            entry->zero_rtt++;
        }
        if (view->quic.dcid_len != 0 && view->quic.dcid != NULL) {
            uint64_t h = m1_hash_bytes(view->quic.dcid, view->quic.dcid_len);
            if (!m1_add_u64(entry->dcids, &entry->dcid_count, h) &&
                view->quic.pkt_type == M1_QUIC_INITIAL)
                entry->dcid_reuse++;
            if (view->quic.pkt_type == M1_QUIC_ZERO_RTT)
                m1_add_u64(entry->zero_rtt_dcids, &entry->zero_rtt_dcid_count, h);
        }
        if (view->quic.scid_len != 0 && view->quic.scid != NULL)
            m1_add_u64(entry->scids, &entry->scid_count,
                       m1_hash_bytes(view->quic.scid, view->quic.scid_len));
        if (!view->quic.is_valid_quic ||
            view->quic.pkt_type == M1_QUIC_VERSION_NEGOTIATION ||
            view->quic.pkt_type == M1_QUIC_INITIAL)
            entry->quic_fail_tsc = now_tsc;
        if (!view->quic.is_valid_quic || view->quic.nested_ip_tcp_udp_sig)
            entry->unexpected_udp_tsc = now_tsc;
    } else if (view->ip_proto == IPPROTO_TCP) {
        m1_add_u16(entry->tcp_ports, &entry->tcp_port_count, view->dst_port);
        if (view->tcp_flags & RTE_TCP_SYN_FLAG)
            entry->tcp_syn++;
    } else if (view->ip_proto == IPPROTO_ICMP ||
               view->ip_proto == IPPROTO_ICMPV6) {
        entry->icmp++;
    }
}

static void
m1_update_reverse_correlations(m1_agg_state_t *state, m1_agg_window_t *window,
                               const m1_packet_view_t *view, uint64_t now_tsc)
{
    m1_agg_key_t key;
    m1_agg_entry_t *reverse;
    if (view->ip_proto != IPPROTO_TCP)
        return;
    m1_init_key(&key, M1_AGG_SCOPE_PAIR, view->ip_version, view->dst_ip,
                view->src_ip);
    reverse = m1_find_slot(window, &key, false);
    if (reverse == NULL || !reverse->active)
        return;
    if (view->dst_port == state->cfg->quic_port &&
        reverse->quic_fail_tsc != 0 && now_tsc >= reverse->quic_fail_tsc &&
        now_tsc - reverse->quic_fail_tsc <= 5u * state->tsc_hz)
        reverse->downgrade++;
    if (reverse->unexpected_udp_tsc != 0 && now_tsc >= reverse->unexpected_udp_tsc &&
        now_tsc - reverse->unexpected_udp_tsc <= 5u * state->tsc_hz)
        reverse->unexpected_tcp++;
}

m1_agg_state_t *
m1_agg_init(const m1_config_t *cfg, uint64_t tsc_hz,
            m1_agg_emit_cb_t emit, void *emit_opaque)
{
    m1_agg_state_t *state;
    const uint32_t seconds[M1_WINDOW_COUNT] = {
        cfg != NULL ? cfg->window_1s : 1u,
        cfg != NULL ? cfg->window_30s : 30u,
        cfg != NULL ? cfg->window_60s : 60u
    };
    uint32_t i;
    if (cfg == NULL || !(cfg->enabled_modules & M1_MOD_AGG_NOCID))
        return NULL;
    state = rte_zmalloc_socket("m1_agg_state", sizeof(*state),
                               RTE_CACHE_LINE_SIZE, rte_socket_id());
    if (state == NULL)
        return NULL;
    state->cfg = cfg;
    state->tsc_hz = tsc_hz;
    state->emit = emit;
    state->emit_opaque = emit_opaque;
    for (i = 0; i < M1_WINDOW_COUNT; ++i) {
        state->windows[i].seconds = seconds[i];
        state->windows[i].entries = rte_zmalloc_socket("m1_agg_entries",
            sizeof(m1_agg_entry_t) * M1_AGG_CAPACITY,
            RTE_CACHE_LINE_SIZE, rte_socket_id());
        if (state->windows[i].entries == NULL) {
            while (i != 0)
                rte_free(state->windows[--i].entries);
            rte_free(state);
            return NULL;
        }
    }
    return state;
}

void
m1_agg_destroy(m1_agg_state_t *state)
{
    uint32_t i;
    if (state == NULL)
        return;
    for (i = 0; i < M1_WINDOW_COUNT; ++i)
        rte_free(state->windows[i].entries);
    rte_free(state);
}

void
m1_agg_process(m1_agg_state_t *state, const m1_packet_view_t *view,
               const m1_pkt_features_t *pkt, uint64_t now_tsc)
{
    m1_agg_key_t keys[3];
    uint32_t w;
    uint32_t k;
    if (unlikely(state == NULL || view == NULL || pkt == NULL ||
                 !(state->cfg->enabled_modules & M1_MOD_AGG_NOCID)))
        return;
    m1_init_key(&keys[0], M1_AGG_SCOPE_SRC, view->ip_version, view->src_ip, NULL);
    m1_init_key(&keys[1], M1_AGG_SCOPE_DST, view->ip_version, NULL, view->dst_ip);
    m1_init_key(&keys[2], M1_AGG_SCOPE_PAIR, view->ip_version,
                view->src_ip, view->dst_ip);
    for (w = 0; w < M1_WINDOW_COUNT; ++w) {
        m1_agg_window_t *window = &state->windows[w];
        m1_update_reverse_correlations(state, window, view, now_tsc);
        if (view->ip_proto == IPPROTO_UDP && pkt->direction == M1_DIR_S2C) {
            m1_agg_key_t reply_key;
            m1_agg_entry_t *reply_entry;
            m1_init_key(&reply_key, M1_AGG_SCOPE_SRC, view->ip_version,
                        view->dst_ip, NULL);
            reply_entry = m1_find_slot(window, &reply_key, false);
            if (reply_entry != NULL && reply_entry->active)
                reply_entry->udp_s2c_packets++;
        }
        for (k = 0; k < 3; ++k) {
            m1_agg_entry_t *entry = m1_find_slot(window, &keys[k], true);
            if (entry != NULL)
                m1_update_entry(state, window, entry, view, pkt, now_tsc);
        }
    }
}

void
m1_agg_periodic(m1_agg_state_t *state, uint64_t now_tsc)
{
    uint32_t w;
    uint32_t i;
    if (unlikely(state == NULL ||
                 !(state->cfg->enabled_modules & M1_MOD_AGG_NOCID)))
        return;
    for (w = 0; w < M1_WINDOW_COUNT; ++w) {
        m1_agg_window_t *window = &state->windows[w];
        uint64_t duration = (uint64_t)window->seconds * state->tsc_hz;
        for (i = 0; i < M1_AGG_CAPACITY; ++i) {
            m1_agg_entry_t *entry = &window->entries[i];
            if (entry->active && now_tsc - entry->start_tsc >= duration)
                m1_activate_or_roll(state, window, entry, now_tsc);
        }
    }
}

void
m1_agg_flow_closed(m1_agg_state_t *state, const m1_flow_features_t *flow,
                   uint64_t now_tsc)
{
    uint32_t w;
    m1_agg_key_t keys[2];
    uint32_t key_count = 1;
    uint32_t k;
    if (unlikely(state == NULL || flow == NULL ||
                 !(state->cfg->enabled_modules & M1_MOD_AGG_NOCID)))
        return;
    m1_init_key(&keys[0], M1_AGG_SCOPE_SRC, flow->client_ip_version,
                flow->client_ip, NULL);
    if (flow->server_ip_version == 4 || flow->server_ip_version == 6) {
        m1_init_key(&keys[1], M1_AGG_SCOPE_DST, flow->server_ip_version,
                    NULL, flow->server_ip);
        key_count = 2;
    }
    for (w = 0; w < M1_WINDOW_COUNT; ++w) {
        for (k = 0; k < key_count; ++k) {
            m1_agg_entry_t *entry =
                m1_find_slot(&state->windows[w], &keys[k], true);
            if (entry == NULL)
                continue;
            m1_activate_or_roll(state, &state->windows[w], entry, now_tsc);
            entry->closed_flows++;
            entry->closed_without_1rtt += flow->cnt_1rtt == 0;
            if (k == 0) {
                if (flow->dropped_shortly_after_hs)
                    entry->short_drops++;
                if (flow->cnt_malformed > 0 || !flow->handshake_completed)
                    entry->aborted_hs++;
                if (state->windows[w].seconds >= 60u && entry->short_drops >= 3u)
                    entry->wave_bursts++;
            }
            entry->amp_sum += flow->amplification_ratio_pre_hs;
            entry->amp_count++;
            entry->latency_sum += flow->initial_to_srv_resp_us;
            entry->latency_count += flow->initial_to_srv_resp_us != 0;
        }
    }
}
