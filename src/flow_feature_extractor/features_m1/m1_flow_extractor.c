#include "m1_flow_extractor.h"

#include <netinet/in.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include <rte_branch_prediction.h>
#include <rte_errno.h>
#include <rte_hash.h>
#include <rte_hash_crc.h>
#include <rte_malloc.h>
#include <rte_pause.h>

#define M1_ALIAS_CAP 8u
#define M1_LOOKUP_KEY_LEN 48u

typedef struct m1_lookup_key {
    uint8_t kind;
    uint8_t id_len;
    uint8_t pad[2];
    uint8_t bytes[M1_LOOKUP_KEY_LEN - 4u];
} m1_lookup_key_t;

typedef struct m1_flow_entry {
    bool active;
    uint64_t id;
    uint64_t first_tsc;
    uint64_t last_seen_tsc;
    uint64_t last_c2s_tsc;
    uint64_t last_s2c_tsc;
    uint64_t first_initial_tsc;
    uint64_t handshake_tsc;
    uint64_t last_snapshot_tsc;
    uint64_t packets_c2s;
    uint64_t packets_s2c;
    uint64_t bytes_c2s;
    uint64_t bytes_s2c;
    uint64_t pre_bytes_c2s;
    uint64_t pre_bytes_s2c;
    uint64_t type_counts[7];
    uint64_t cnt_coalesced;
    uint64_t cnt_malformed;
    m1_online_stats_t size_c2s;
    m1_online_stats_t size_s2c;
    m1_online_stats_t iat_c2s;
    m1_online_stats_t iat_s2c;
    uint64_t initial_to_srv_resp_us;
    bool saw_initial;
    bool saw_handshake;
    bool handshake_completed;
    bool saw_s2c_after_initial;
    uint64_t one_rtt_packets;
    uint64_t ip_migrations;
    uint8_t client_ip[16];
    uint8_t server_ip[16];
    uint8_t client_ip_len;
    uint8_t server_ip_len;
    uint8_t src_ips[M1_DISTINCT_IP_CAP][16];
    uint8_t src_ip_count;
    uint8_t ttl_min_c2s;
    uint8_t ttl_max_c2s;
    uint8_t ttl_min_s2c;
    uint8_t ttl_max_s2c;
    uint64_t ttl_divergence;
    uint64_t conflicting_responses;
    uint64_t initial_scid_hash;
    bool spin_seen;
    bool last_spin;
    uint64_t spin_transitions;
    uint64_t recent_0rtt[M1_RECENT_0RTT_CAP];
    uint8_t recent_0rtt_pos;
    uint8_t recent_0rtt_count;
    uint64_t dup_0rtt;
    bool token_present;
    m1_lookup_key_t aliases[M1_ALIAS_CAP];
    uint8_t alias_count;
} __rte_cache_aligned m1_flow_entry_t;

struct m1_flow_state {
    const m1_config_t *cfg;
    uint64_t tsc_hz;
    uint64_t next_flow_id;
    uint64_t table_full_drops;
    struct rte_hash *hash;
    m1_flow_entry_t *entries;
    m1_flow_emit_cb_t emit;
    void *emit_opaque;
} __rte_cache_aligned;

static uint64_t
m1_ticks_to_us(uint64_t ticks, uint64_t hz)
{
    return hz ? (uint64_t)((__uint128_t)ticks * UINT64_C(1000000) / hz) : 0;
}

static uint64_t
m1_ticks_to_ns(uint64_t ticks, uint64_t hz)
{
    return hz ? (uint64_t)((__uint128_t)ticks * UINT64_C(1000000000) / hz) : 0;
}

static void
m1_stat_add(m1_online_stats_t *s, double value)
{
    double delta;
    if (s->count == 0) {
        s->min = value;
        s->max = value;
    }
    s->count++;
    delta = value - s->mean;
    s->mean += delta / (double)s->count;
    s->m2 += delta * (value - s->mean);
    if (value < s->min) s->min = value;
    if (value > s->max) s->max = value;
}

static double
m1_stat_var(const m1_online_stats_t *s)
{
    return s->count ? s->m2 / (double)s->count : 0.0;
}

static void
m1_cid_key(m1_lookup_key_t *key, const uint8_t *id, uint8_t len)
{
    memset(key, 0, sizeof(*key));
    key->kind = 1;
    key->id_len = len;
    if (len != 0 && len <= sizeof(key->bytes))
        memcpy(key->bytes, id, len);
}

static void
m1_tuple_key(m1_lookup_key_t *key, const m1_packet_view_t *view)
{
    uint32_t off = 0;
    memset(key, 0, sizeof(*key));
    key->kind = 2;
    key->id_len = view->ip_version;
    memcpy(key->bytes + off, view->src_ip, 16); off += 16;
    memcpy(key->bytes + off, view->dst_ip, 16); off += 16;
    memcpy(key->bytes + off, &view->src_port, 2); off += 2;
    memcpy(key->bytes + off, &view->dst_port, 2); off += 2;
    key->bytes[off] = view->ip_proto;
}

static m1_flow_entry_t *
m1_hash_find(m1_flow_state_t *state, const m1_lookup_key_t *key)
{
    void *data = NULL;
    return rte_hash_lookup_data(state->hash, key, &data) >= 0 ?
           (m1_flow_entry_t *)data : NULL;
}

static void
m1_add_alias(m1_flow_state_t *state, m1_flow_entry_t *entry,
             const m1_lookup_key_t *key)
{
    uint32_t i;
    if (entry->alias_count >= M1_ALIAS_CAP)
        return;
    for (i = 0; i < entry->alias_count; ++i) {
        if (memcmp(&entry->aliases[i], key, sizeof(*key)) == 0)
            return;
    }
    if (rte_hash_add_key_data(state->hash, key, entry) == 0)
        entry->aliases[entry->alias_count++] = *key;
}

static m1_flow_entry_t *
m1_find_cids(m1_flow_state_t *state, const m1_packet_view_t *view)
{
    m1_lookup_key_t key;
    m1_flow_entry_t *entry = NULL;

    if (view->quic.dcid_len != 0) {
        m1_cid_key(&key, view->quic.dcid, view->quic.dcid_len);
        entry = m1_hash_find(state, &key);
    }
    if (entry == NULL && view->quic.scid_len != 0) {
        m1_cid_key(&key, view->quic.scid, view->quic.scid_len);
        entry = m1_hash_find(state, &key);
    }
    if (entry == NULL && view->quic.pkt_type == M1_QUIC_SHORT_1RTT) {
        /* Short-header DCID lengths are not on the wire; try all RFC-legal lengths. */
        uint8_t len;
        for (len = 4; len <= M1_MAX_CID_LEN &&
             (uint32_t)(1u + len) <= view->quic.udp_payload_len; ++len) {
            m1_cid_key(&key, view->quic.udp_payload + 1, len);
            entry = m1_hash_find(state, &key);
            if (entry != NULL)
                break;
        }
    }
    return entry;
}

static m1_flow_entry_t *
m1_alloc_entry(m1_flow_state_t *state)
{
    uint32_t i;
    for (i = 0; i < M1_MAX_FLOWS; ++i) {
        if (!state->entries[i].active)
            return &state->entries[i];
    }
    state->table_full_drops++;
    return NULL;
}

static void
m1_add_directional_ip(m1_flow_entry_t *entry, const m1_packet_view_t *view)
{
    uint32_t i;
    for (i = 0; i < entry->src_ip_count; ++i) {
        if (memcmp(entry->src_ips[i], view->src_ip, 16) == 0)
            return;
    }
    if (entry->src_ip_count < M1_DISTINCT_IP_CAP)
        memcpy(entry->src_ips[entry->src_ip_count++], view->src_ip, 16);
}

static void
m1_init_entry(m1_flow_state_t *state, m1_flow_entry_t *entry,
              const m1_packet_view_t *view, uint8_t direction, uint64_t now_tsc)
{
    const uint8_t *client = direction == M1_DIR_S2C ? view->dst_ip : view->src_ip;
    memset(entry, 0, sizeof(*entry));
    entry->active = true;
    entry->id = ++state->next_flow_id;
    entry->first_tsc = now_tsc;
    entry->last_seen_tsc = now_tsc;
    entry->last_snapshot_tsc = now_tsc;
    memcpy(entry->client_ip, client, 16);
    entry->client_ip_len = view->ip_version == 6 ? 16 : 4;
    entry->ttl_min_c2s = entry->ttl_max_c2s = view->ip_ttl;
    entry->ttl_min_s2c = entry->ttl_max_s2c = view->ip_ttl;
}

static void
m1_add_ids(m1_flow_state_t *state, m1_flow_entry_t *entry,
           const m1_packet_view_t *view)
{
    m1_lookup_key_t key;
    if (view->quic.dcid_len != 0 && view->quic.dcid_len <= M1_MAX_CID_LEN) {
        m1_cid_key(&key, view->quic.dcid, view->quic.dcid_len);
        m1_add_alias(state, entry, &key);
    }
    if (view->quic.scid_len != 0 && view->quic.scid_len <= M1_MAX_CID_LEN) {
        m1_cid_key(&key, view->quic.scid, view->quic.scid_len);
        m1_add_alias(state, entry, &key);
    }
}

static void
m1_emit_flow(m1_flow_state_t *state, m1_flow_entry_t *entry,
             uint64_t now_tsc, uint64_t reason)
{
    m1_flow_features_t out;
    uint64_t duration_us = m1_ticks_to_us(now_tsc - entry->first_tsc, state->tsc_hz);

    if (state->emit == NULL)
        return;
    memset(&out, 0, sizeof(out));
    out.emitted_ns = m1_ticks_to_ns(now_tsc, state->tsc_hz);
    out.flow_id = entry->id;
    memcpy(out.client_ip, entry->client_ip, 16);
    memcpy(out.server_ip, entry->server_ip, 16);
    out.client_ip_version = entry->client_ip_len == 16 ? 6 : 4;
    out.server_ip_version = entry->server_ip_len == 16 ? 6 :
                            (entry->server_ip_len == 4 ? 4 : 0);
    out.flow_duration_us = duration_us;
    out.pkts_c2s = entry->packets_c2s;
    out.pkts_s2c = entry->packets_s2c;
    out.bytes_c2s = entry->bytes_c2s;
    out.bytes_s2c = entry->bytes_s2c;
    out.bytes_pre_hs_c2s = entry->pre_bytes_c2s;
    out.bytes_pre_hs_s2c = entry->pre_bytes_s2c;
    out.amplification_ratio_pre_hs = (double)entry->pre_bytes_s2c /
        (double)(entry->pre_bytes_c2s ? entry->pre_bytes_c2s : 1u);
    out.pkts_ratio_s2c_c2s = (double)entry->packets_s2c /
        (double)(entry->packets_c2s ? entry->packets_c2s : 1u);
    out.cnt_initial = entry->type_counts[M1_QUIC_INITIAL];
    out.cnt_0rtt = entry->type_counts[M1_QUIC_ZERO_RTT];
    out.cnt_handshake = entry->type_counts[M1_QUIC_HANDSHAKE];
    out.cnt_1rtt = entry->type_counts[M1_QUIC_SHORT_1RTT];
    out.cnt_retry = entry->type_counts[M1_QUIC_RETRY];
    out.cnt_vn = entry->type_counts[M1_QUIC_VERSION_NEGOTIATION];
    out.cnt_coalesced_total = entry->cnt_coalesced;
    out.cnt_malformed = entry->cnt_malformed;
    out.pkt_len_mean_c2s = entry->size_c2s.mean;
    out.pkt_len_var_c2s = m1_stat_var(&entry->size_c2s);
    out.pkt_len_min_c2s = entry->size_c2s.min;
    out.pkt_len_max_c2s = entry->size_c2s.max;
    out.pkt_len_mean_s2c = entry->size_s2c.mean;
    out.pkt_len_var_s2c = m1_stat_var(&entry->size_s2c);
    out.pkt_len_min_s2c = entry->size_s2c.min;
    out.pkt_len_max_s2c = entry->size_s2c.max;
    out.iat_mean_us_c2s = entry->iat_c2s.mean;
    out.iat_var_us_c2s = m1_stat_var(&entry->iat_c2s);
    out.iat_min_us_c2s = entry->iat_c2s.min;
    out.iat_max_us_c2s = entry->iat_c2s.max;
    out.iat_mean_us_s2c = entry->iat_s2c.mean;
    out.iat_var_us_s2c = m1_stat_var(&entry->iat_s2c);
    out.iat_min_us_s2c = entry->iat_s2c.min;
    out.iat_max_us_s2c = entry->iat_s2c.max;
    out.initial_to_srv_resp_us = entry->initial_to_srv_resp_us;
    out.handshake_completed = entry->handshake_completed;
    out.dropped_shortly_after_hs = reason == 2 && entry->handshake_completed &&
                                  entry->one_rtt_packets <= 2u &&
                                  now_tsc - entry->handshake_tsc <= 2u * state->tsc_hz;
    out.ip_migration_count = entry->ip_migrations;
    out.distinct_src_ips = entry->src_ip_count;
    memcpy(out.distinct_src_ip_values, entry->src_ips,
           sizeof(out.distinct_src_ip_values));
    out.ttl_min_c2s = entry->ttl_min_c2s;
    out.ttl_max_c2s = entry->ttl_max_c2s;
    out.ttl_min_s2c = entry->ttl_min_s2c;
    out.ttl_max_s2c = entry->ttl_max_s2c;
    out.ttl_divergence_count = entry->ttl_divergence;
    out.conflicting_initial_resp_count = entry->conflicting_responses;
    out.dup_0rtt_payload_count = entry->dup_0rtt;
    out.token_present = entry->token_present;
    out.spin_bit_transitions = entry->spin_transitions;
    out.table_full_drops = state->table_full_drops;
    out.close_reason = reason;
    state->emit(state->emit_opaque, &out);
}

static void
m1_close_entry(m1_flow_state_t *state, m1_flow_entry_t *entry,
               uint64_t now_tsc, uint64_t reason)
{
    uint32_t i;
    m1_emit_flow(state, entry, now_tsc, reason);
    for (i = 0; i < entry->alias_count; ++i)
        rte_hash_del_key(state->hash, &entry->aliases[i]);
    entry->active = false;
}

m1_flow_state_t *
m1_flow_init(const m1_config_t *cfg, uint64_t tsc_hz,
             m1_flow_emit_cb_t emit, void *emit_opaque)
{
    m1_flow_state_t *state;
    struct rte_hash_parameters params = {0};
    if (cfg == NULL || !(cfg->enabled_modules & M1_MOD_FLOW_CID))
        return NULL;
    state = rte_zmalloc_socket("m1_flow_state", sizeof(*state),
                               RTE_CACHE_LINE_SIZE, rte_socket_id());
    if (state == NULL)
        return NULL;
    state->entries = rte_zmalloc_socket("m1_flow_entries",
        sizeof(m1_flow_entry_t) * M1_MAX_FLOWS,
        RTE_CACHE_LINE_SIZE, rte_socket_id());
    if (state->entries == NULL) {
        rte_free(state);
        return NULL;
    }
    params.name = "m1_flow_cid_hash";
    params.entries = M1_MAX_FLOWS * 2u;
    params.key_len = sizeof(m1_lookup_key_t);
    params.hash_func = rte_hash_crc;
    params.hash_func_init_val = 0;
    params.socket_id = rte_socket_id();
    state->hash = rte_hash_create(&params);
    if (state->hash == NULL) {
        rte_free(state->entries);
        rte_free(state);
        return NULL;
    }
    state->cfg = cfg;
    state->tsc_hz = tsc_hz;
    state->emit = emit;
    state->emit_opaque = emit_opaque;
    return state;
}

void
m1_flow_destroy(m1_flow_state_t *state)
{
    if (state == NULL)
        return;
    rte_hash_free(state->hash);
    rte_free(state->entries);
    rte_free(state);
}

void
m1_flow_process(m1_flow_state_t *state, const m1_packet_view_t *view,
                const m1_pkt_features_t *pkt, uint64_t now_tsc)
{
    m1_flow_entry_t *entry;
    m1_lookup_key_t tuple;
    uint8_t direction;
    uint32_t i;

    if (unlikely(state == NULL || view == NULL || pkt == NULL ||
                 !(state->cfg->enabled_modules & M1_MOD_FLOW_CID) ||
                 view->ip_proto != IPPROTO_UDP))
        return;
    direction = pkt->direction;
    entry = m1_find_cids(state, view);
    m1_tuple_key(&tuple, view);
    if (entry == NULL)
        entry = m1_hash_find(state, &tuple);
    if (entry == NULL) {
        if (!view->quic.is_valid_quic)
            return;
        entry = m1_alloc_entry(state);
        if (entry == NULL)
            return;
        m1_init_entry(state, entry, view, direction, now_tsc);
        if (direction == M1_DIR_C2S)
            m1_add_directional_ip(entry, view);
        m1_add_alias(state, entry, &tuple);
    } else if (direction == M1_DIR_C2S && entry->client_ip_len != 0 &&
               memcmp(entry->client_ip, view->src_ip, entry->client_ip_len) != 0) {
        entry->ip_migrations++;
        m1_add_alias(state, entry, &tuple);
    }
    m1_add_ids(state, entry, view);
    m1_add_alias(state, entry, &tuple);

    if (direction == M1_DIR_C2S) {
        if (entry->packets_c2s != 0)
            m1_stat_add(&entry->iat_c2s,
                        (double)m1_ticks_to_us(now_tsc - entry->last_c2s_tsc,
                                                state->tsc_hz));
        entry->last_c2s_tsc = now_tsc;
        entry->packets_c2s++;
        entry->bytes_c2s += view->packet_len;
        if (!entry->handshake_completed)
            entry->pre_bytes_c2s += view->packet_len;
        m1_stat_add(&entry->size_c2s, (double)view->packet_len);
        if (view->ip_ttl < entry->ttl_min_c2s) entry->ttl_min_c2s = view->ip_ttl;
        if (view->ip_ttl > entry->ttl_max_c2s) entry->ttl_max_c2s = view->ip_ttl;
        m1_add_directional_ip(entry, view);
    } else {
        if (entry->packets_s2c != 0)
            m1_stat_add(&entry->iat_s2c,
                        (double)m1_ticks_to_us(now_tsc - entry->last_s2c_tsc,
                                                state->tsc_hz));
        entry->last_s2c_tsc = now_tsc;
        entry->packets_s2c++;
        entry->bytes_s2c += view->packet_len;
        if (!entry->handshake_completed)
            entry->pre_bytes_s2c += view->packet_len;
        m1_stat_add(&entry->size_s2c, (double)view->packet_len);
        if (view->ip_ttl < entry->ttl_min_s2c) entry->ttl_min_s2c = view->ip_ttl;
        if (view->ip_ttl > entry->ttl_max_s2c) entry->ttl_max_s2c = view->ip_ttl;
    }
    if (entry->ttl_min_c2s && entry->ttl_min_s2c &&
        (entry->ttl_min_c2s != entry->ttl_max_c2s ||
         entry->ttl_min_s2c != entry->ttl_max_s2c))
        entry->ttl_divergence++;

    if ((unsigned)view->quic.pkt_type < RTE_DIM(entry->type_counts))
        entry->type_counts[view->quic.pkt_type]++;
    entry->cnt_coalesced += view->quic.coalesced_pkt_count > 1 ?
                            view->quic.coalesced_pkt_count : 0;
    entry->cnt_malformed += pkt->malformed_varint || pkt->truncated_header ||
                            pkt->invalid_cid_len ? 1u : 0u;
    if (view->quic.pkt_type == M1_QUIC_INITIAL) {
        entry->saw_initial = true;
        if (entry->first_initial_tsc == 0)
            entry->first_initial_tsc = now_tsc;
        entry->token_present |= view->quic.token_len != 0;
        if (direction == M1_DIR_C2S && view->quic.is_valid_quic &&
            entry->server_ip_len == 0) {
            memcpy(entry->server_ip, view->dst_ip, 16);
            entry->server_ip_len = view->ip_version == 6 ? 16 : 4;
        }
        if (direction == M1_DIR_S2C && view->quic.scid_len != 0) {
            uint64_t h = m1_payload_hash64(view->quic.scid, view->quic.scid_len);
            if (entry->initial_scid_hash == 0)
                entry->initial_scid_hash = h;
            else if (entry->initial_scid_hash != h)
                entry->conflicting_responses++;
        }
    }
    if (direction == M1_DIR_S2C && entry->saw_initial &&
        !entry->saw_s2c_after_initial) {
        entry->saw_s2c_after_initial = true;
        entry->initial_to_srv_resp_us =
            m1_ticks_to_us(now_tsc - entry->first_initial_tsc, state->tsc_hz);
    }
    if (view->quic.pkt_type == M1_QUIC_HANDSHAKE) {
        entry->saw_handshake = true;
        if (entry->handshake_tsc == 0)
            entry->handshake_tsc = now_tsc;
    }
    if (view->quic.pkt_type == M1_QUIC_SHORT_1RTT) {
        entry->one_rtt_packets++;
        if (entry->saw_initial && entry->saw_handshake)
            entry->handshake_completed = true;
        if (entry->spin_seen && entry->last_spin != view->quic.spin_bit)
            entry->spin_transitions++;
        entry->spin_seen = true;
        entry->last_spin = view->quic.spin_bit;
    }
    if (view->quic.pkt_type == M1_QUIC_ZERO_RTT) {
        for (i = 0; i < entry->recent_0rtt_count; ++i) {
            if (entry->recent_0rtt[i] == view->quic.payload_hash64) {
                entry->dup_0rtt++;
                break;
            }
        }
        entry->recent_0rtt[entry->recent_0rtt_pos] = view->quic.payload_hash64;
        entry->recent_0rtt_pos = (entry->recent_0rtt_pos + 1u) % M1_RECENT_0RTT_CAP;
        if (entry->recent_0rtt_count < M1_RECENT_0RTT_CAP)
            entry->recent_0rtt_count++;
    }
    entry->last_seen_tsc = now_tsc;
}

void
m1_flow_periodic(m1_flow_state_t *state, uint64_t now_tsc)
{
    uint32_t i;
    uint64_t idle_ticks;
    uint64_t snapshot_ticks;

    if (unlikely(state == NULL ||
                 !(state->cfg->enabled_modules & M1_MOD_FLOW_CID)))
        return;
    idle_ticks = (uint64_t)state->cfg->idle_timeout_sec * state->tsc_hz;
    snapshot_ticks = (uint64_t)state->cfg->snapshot_interval_sec * state->tsc_hz;
    for (i = 0; i < M1_MAX_FLOWS; ++i) {
        m1_flow_entry_t *entry = &state->entries[i];
        if (!entry->active)
            continue;
        if (now_tsc - entry->last_seen_tsc >= idle_ticks) {
            m1_close_entry(state, entry, now_tsc, 2);
        } else if (now_tsc - entry->last_snapshot_tsc >= snapshot_ticks) {
            m1_emit_flow(state, entry, now_tsc, 1);
            entry->last_snapshot_tsc = now_tsc;
        }
    }
}
