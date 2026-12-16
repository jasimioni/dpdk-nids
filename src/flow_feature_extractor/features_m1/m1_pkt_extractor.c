#include "m1_pkt_extractor.h"

#include <netinet/in.h>
#include <rte_branch_prediction.h>
#include <rte_common.h>
#include <string.h>

void
m1_pkt_initial_decrypt_hook(const m1_packet_view_t *view,
                            m1_pkt_features_t *features)
{
    /* No TLS keys are available. Initial decryption is deliberately feature-gated. */
    RTE_SET_USED(view);
    RTE_SET_USED(features);
}

int
m1_pkt_extract(const m1_config_t *cfg, const m1_packet_view_t *view,
               uint16_t ingress_port, uint64_t now_tsc, uint64_t tsc_hz,
               m1_pkt_features_t *out)
{
    bool c2s;

    if (unlikely(cfg == NULL || view == NULL || out == NULL ||
                 !(cfg->enabled_modules & M1_MOD_PKT)))
        return -1;
    memset(out, 0, sizeof(*out));
    /* Convert with a wide intermediate to preserve nanoseconds at all TSC rates. */
    out->timestamp_ns = tsc_hz ?
        (uint64_t)((__uint128_t)now_tsc * UINT64_C(1000000000) / tsc_hz) : 0;
    memcpy(out->src_ip, view->src_ip, sizeof(out->src_ip));
    memcpy(out->dst_ip, view->dst_ip, sizeof(out->dst_ip));
    out->src_port = view->src_port;
    out->dst_port = view->dst_port;
    out->ip_version = view->ip_version;
    out->ip_proto = view->ip_proto;
    out->ip_ttl = view->ip_ttl;
    out->udp_len = view->udp_len;
    c2s = view->dst_port == cfg->quic_port;
    out->direction = c2s ? M1_DIR_C2S :
                     (view->src_port == cfg->quic_port ? M1_DIR_S2C : M1_DIR_UNKNOWN);
    if (out->direction == M1_DIR_UNKNOWN)
        out->direction = (ingress_port & 1u) ? M1_DIR_S2C : M1_DIR_C2S;

    out->is_valid_quic = view->quic.is_valid_quic;
    out->is_gquic = view->quic.is_gquic;
    out->header_form = view->quic.header_form;
    out->fixed_bit = view->quic.fixed_bit;
    out->spin_bit = view->quic.spin_bit;
    out->quic_version = view->quic.quic_version;
    out->pkt_type = (uint8_t)view->quic.pkt_type;
    out->dcid_len = view->quic.dcid_len;
    out->scid_len = view->quic.scid_len;
    out->token_len = view->quic.token_len;
    out->coalesced_pkt_count = view->quic.coalesced_pkt_count;
    out->trailing_bytes_after_length = view->quic.trailing_bytes_after_length;
    out->initial_under_1200 = c2s && view->quic.pkt_type == M1_QUIC_INITIAL &&
                              view->udp_len < 1200;
    out->invalid_cid_len = view->quic.invalid_cid_len;
    out->malformed_varint = view->quic.malformed_varint;
    out->truncated_header = view->quic.truncated_header;
    out->non_quic_on_udp443 = view->ip_proto == IPPROTO_UDP &&
                              (view->src_port == cfg->quic_port ||
                               view->dst_port == cfg->quic_port) &&
                              !view->quic.is_valid_quic;
    out->nested_ip_tcp_udp_sig = view->quic.nested_ip_tcp_udp_sig;
    out->header_entropy = view->quic.header_entropy;
    out->payload_hash64 = view->quic.payload_hash64;
    if (cfg->enabled_modules & M1_MOD_INITIAL_DECRYPT)
        m1_pkt_initial_decrypt_hook(view, out);
    return 0;
}
