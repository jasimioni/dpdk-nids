#ifndef M1_PKT_EXTRACTOR_H
#define M1_PKT_EXTRACTOR_H

#include <stdint.h>
#include "m1_quic_parser.h"

typedef struct m1_pkt_features {
    uint64_t timestamp_ns;
    uint8_t src_ip[16];
    uint8_t dst_ip[16];
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t ip_version;
    uint8_t ip_proto;
    uint8_t ip_ttl;
    uint16_t udp_len;
    uint8_t direction;
    uint8_t is_valid_quic;
    uint8_t is_gquic;
    uint8_t header_form;
    uint8_t fixed_bit;
    uint8_t spin_bit;
    uint32_t quic_version;
    uint8_t pkt_type;
    uint8_t dcid_len;
    uint8_t scid_len;
    uint64_t token_len;
    uint32_t coalesced_pkt_count;
    uint32_t trailing_bytes_after_length;
    uint8_t initial_under_1200;
    uint8_t invalid_cid_len;
    uint8_t malformed_varint;
    uint8_t truncated_header;
    uint8_t non_quic_on_udp443;
    uint8_t nested_ip_tcp_udp_sig;
    double header_entropy;
    uint64_t payload_hash64;
    /* Future RFC 9001 Initial decryption hook; zero unless enabled. */
    uint8_t has_sni;
    uint8_t has_psk_ext;
    uint8_t has_post_hs_auth;
    uint8_t has_fallback_scsv;
    uint8_t missing_mandatory_tp;
    uint8_t forbidden_frame_in_initial;
    uint8_t crypto_offset_overlap;
    uint8_t has_app_close_0x1d;
} m1_pkt_features_t;

int m1_pkt_extract(const m1_config_t *cfg, const m1_packet_view_t *view,
                   uint16_t ingress_port, uint64_t now_tsc, uint64_t tsc_hz,
                   m1_pkt_features_t *out);

/* Intentionally a no-allocation hook; deterministic Initial crypto can be added here. */
void m1_pkt_initial_decrypt_hook(const m1_packet_view_t *view,
                                 m1_pkt_features_t *features);

#endif
