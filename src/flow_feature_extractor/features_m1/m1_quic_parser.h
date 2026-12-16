#ifndef M1_QUIC_PARSER_H
#define M1_QUIC_PARSER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include <rte_mbuf.h>

#include "m1_config.h"

typedef enum m1_quic_pkt_type {
    M1_QUIC_INVALID = 0,
    M1_QUIC_INITIAL,
    M1_QUIC_ZERO_RTT,
    M1_QUIC_HANDSHAKE,
    M1_QUIC_RETRY,
    M1_QUIC_VERSION_NEGOTIATION,
    M1_QUIC_SHORT_1RTT
} m1_quic_pkt_type_t;

typedef enum m1_direction {
    M1_DIR_UNKNOWN = 0,
    M1_DIR_C2S,
    M1_DIR_S2C
} m1_direction_t;

typedef struct m1_quic_view {
    const uint8_t *udp_payload;
    uint32_t udp_payload_len;
    const uint8_t *dcid;
    const uint8_t *scid;
    uint8_t dcid_len;
    uint8_t scid_len;
    uint64_t token_len;
    uint64_t declared_payload_len;
    bool is_valid_quic;
    bool is_gquic;
    bool header_form;
    bool fixed_bit;
    bool spin_bit;
    bool malformed_varint;
    bool truncated_header;
    bool invalid_cid_len;
    bool nested_ip_tcp_udp_sig;
    uint32_t quic_version;
    m1_quic_pkt_type_t pkt_type;
    uint32_t coalesced_pkt_count;
    uint32_t trailing_bytes_after_length;
    double header_entropy;
    uint64_t payload_hash64;
} m1_quic_view_t;

typedef struct m1_packet_view {
    const uint8_t *packet;
    uint32_t packet_len;
    uint8_t src_ip[16];
    uint8_t dst_ip[16];
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t ip_version;
    uint8_t ip_proto;
    uint8_t ip_ttl;
    uint16_t udp_len;
    uint8_t tcp_flags;
    uint16_t vlan_tci;
    bool is_truncated;
    bool is_fragment;
    m1_quic_view_t quic;
} m1_packet_view_t;

/* Only the first mbuf segment is exposed. Chained packets are rejected. */
int m1_parse_mbuf(const struct rte_mbuf *mbuf, m1_packet_view_t *view,
                  uint16_t quic_port);
int m1_parse_bytes(const uint8_t *packet, uint32_t packet_len,
                   m1_packet_view_t *view, uint16_t quic_port);
int m1_parse_quic_payload(const uint8_t *payload, uint32_t payload_len,
                          m1_quic_view_t *quic);
bool m1_quic_varint(const uint8_t *buf, uint32_t len, uint32_t *offset,
                    uint64_t *value);
uint64_t m1_payload_hash64(const uint8_t *buf, uint32_t len);

#endif
