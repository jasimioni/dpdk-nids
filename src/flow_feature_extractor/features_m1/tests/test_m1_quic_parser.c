#include "../m1_quic_parser.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void
put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void
make_udp(uint8_t *packet, const uint8_t *payload, uint16_t payload_len,
         uint16_t *packet_len)
{
    uint32_t ip_off = 14;
    uint32_t udp_off = ip_off + 20;
    memset(packet, 0, 1500);
    put16(packet + 12, 0x0800);
    packet[ip_off] = 0x45;
    put16(packet + ip_off + 2, 20 + 8 + payload_len);
    packet[ip_off + 8] = 64;
    packet[ip_off + 9] = 17;
    put16(packet + udp_off, 55000);
    put16(packet + udp_off + 2, 443);
    put16(packet + udp_off + 4, 8 + payload_len);
    memcpy(packet + udp_off + 8, payload, payload_len);
    *packet_len = (uint16_t)(udp_off + 8 + payload_len);
}

static void
test_varint(void)
{
    static const uint8_t one[] = {0x19};
    static const uint8_t two[] = {0x40, 0x25};
    static const uint8_t four[] = {0x80, 0x00, 0x00, 0x01};
    static const uint8_t eight[] = {0xc0, 0, 0, 0, 0, 0, 0, 1};
    uint32_t off = 0;
    uint64_t value = 0;
    assert(m1_quic_varint(one, sizeof(one), &off, &value) && value == 25);
    off = 0; assert(m1_quic_varint(two, sizeof(two), &off, &value) && value == 37);
    off = 0; assert(m1_quic_varint(four, sizeof(four), &off, &value) && value == 1);
    off = 0; assert(m1_quic_varint(eight, sizeof(eight), &off, &value) && value == 1);
    off = 0; assert(!m1_quic_varint(two, 1, &off, &value));
}

static void
test_long_headers(void)
{
    uint8_t initial[1400] = {0};
    m1_quic_view_t q;
    uint32_t n;
    initial[0] = 0xc0; /* v1 Initial */
    initial[1] = initial[2] = initial[3] = 0; initial[4] = 1;
    initial[5] = 8; memset(initial + 6, 0x11, 8);
    initial[14] = 4; memset(initial + 15, 0x22, 4);
    initial[19] = 0; /* token length */
    n = 1180; initial[20] = 0x44; initial[21] = 0x9c; /* 2-byte varint = 1180 */
    (void)n;
    assert(m1_parse_quic_payload(initial, 22 + n, &q) == 0);
    assert(q.is_valid_quic && q.pkt_type == M1_QUIC_INITIAL);
    assert(q.dcid_len == 8 && q.scid_len == 4 && q.token_len == 0);

    initial[0] = 0xd0; /* v1 0-RTT */
    initial[20] = 0x40; initial[21] = 1;
    assert(m1_parse_quic_payload(initial, 23, &q) == 0);
    assert(q.pkt_type == M1_QUIC_ZERO_RTT);

    initial[0] = 0xc0; /* v2 Retry */
    initial[1] = 0x6b; initial[2] = 0x33; initial[3] = 0x43; initial[4] = 0xcf;
    assert(m1_parse_quic_payload(initial, 40, &q) == 0);
    assert(q.pkt_type == M1_QUIC_RETRY);
}

static void
test_short_gquic_malformed(void)
{
    m1_quic_view_t q;
    static const uint8_t short_pkt[] = {0x40, 1, 2, 3, 4, 5};
    static const uint8_t gquic[] = {0x0d, 'Q', '0', '4', '6', 0xaa};
    static const uint8_t malformed[] = {0xc0, 0, 0, 0, 1, 21, 0};
    static const uint8_t vn[] = {0xc0, 0, 0, 0, 0, 0, 0};
    assert(m1_parse_quic_payload(short_pkt, sizeof(short_pkt), &q) == 0);
    assert(q.pkt_type == M1_QUIC_SHORT_1RTT && q.header_form == false);
    assert(m1_parse_quic_payload(gquic, sizeof(gquic), &q) == 0 && q.is_gquic);
    assert(m1_parse_quic_payload(vn, sizeof(vn), &q) == 0);
    assert(q.pkt_type == M1_QUIC_VERSION_NEGOTIATION);
    assert(m1_parse_quic_payload(malformed, sizeof(malformed), &q) != 0);
    assert(q.invalid_cid_len && q.truncated_header);
}

static void
test_udp_and_under_1200(void)
{
    uint8_t packet[1500];
    uint8_t initial[100] = {0};
    uint16_t packet_len;
    m1_packet_view_t view;
    initial[0] = 0xc0; initial[4] = 1; initial[5] = 4; initial[10] = 0;
    initial[11] = 0;
    initial[12] = 40; /* token 0, length 40 requires remaining 40 bytes */
    make_udp(packet, initial, 53, &packet_len);
    assert(m1_parse_bytes(packet, packet_len, &view, 443) == 0);
    assert(view.quic.pkt_type == M1_QUIC_INITIAL);
    assert(view.udp_len < 1200);
    assert(m1_payload_hash64(initial, 53) == view.quic.payload_hash64);
}

static void
test_coalesced(void)
{
    uint8_t data[128] = {0};
    m1_quic_view_t q;
    data[0] = 0xc0; data[4] = 1; data[5] = 0; data[6] = 0; data[7] = 0;
    data[8] = 1; data[9] = 0xaa; /* body */
    data[10] = 0xe0; data[14] = 1;
    data[15] = 0; data[16] = 0; data[17] = 1; data[18] = 0xbb;
    assert(m1_parse_quic_payload(data, 19, &q) == 0);
    assert(q.coalesced_pkt_count == 2);
}

int
main(void)
{
    test_varint();
    test_long_headers();
    test_short_gquic_malformed();
    test_udp_and_under_1200();
    test_coalesced();
    puts("m1_quic_parser tests: OK");
    return 0;
}
