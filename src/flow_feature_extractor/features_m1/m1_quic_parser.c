#include "m1_quic_parser.h"

#include <math.h>
#include <netinet/in.h>
#include <string.h>

#include <rte_ether.h>
#include <rte_ip.h>

#define M1_QUIC_V1 0x00000001u
#define M1_QUIC_V2 0x6b3343cfu
#define M1_ENTROPY_BYTES 32u

static uint16_t
m1_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t
m1_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

bool
m1_quic_varint(const uint8_t *buf, uint32_t len, uint32_t *offset,
               uint64_t *value)
{
    uint32_t pos;
    uint32_t n;
    uint64_t out = 0;
    uint32_t i;

    if (buf == NULL || offset == NULL || value == NULL)
        return false;
    pos = *offset;
    if (pos >= len)
        return false;
    n = 1u << (buf[pos] >> 6);
    if (n > len - pos)
        return false;

    out = (uint64_t)(buf[pos++] & 0x3f);
    for (i = 1; i < n; ++i)
        out = (out << 8) | buf[pos++];
    *offset = pos;
    *value = out;
    return true;
}

uint64_t
m1_payload_hash64(const uint8_t *buf, uint32_t len)
{
    const uint64_t fnv_prime = UINT64_C(1099511628211);
    uint64_t hash = UINT64_C(1469598103934665603);
    uint32_t i;

    for (i = 0; i < len; ++i) {
        hash ^= buf[i];
        hash *= fnv_prime;
    }
    return hash;
}

static double
m1_entropy(const uint8_t *buf, uint32_t len)
{
    unsigned int hist[256] = {0};
    uint32_t i;
    uint32_t n = len > M1_ENTROPY_BYTES ? M1_ENTROPY_BYTES : len;
    double entropy = 0.0;

    for (i = 0; i < n; ++i)
        hist[buf[i]]++;
    if (n == 0)
        return 0.0;
    for (i = 0; i < 256; ++i) {
        if (hist[i] != 0) {
            double p = (double)hist[i] / (double)n;
            entropy -= p * log(p) / log(2.0);
        }
    }
    return entropy;
}

static m1_quic_pkt_type_t
m1_long_type(uint32_t version, uint8_t first)
{
    uint8_t raw = (first >> 4) & 0x3u;
    if (version == M1_QUIC_V1) {
        static const m1_quic_pkt_type_t v1[4] = {
            M1_QUIC_INITIAL, M1_QUIC_ZERO_RTT,
            M1_QUIC_HANDSHAKE, M1_QUIC_RETRY
        };
        return v1[raw];
    }
    if (version == M1_QUIC_V2) {
        static const m1_quic_pkt_type_t v2[4] = {
            M1_QUIC_RETRY, M1_QUIC_INITIAL,
            M1_QUIC_ZERO_RTT, M1_QUIC_HANDSHAKE
        };
        return v2[raw];
    }
    return M1_QUIC_INVALID;
}

/* Parse one coalescible packet and return the packet's total length. */
static int
m1_parse_long_at(const uint8_t *buf, uint32_t len, uint32_t *consumed,
                 m1_quic_view_t *out, bool copy_ids)
{
    uint8_t first;
    uint32_t pos = 0;
    uint32_t cid_end;
    uint64_t varint;
    m1_quic_pkt_type_t type;
    uint32_t version;

    if (len < 7u) {
        out->truncated_header = true;
        return -1;
    }
    first = buf[0];
    if ((first & 0x80u) == 0 || (first & 0x40u) == 0)
        return -1;
    version = m1_be32(buf + 1);
    if (version == 0) {
        *consumed = len;
        if (copy_ids)
            out->pkt_type = M1_QUIC_VERSION_NEGOTIATION;
        return 0;
    }
    if (version != M1_QUIC_V1 && version != M1_QUIC_V2) {
        return -1;
    }

    pos = 5;
    out->dcid_len = buf[pos++];
    if (out->dcid_len > M1_MAX_CID_LEN)
        out->invalid_cid_len = true;
    if (pos + (uint32_t)out->dcid_len > len) {
        out->truncated_header = true;
        return -1;
    }
    if (copy_ids)
        out->dcid = buf + pos;
    pos += out->dcid_len;
    if (pos >= len) {
        out->truncated_header = true;
        return -1;
    }
    out->scid_len = buf[pos++];
    if (out->scid_len > M1_MAX_CID_LEN)
        out->invalid_cid_len = true;
    if (pos + (uint32_t)out->scid_len > len) {
        out->truncated_header = true;
        return -1;
    }
    if (copy_ids)
        out->scid = buf + pos;
    pos += out->scid_len;
    cid_end = pos;

    type = m1_long_type(version, first);
    if (copy_ids)
        out->pkt_type = type;
    if (type == M1_QUIC_RETRY) {
        /* Integrity tag is 16 bytes for a syntactically plausible Retry. */
        if (len - cid_end < 16u) {
            out->truncated_header = true;
            return -1;
        }
        *consumed = len;
        return 0;
    }
    if (type == M1_QUIC_INITIAL) {
        if (!m1_quic_varint(buf, len, &pos, &varint)) {
            out->malformed_varint = true;
            out->truncated_header = true;
            return -1;
        }
        if (copy_ids)
            out->token_len = varint;
        if (varint > len - pos || varint > M1_MAX_TOKEN_LEN) {
            out->truncated_header = true;
            return -1;
        }
        pos += (uint32_t)varint;
    }
    if (!m1_quic_varint(buf, len, &pos, &varint)) {
        out->malformed_varint = true;
        out->truncated_header = true;
        return -1;
    }
    if (copy_ids)
        out->declared_payload_len = varint;
    if (varint > len - pos) {
        out->truncated_header = true;
        return -1;
    }
    *consumed = pos + (uint32_t)varint;
    return 0;
}

int
m1_parse_quic_payload(const uint8_t *payload, uint32_t payload_len,
                      m1_quic_view_t *quic)
{
    uint32_t consumed;
    uint32_t offset = 0;
    uint32_t count = 0;
    bool first = true;

    if (quic == NULL)
        return -1;
    memset(quic, 0, sizeof(*quic));
    quic->udp_payload = payload;
    quic->udp_payload_len = payload_len;
    quic->header_entropy = (payload_len != 0) ? m1_entropy(payload, payload_len) : 0.0;
    quic->payload_hash64 = m1_payload_hash64(payload, payload_len);
    if (payload_len == 0 || payload == NULL)
        return -1;

    quic->nested_ip_tcp_udp_sig =
        ((payload[0] & 0xf0u) == 0x40u) || ((payload[0] & 0xf0u) == 0x60u);

    /* Draft/legacy gQUIC: public flags followed by ASCII Q and a 2-digit version. */
    if (payload_len >= 5u && payload[1] == 'Q' && payload[2] == '0' &&
        payload[3] >= '0' && payload[3] <= '9' &&
        payload[4] >= '0' && payload[4] <= '9') {
        quic->is_gquic = true;
        quic->is_valid_quic = true;
        quic->pkt_type = M1_QUIC_INVALID;
        quic->coalesced_pkt_count = 1;
        return 0;
    }

    if ((payload[0] & 0x80u) == 0) {
        quic->header_form = false;
        quic->fixed_bit = (payload[0] & 0x40u) != 0;
        quic->spin_bit = (payload[0] & 0x20u) != 0;
        quic->pkt_type = quic->fixed_bit ? M1_QUIC_SHORT_1RTT : M1_QUIC_INVALID;
        quic->is_valid_quic = quic->fixed_bit;
        quic->coalesced_pkt_count = quic->is_valid_quic ? 1u : 0u;
        return quic->is_valid_quic ? 0 : -1;
    }

    quic->header_form = true;
    quic->fixed_bit = (payload[0] & 0x40u) != 0;
    if (!quic->fixed_bit)
        return -1;
    while (offset < payload_len && first) {
        const uint8_t *p = payload + offset;
        uint32_t remain = payload_len - offset;
        m1_quic_view_t parsed = {0};

        if ((p[0] & 0x80u) == 0) {
            if (p[0] & 0x40u)
                count++;
            break;
        }
        if (m1_parse_long_at(p, remain, &consumed, &parsed, true) != 0) {
            quic->truncated_header = parsed.truncated_header;
            quic->malformed_varint = parsed.malformed_varint;
            quic->invalid_cid_len = parsed.invalid_cid_len;
            return -1;
        }
        if (count == 0) {
            quic->dcid = parsed.dcid;
            quic->scid = parsed.scid;
            quic->dcid_len = parsed.dcid_len;
            quic->scid_len = parsed.scid_len;
            quic->token_len = parsed.token_len;
            quic->declared_payload_len = parsed.declared_payload_len;
            quic->quic_version = m1_be32(p + 1);
            quic->pkt_type = parsed.pkt_type;
        }
        count++;
        if (consumed == 0 || consumed > remain) {
            quic->truncated_header = true;
            return -1;
        }
        offset += consumed;
        if (quic->pkt_type == M1_QUIC_RETRY ||
            quic->pkt_type == M1_QUIC_VERSION_NEGOTIATION)
            break;
        if (offset == payload_len)
            break;
        /* RFC 9000 permits coalesced packets in Initial; remaining zeroes are padding. */
        if ((payload[offset] & 0xc0u) == 0 || payload[offset] == 0) {
            quic->trailing_bytes_after_length = payload_len - offset;
            break;
        }
        if (payload[offset] & 0x80u) {
            first = true;
        } else {
            count++;
            break;
        }
    }
    quic->coalesced_pkt_count = count;
    quic->is_valid_quic = count != 0 && !quic->invalid_cid_len;
    return quic->is_valid_quic ? 0 : -1;
}

static int
m1_parse_l4(const uint8_t *packet, uint32_t packet_len, uint32_t l4_off,
            uint8_t proto, m1_packet_view_t *view, uint16_t quic_port)
{
    const uint8_t *l4;
    uint32_t remain;

    if (l4_off > packet_len)
        return -1;
    l4 = packet + l4_off;
    remain = packet_len - l4_off;
    if (proto == IPPROTO_UDP) {
        uint16_t udp_len;
        uint32_t payload_len;
        if (remain < 8u)
            return -1;
        view->src_port = m1_be16(l4);
        view->dst_port = m1_be16(l4 + 2);
        udp_len = m1_be16(l4 + 4);
        view->udp_len = udp_len;
        if (udp_len < 8u || (uint32_t)udp_len > remain)
            return -1;
        payload_len = (uint32_t)udp_len - 8u;
        if (view->src_port == quic_port || view->dst_port == quic_port)
            (void)m1_parse_quic_payload(l4 + 8, payload_len, &view->quic);
        return 0;
    }
    if (proto == IPPROTO_TCP) {
        uint32_t hlen;
        if (remain < 20u)
            return -1;
        view->src_port = m1_be16(l4);
        view->dst_port = m1_be16(l4 + 2);
        hlen = (uint32_t)(l4[12] >> 4) * 4u;
        if (hlen < 20u || hlen > remain)
            return -1;
        view->tcp_flags = l4[13];
        return 0;
    }
    if (proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6)
        return remain >= 8u ? 0 : -1;
    return 0;
}

int
m1_parse_bytes(const uint8_t *packet, uint32_t packet_len,
               m1_packet_view_t *view, uint16_t quic_port)
{
    uint16_t ether_type;
    uint32_t off = sizeof(struct rte_ether_hdr);

    if (packet == NULL || view == NULL || packet_len < off)
        return -1;
    memset(view, 0, sizeof(*view));
    view->packet = packet;
    view->packet_len = packet_len;
    ether_type = m1_be16(packet + 12);
    while ((ether_type == RTE_ETHER_TYPE_VLAN || ether_type == RTE_ETHER_TYPE_QINQ) &&
           off + 4u <= packet_len) {
        view->vlan_tci = m1_be16(packet + off);
        ether_type = m1_be16(packet + off + 2);
        off += 4;
    }
    if (ether_type == RTE_ETHER_TYPE_IPV4) {
        uint32_t ihl;
        uint16_t total;
        uint16_t frag;
        if (packet_len - off < 20u)
            return -1;
        if ((packet[off] >> 4) != 4)
            return -1;
        ihl = (uint32_t)(packet[off] & 0x0fu) * 4u;
        total = m1_be16(packet + off + 2);
        if (ihl < 20u || ihl > packet_len - off || total < ihl || total > packet_len - off)
            return -1;
        frag = m1_be16(packet + off + 6);
        view->is_fragment = (frag & 0x3fffu) != 0;
        view->ip_version = 4;
        view->ip_ttl = packet[off + 8];
        view->ip_proto = packet[off + 9];
        memcpy(view->src_ip, packet + off + 12, 4);
        memcpy(view->dst_ip, packet + off + 16, 4);
        if (view->is_fragment)
            return 0;
        return m1_parse_l4(packet, off + total, off + ihl, view->ip_proto,
                           view, quic_port);
    }
    if (ether_type == RTE_ETHER_TYPE_IPV6) {
        uint32_t l4_off;
        uint16_t plen;
        uint8_t next;
        if (packet_len - off < 40u || (packet[off] >> 4) != 6)
            return -1;
        plen = m1_be16(packet + off + 4);
        if ((uint32_t)plen + 40u > packet_len - off)
            return -1;
        view->ip_version = 6;
        view->ip_ttl = packet[off + 7];
        next = packet[off + 6];
        memcpy(view->src_ip, packet + off + 8, 16);
        memcpy(view->dst_ip, packet + off + 24, 16);
        l4_off = off + 40u;
        /* Walk common extension headers; fragmented datagrams are intentionally not decoded. */
        while (next == 0 || next == 43 || next == 60 || next == 44) {
            uint8_t this_next;
            uint32_t ext_len;
            if (l4_off + 2u > off + 40u + plen)
                return -1;
            this_next = packet[l4_off];
            if (next == 44) {
                ext_len = 8u;
                view->is_fragment = true;
                if (m1_be16(packet + l4_off + 2) & 0xfff8u)
                    return 0;
            } else {
                ext_len = ((uint32_t)packet[l4_off + 1] + 1u) * 8u;
            }
            if (ext_len > off + 40u + plen - l4_off)
                return -1;
            l4_off += ext_len;
            next = this_next;
        }
        view->ip_proto = next;
        return m1_parse_l4(packet, off + 40u + plen, l4_off, next,
                           view, quic_port);
    }
    return -1;
}

int
m1_parse_mbuf(const struct rte_mbuf *mbuf, m1_packet_view_t *view,
              uint16_t quic_port)
{
    const uint8_t *packet;

    if (mbuf == NULL || view == NULL || mbuf->nb_segs != 1)
        return -1;
    packet = rte_pktmbuf_mtod(mbuf, const uint8_t *);
    return m1_parse_bytes(packet, rte_pktmbuf_data_len(mbuf), view, quic_port);
}
