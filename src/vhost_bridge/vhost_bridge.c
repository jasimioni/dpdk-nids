#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_debug.h>
#include <rte_eal.h>
#include <rte_ether.h>
#include <rte_ethdev.h>
#include <rte_ip.h>
#include <rte_lcore.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_tcp.h>
#include <rte_udp.h>

#define RX_DESC_DEFAULT 1024
#define TX_DESC_DEFAULT 1024
#define MBUF_CACHE_SIZE 256
#define MBUF_COUNT 8192
#define MAX_BURST 32
#define APP_PORT_COUNT 2

static volatile bool force_quit = false;

static void
sigint_handler(int signo)
{
    (void)signo;
    force_quit = true;
}

static void
format_mac(const struct rte_ether_addr *addr, char *buf, size_t len)
{
    snprintf(buf, len, "%02x:%02x:%02x:%02x:%02x:%02x",
             addr->addr_bytes[0], addr->addr_bytes[1], addr->addr_bytes[2],
             addr->addr_bytes[3], addr->addr_bytes[4], addr->addr_bytes[5]);
}

static const char *
proto_name(uint8_t proto)
{
    switch (proto) {
    case IPPROTO_TCP:
        return "TCP";
    case IPPROTO_UDP:
        return "UDP";
    case IPPROTO_ICMP:
        return "ICMP";
    case IPPROTO_ICMPV6:
        return "ICMPv6";
    case IPPROTO_SCTP:
        return "SCTP";
    default:
        return "OTHER";
    }
}

static void
print_ipv4_packet(const struct rte_ether_hdr *eth, const struct rte_ipv4_hdr *ip)
{
    char src_mac[32];
    char dst_mac[32];
    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];
    const uint8_t *l4 = (const uint8_t *)((const uint8_t *)ip + (ip->version_ihl & 0x0f) * 4);
    const struct rte_tcp_hdr *tcp = (const struct rte_tcp_hdr *)l4;
    const struct rte_udp_hdr *udp = (const struct rte_udp_hdr *)l4;
    uint16_t l4_port_src = 0;
    uint16_t l4_port_dst = 0;
    const char *transport = "OTHER";

    format_mac(&eth->src_addr, src_mac, sizeof(src_mac));
    format_mac(&eth->dst_addr, dst_mac, sizeof(dst_mac));
    inet_ntop(AF_INET, &ip->src_addr, src_ip, sizeof(src_ip));
    inet_ntop(AF_INET, &ip->dst_addr, dst_ip, sizeof(dst_ip));

    if (ip->next_proto_id == IPPROTO_TCP) {
        transport = "TCP";
        l4_port_src = rte_be_to_cpu_16(tcp->src_port);
        l4_port_dst = rte_be_to_cpu_16(tcp->dst_port);
    } else if (ip->next_proto_id == IPPROTO_UDP) {
        transport = "UDP";
        l4_port_src = rte_be_to_cpu_16(udp->src_port);
        l4_port_dst = rte_be_to_cpu_16(udp->dst_port);
    }

    printf("[pkt] ETH %s -> %s  IP %s -> %s  proto=%s  ports=%u->%u\n",
           src_mac, dst_mac, src_ip, dst_ip, transport, l4_port_src, l4_port_dst);
}

static void
print_ipv6_packet(const struct rte_ether_hdr *eth, const struct rte_ipv6_hdr *ip6)
{
    char src_mac[32];
    char dst_mac[32];
    char src_ip[INET6_ADDRSTRLEN];
    char dst_ip[INET6_ADDRSTRLEN];
    const uint8_t *l4 = (const uint8_t *)ip6 + sizeof(struct rte_ipv6_hdr);
    const struct rte_tcp_hdr *tcp = (const struct rte_tcp_hdr *)l4;
    const struct rte_udp_hdr *udp = (const struct rte_udp_hdr *)l4;
    uint16_t l4_port_src = 0;
    uint16_t l4_port_dst = 0;
    const char *transport = proto_name(ip6->proto);

    format_mac(&eth->src_addr, src_mac, sizeof(src_mac));
    format_mac(&eth->dst_addr, dst_mac, sizeof(dst_mac));
    inet_ntop(AF_INET6, &ip6->src_addr, src_ip, sizeof(src_ip));
    inet_ntop(AF_INET6, &ip6->dst_addr, dst_ip, sizeof(dst_ip));

    if (ip6->proto == IPPROTO_TCP) {
        l4_port_src = rte_be_to_cpu_16(tcp->src_port);
        l4_port_dst = rte_be_to_cpu_16(tcp->dst_port);
    } else if (ip6->proto == IPPROTO_UDP) {
        l4_port_src = rte_be_to_cpu_16(udp->src_port);
        l4_port_dst = rte_be_to_cpu_16(udp->dst_port);
    }

    printf("[pkt] ETH %s -> %s  IPv6 %s -> %s  proto=%s  ports=%u->%u\n",
           src_mac, dst_mac, src_ip, dst_ip, transport, l4_port_src, l4_port_dst);
}

static void
print_packet_info(struct rte_mbuf *mbuf, uint16_t port_id)
{
    const struct rte_ether_hdr *eth = rte_pktmbuf_mtod(mbuf, struct rte_ether_hdr *);
    uint16_t ether_type = rte_be_to_cpu_16(eth->ether_type);
    const uint8_t *payload = (const uint8_t *)(eth + 1);

    printf("[rx] port=%u len=%u\n", port_id, mbuf->data_len + mbuf->pkt_len);

    if (ether_type == RTE_ETHER_TYPE_IPV4) {
        const struct rte_ipv4_hdr *ip = (const struct rte_ipv4_hdr *)payload;
        print_ipv4_packet(eth, ip);
        return;
    }

    if (ether_type == RTE_ETHER_TYPE_IPV6) {
        const struct rte_ipv6_hdr *ip6 = (const struct rte_ipv6_hdr *)payload;
        print_ipv6_packet(eth, ip6);
        return;
    }

    {
        char src_mac[32];
        char dst_mac[32];
        format_mac(&eth->src_addr, src_mac, sizeof(src_mac));
        format_mac(&eth->dst_addr, dst_mac, sizeof(dst_mac));
        printf("[pkt] ETH %s -> %s  proto=UNKNOWN  src_ip=NA  dst_ip=NA\n",
               src_mac, dst_mac);
    }
}

static int
init_port(uint16_t port_id, struct rte_mempool *mp)
{
    struct rte_eth_conf port_conf = {0};
    struct rte_eth_rxconf rxconf;
    struct rte_eth_txconf txconf;
    int ret;

    ret = rte_eth_dev_configure(port_id, 1, 1, &port_conf);
    if (ret != 0) {
        rte_exit(EXIT_FAILURE, "rte_eth_dev_configure(port %u) failed: %d\n", port_id, ret);
    }

    memset(&rxconf, 0, sizeof(rxconf));
    memset(&txconf, 0, sizeof(txconf));

    ret = rte_eth_rx_queue_setup(port_id, 0, RX_DESC_DEFAULT,
                                rte_eth_dev_socket_id(port_id), &rxconf, mp);
    if (ret != 0) {
        rte_exit(EXIT_FAILURE, "rte_eth_rx_queue_setup(port %u) failed: %d\n", port_id, ret);
    }

    ret = rte_eth_tx_queue_setup(port_id, 0, TX_DESC_DEFAULT,
                                rte_eth_dev_socket_id(port_id), &txconf);
    if (ret != 0) {
        rte_exit(EXIT_FAILURE, "rte_eth_tx_queue_setup(port %u) failed: %d\n", port_id, ret);
    }

    ret = rte_eth_promiscuous_enable(port_id);
    if (ret != 0) {
        fprintf(stderr, "Enable promiscuous mode on port %u failed: %d\n", port_id, ret);
    }

    ret = rte_eth_dev_start(port_id);
    if (ret != 0) {
        rte_exit(EXIT_FAILURE, "rte_eth_dev_start(port %u) failed: %d\n", port_id, ret);
    }

    return 0;
}

static void
forward_packets(void)
{
    struct rte_mbuf *rx_pkts[MAX_BURST];
    uint16_t port_id;
    uint16_t tx_port;
    uint16_t nb_rx;
    uint16_t nb_tx;
    unsigned int i;

    while (!force_quit) {
        for (port_id = 0; port_id < APP_PORT_COUNT; ++port_id) {
            tx_port = (port_id == 0) ? 1 : 0;
            nb_rx = rte_eth_rx_burst(port_id, 0, rx_pkts, MAX_BURST);
            if (nb_rx == 0)
                continue;

            for (i = 0; i < nb_rx; ++i)
                print_packet_info(rx_pkts[i], port_id);

            nb_tx = rte_eth_tx_burst(tx_port, 0, rx_pkts, nb_rx);
            if (nb_tx < nb_rx) {
                rte_pktmbuf_free_bulk(&rx_pkts[nb_tx], nb_rx - nb_tx);
            }
        }
    }
}

int
main(int argc, char **argv)
{
    struct rte_mempool *mp;
    uint16_t port_id;
    int ret;

    signal(SIGINT, sigint_handler);
    signal(SIGTERM, sigint_handler);

    ret = rte_eal_init(argc, argv);
    if (ret < 0)
        rte_exit(EXIT_FAILURE, "Error with EAL initialization\n");

    mp = rte_pktmbuf_pool_create("VHOST_BRIDGE_MBUF_POOL",
                                 MBUF_COUNT,
                                 MBUF_CACHE_SIZE,
                                 0,
                                 RTE_MBUF_DEFAULT_BUF_SIZE,
                                 rte_socket_id());
    if (mp == NULL)
        rte_exit(EXIT_FAILURE, "Could not create mbuf pool\n");

    if (rte_eth_dev_count_avail() < APP_PORT_COUNT) {
        rte_exit(EXIT_FAILURE,
                 "Need at least %d ports; found %d.\n",
                 APP_PORT_COUNT, rte_eth_dev_count_avail());
    }

    for (port_id = 0; port_id < APP_PORT_COUNT; ++port_id) {
        init_port(port_id, mp);
    }

    printf("vhost_bridge running. Forwarding packets from port 0 to 1, and 1 to 0.\n");
    forward_packets();

    for (port_id = 0; port_id < APP_PORT_COUNT; ++port_id)
        rte_eth_dev_stop(port_id);

    rte_eal_cleanup();
    return 0;
}
