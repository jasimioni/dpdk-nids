# flow_feature_extractor

This app mirrors the small vhost-bridge pattern from the repo, but it adds lightweight flow tracking and feature extraction. Each connection is identified by the standard 5-tuple (source IP, source port, destination IP, destination port, and protocol), and the app records the first 20 bytes of payload for each flow. It also prints events when a flow reaches 20 packets, when the flow is idle for more than 2 seconds, and when a connection is closed with TCP FIN or RST.

## What it does

- Configures two DPDK Ethernet ports the same way the bridge example does.
- Parses IPv4 and IPv6 traffic, extracts the 5-tuple, and tracks flow state in an in-memory hash table.
- Stores basic counters such as packet count, total bytes, and cumulative TCP flags.
- Captures the first 20 bytes of payload for each connection as a feature slice.
- Prints events for:
  - 20-packet threshold reached
  - flow idle for more than 2 seconds
  - TCP FIN/RST closure

## Build

Make sure the DPDK development package is installed and available in your environment before building this app.

```bash
cd /home/ubuntu/dpdk-nids/src/flow_feature_extractor
make
```

If your DPDK libraries are not in the default pkg-config path, source the DPDK environment first:

```bash
source /opt/dpdk/x86_64-native-linuxapp-gcc/share/dpdk/dpdk-sdk-env.sh
# or the path exported by your local DPDK installation
```

Then build again:

```bash
make clean && make
```

## Run

This app is meant to run with two vhost-user ports, similar to the existing bridge example:

```bash
sudo ./flow_feature_extractor -l 4-5 --file-prefix=flowfx --no-pci \
  --vdev 'net_virtio_user0,path=/tmp/vhost-user1,server=1' \
  --vdev 'net_virtio_user1,path=/tmp/vhost-user2,server=1' --
```

The app will forward packets between the two ports while printing flow events to stdout.

## Example output

```text
flow_feature_extractor running. Tracking flows and reporting events at 20 packets, 2s idle expiry, and FIN closure.
[flow] 10.0.0.10:12345->10.0.0.20:80/TCP reached 20 packets
[flow] 10.0.0.10:12345->10.0.0.20:80/TCP closed: TCP FIN/RST received
[flow] 10.0.0.10:12345->10.0.0.20:80/TCP idle for >2s; garbage collecting
```

## Mode 1 QUIC feature extraction

The active packet path is now the modular `features_m1/m1_pipeline.c` facade. Each received `rte_mbuf` is passed as `const` to `m1_process_packet()` and is forwarded immediately after inspection; no Mode 1 code changes packet bytes, frees an mbuf, or performs blocking file I/O on the forwarding path. Completed records are copied into preallocated `rte_mempool` objects and queued on separate packet/flow/aggregate `rte_ring` instances. A worker lcore writes the CSV files. If no secondary lcore is available, bounded draining occurs in the control/periodic path.

### Runtime modules

- `pkt`: isolated UDP/QUIC packet features.
- `flow`: CID/5-tuple correlated flow state and Welford statistics.
- `agg`: bounded 1s, 30s, and 60s source/destination/pair aggregation.
- `decrypt`: reserved, wired RFC 9001 Initial-decryption hook (currently returns zeroed TLS flags; enable after implementing AEAD/HKDF details).

```bash
# Packet extractor only
sudo ./flow_feature_extractor -l 4-5 --file-prefix=flowfx --no-pci \
  --vdev 'net_virtio_user0,path=/tmp/vhost-user1,server=1' \
  --vdev 'net_virtio_user1,path=/tmp/vhost-user2,server=1' -- \
  --m1-modules pkt --m1-export-dir /var/lib/nids/m1-pkt

# Flow extractor only
sudo ./flow_feature_extractor -l 4-5 --file-prefix=flowfx --no-pci \
  --vdev 'net_virtio_user0,path=/tmp/vhost-user1,server=1' \
  --vdev 'net_virtio_user1,path=/tmp/vhost-user2,server=1' -- \
  --m1-modules flow --m1-idle-sec 15

# Aggregator only
sudo ./flow_feature_extractor -l 4-5 --file-prefix=flowfx --no-pci \
  --vdev 'net_virtio_user0,path=/tmp/vhost-user1,server=1' \
  --vdev 'net_virtio_user1,path=/tmp/vhost-user2,server=1' -- \
  --m1-modules agg

# All primary modules, alternate QUIC port, 30s flow snapshots
sudo ./flow_feature_extractor -l 4-5 --file-prefix=flowfx --no-pci \
  --vdev 'net_virtio_user0,path=/tmp/vhost-user1,server=1' \
  --vdev 'net_virtio_user1,path=/tmp/vhost-user2,server=1' -- \
  --m1-modules all --m1-quic-port 443 --m1-snapshot-sec 30 \
  --m1-export-dir /var/lib/nids/m1
```

Runtime defaults compile in all primary modules. A reduced binary can be built by overriding `M1_COMPILE_FLAGS`, for example:

```bash
make clean
make M1_COMPILE_FLAGS='-DENABLE_M1_PKT'
```

### Output schemas

`m1_packets.csv` uses this exact header:

```text
timestamp_ns,src_ip,dst_ip,src_port,dst_port,ip_version,ip_proto,ip_ttl,udp_len,direction,is_valid_quic,is_gquic,header_form,fixed_bit,spin_bit,quic_version,pkt_type,dcid_len,scid_len,token_len,coalesced_pkt_count,trailing_bytes_after_length,initial_under_1200,invalid_cid_len,malformed_varint,truncated_header,non_quic_on_udp443,nested_ip_tcp_udp_sig,header_entropy,payload_hash64,has_sni,has_psk_ext,has_post_hs_auth,has_fallback_scsv,missing_mandatory_tp,forbidden_frame_in_initial,crypto_offset_overlap,has_app_close_0x1d
```

`m1_flows.csv` uses this exact header:

```text
emitted_ns,flow_id,client_ip,server_ip,client_ip_version,flow_duration_us,pkts_c2s,pkts_s2c,bytes_c2s,bytes_s2c,bytes_pre_hs_c2s,bytes_pre_hs_s2c,amplification_ratio_pre_hs,pkts_ratio_s2c_c2s,cnt_initial,cnt_0rtt,cnt_handshake,cnt_1rtt,cnt_retry,cnt_vn,cnt_coalesced_total,cnt_malformed,pkt_len_mean_c2s,pkt_len_var_c2s,pkt_len_min_c2s,pkt_len_max_c2s,pkt_len_mean_s2c,pkt_len_var_s2c,pkt_len_min_s2c,pkt_len_max_s2c,iat_mean_us_c2s,iat_var_us_c2s,iat_min_us_c2s,iat_max_us_c2s,iat_mean_us_s2c,iat_var_us_s2c,iat_min_us_s2c,iat_max_us_s2c,initial_to_srv_resp_us,handshake_completed,dropped_shortly_after_hs,ip_migration_count,distinct_src_ips,distinct_src_ip_values,ttl_min_c2s,ttl_max_c2s,ttl_min_s2c,ttl_max_s2c,ttl_divergence_count,conflicting_initial_resp_count,dup_0rtt_payload_count,token_present,spin_bit_transitions,table_full_drops,close_reason
```

`m1_aggregates.csv` uses this exact header:

```text
window_start_ns,window_end_ns,window_sec,scope,ip_version,src_ip,dst_ip,packets,distinct_dst_ports_udp,distinct_dst_ports_tcp,distinct_dst_ips,udp_unreplied_ratio,non_quic_udp443_pps,initial_pps,total_udp443_pps,initial_under_1200_pps,distinct_src_ips_count,distinct_dcids_count,ratio_hs_to_initial,ratio_1rtt_to_initial,retry_pps,avg_amplification_ratio_pre_hs,concurrent_0rtt_dcids,ratio_0rtt_to_total,parallel_short_hs_drops_30s,wave_burst_count_60s,new_initial_rate_per_src,dcid_reuse_across_flows_count,distinct_scids_received_per_src,ratio_sessions_without_1rtt,short_aborted_hs_burst_count,quic_fail_to_tcp443_count,udp_to_unexpected_tcp_resp_count,concurrent_tcp_syn_pps,concurrent_icmp_pps,dual_role_same_host_flows,avg_server_resp_latency_us
```

Run `make test` for raw-byte parser tests and `make test-sanitize` for ASan/UBSan validation.
