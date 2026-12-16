# Mode 1 Feature Reference

This document describes the feature vectors produced by the three Mode 1 modules:

1. **Per-packet module** (`M1_MOD_PKT`): one CSV row for each successfully parsed UDP packet, including non-QUIC UDP traffic on the configured QUIC port.
2. **CID/5-tuple flow module** (`M1_MOD_FLOW_CID`): stateful QUIC features correlated through learned CIDs and 5-tuples, emitted on periodic snapshots and idle expiry.
3. **CID-independent aggregation module** (`M1_MOD_AGG_NOCID`): bounded 1-, 30-, and 60-second records for source IPs, destination IPs, and directional IP pairs. It includes UDP, TCP, and ICMP traffic.

The implementation is passive and read-only. Features must be interpreted as observations rather than proof of an attack. NAT, load balancers, path asymmetry, packet loss, encrypted 1-RTT headers, fragmentation, and incomplete capture can all affect them.

## Common encodings and conventions

### IP addresses

- IPv4 and IPv6 addresses are stored internally as 16-byte arrays.
- The first four bytes contain an IPv4 address; the remaining bytes are zero.
- `ip_version` distinguishes IPv4 (`4`) from IPv6 (`6`).
- CSV addresses are rendered with `inet_ntop()`.
- A zero address in an aggregation row means that component is not part of that row's scope. For example, a source-scoped row has `src_ip` populated and `dst_ip` set to zero.

### Direction

`direction` uses:

| Value | Meaning |
|---:|---|
| `0` | Unknown. The normal packet logic attempts a fallback, so this is mainly an internal/parser value. |
| `1` | Client to server (`C2S`) |
| `2` | Server to client (`S2C`) |

Direction is primarily inferred from the configured QUIC port (`443` by default): destination port equal to the QUIC port is C2S, and source port equal to the QUIC port is S2C. If neither port matches, the ingress port is used as a deterministic fallback.

### QUIC packet type

`pkt_type` uses the normalized value:

| Value | Packet type |
|---:|---|
| `0` | Invalid/unknown |
| `1` | Initial |
| `2` | 0-RTT |
| `3` | Handshake |
| `4` | Retry |
| `5` | Version Negotiation |
| `6` | Short Header / 1-RTT |

QUIC v1 and v2 type-bit mappings are normalized to these values. gQUIC is detected separately and is not assigned a standard QUIC packet type.

### Time

- Packet and emitted timestamps are nanoseconds derived from DPDK's TSC with 128-bit intermediate arithmetic.
- Flow durations and inter-arrival times are microseconds.
- Aggregation windows are nominal 1, 30, and 60 seconds. Each entry starts when its key is first observed, so windows are per-key tumbling windows rather than globally wall-clock-aligned windows.

### Bounds and parser limitations

- Only a single-segment `rte_mbuf` is accepted; chained mbufs are rejected.
- Every parsed L2/L3/L4 field is bounded by the first mbuf segment's `data_len`.
- IPv4, IPv6, TCP, UDP, ICMP, ICMPv6, VLAN/QinQ, and common IPv6 extension headers are checked before reads.
- IPv4/IPv6 fragments are identified, but their transport-layer contents are not decoded.
- QUIC varints support 1, 2, 4, and 8 bytes.
- QUIC CID fields over 20 bytes are flagged as invalid and are not used for flow aliases.
- A passive observer cannot reliably decrypt short-header packet types or infer application-level fields without endpoint secrets.

# Module 1: Per-packet features

Output: `m1_packets.csv`  
Structure: `m1_pkt_features_t`  
State: none; each record is derived from one packet  
Scope: successfully parsed IPv4/IPv6 UDP packets processed by the pipeline

## Network and capture metadata

### `timestamp_ns`

Packet processing time in nanoseconds, derived from `rte_rdtsc()` and the TSC frequency. This is a local sensor timestamp, not a timestamp extracted from the packet.

**ML use:** temporal ordering, rate calculation, burst detection, replay timing, and correlation with other capture sources.

**Caveat:** it reflects the time the bridge observes the packet rather than original endpoint transmission time.

### `src_ip`, `dst_ip`

IPv4 or IPv6 source and destination addresses from the network header.

**ML use:** identity and geolocation-like grouping, source/destination concentration, spoofing analysis, and pairing with reputation data outside this extractor.

**Privacy note:** raw IP addresses are directly identifying network data and should be handled according to deployment policy.

### `src_port`, `dst_port`

UDP source and destination ports in host byte order.

**ML use:** QUIC-server classification, high-port churn, scanning, service identification, and NAT/port reuse analysis.

### `ip_version`

Network-layer version: `4` for IPv4 or `6` for IPv6.

**ML use:** protocol-family distributions and IPv4/IPv6 attack differences.

### `ip_proto`

IP protocol number. Per-packet Mode 1 records are for UDP packets, so the normal value is `17`.

### `ip_ttl`

IPv4 Time To Live or IPv6 Hop Limit.

**ML use:** path-length observation, injection/spoofing hints, and consistency analysis across flow observations.

**Caveat:** TTL naturally changes if routing topology changes.

### `udp_len`

The 16-bit length from the UDP header, in bytes, including the 8-byte UDP header. Packets with a UDP length below 8 or extending beyond available packet data are rejected by the parser.

**ML use:** datagram-size anomalies, minimum Initial-size violations, and amplification/flood characterization.

### `direction`

Inferred C2S or S2C classification. See the common direction convention above.

**ML use:** separates client traffic patterns from server responses and is used by the flow and aggregation modules.

**Caveat:** a nonstandard QUIC service port or unusual bridge topology may cause fallback inference to be wrong.

## Cleartext QUIC metadata

### `is_valid_quic`

A Boolean-like byte set to `1` when basic cleartext QUIC syntax is acceptable:

- a recognizable gQUIC public-header signature; or
- a short header with the Fixed Bit set; or
- a supported QUIC long-header format that can be bounded according to its declared Length, CIDs, token, and packet type.

**ML use:** separates likely QUIC from arbitrary UDP/443 data and contributes to `non_quic_on_udp443`.

**Caveat:** this is structural validity, not cryptographic validation. A syntactically plausible header may still contain invalid authentication tags or ciphertext.

### `is_gquic`

`1` when the payload matches the supported legacy gQUIC signature: a public-header-style first byte followed by ASCII `Q0xx` in bytes 1–4.

**ML use:** identifies legacy protocol use, downgrade attempts, or anomalous old-client traffic.

**Caveat:** the detector is intentionally lightweight and does not implement every historic gQUIC dialect.

### `header_form`

`1` for Long Header, `0` for Short Header. gQUIC does not have the RFC 9000 long/short-header form and may retain a default value.

**ML use:** correlates traffic with handshake versus established-connection phases and detects unusual header mixtures.

### `fixed_bit`

`1` if bit `0x40` is set in the first QUIC header byte.

**ML use:** Fixed Bit violations are used as a QUIC downgrade/fuzzing signal. RFC long and short packet formats require this bit where applicable.

### `spin_bit`

Bit `0x20` from a Short Header packet. It is zero for long-header packets because the field occupies a different meaning in that form.

**ML use:** flow-level transition counting can reveal path/latency effects, though QUIC endpoints may disable spin-bit use.

### `quic_version`

32-bit QUIC version from a Long Header in network byte order.

Recognized values include:

- `0x00000000`: Version Negotiation
- `0x00000001`: QUIC v1
- `0x6b3343cf`: QUIC v2

Short headers carry no visible version and therefore leave this zero.

**ML use:** version distributions, version-downgrade indicators, unsupported-version probing, and v1/v2 fingerprinting.

### `pkt_type`

Normalized QUIC packet type listed in the common encoding table.

**ML use:** phase distribution, incomplete handshakes, 0-RTT flooding, Retry abuse, and Version Negotiation churn.

**Caveat:** short-header packets are classified as 1-RTT based on header form and cannot be subdivided into protected application/control contents without decryption.

### `dcid_len`

Destination Connection ID length parsed from a Long Header. Values greater than 20 set `invalid_cid_len` and invalidate basic conformance.

Short Headers do not encode a CID length. The flow module may probe previously learned CID lengths while matching a short header, but the packet feature itself reports zero.

### `scid_len`

Source Connection ID length parsed from a Long Header. Values above 20 are invalid under RFC 9000's CID-length limit.

### `token_len`

QUIC varint value for the Initial packet token length. This field is zero for packet types without a token field.

**ML use:** token presence, Retry-token behavior, address validation, and token-length anomalies.

**Caveat:** a nonzero value confirms bytes are structurally present but does not prove that the token is valid.

### `coalesced_pkt_count`

Number of recognized QUIC packet boundaries in the UDP payload. The parser walks long-header `Length` fields and counts a trailing valid Short Header as part of the coalesced datagram. Counting stops at Retry, Version Negotiation, fixed-bit failure, malformed boundaries, or recognized trailing padding.

**ML use:** coalescing behavior, unusual datagram composition, and packet-amplification/fuzzing detection.

**Caveat:** encrypted padding can be indistinguishable from another malformed packet to a passive parser. This count is an exact count only for boundaries visible from cleartext long-header Length fields and the recognized final short header.

### `trailing_bytes_after_length`

Number of bytes left after the last fully declared long-header packet when the remaining area is classified as padding or an unparseable trailing region.

**ML use:** malformed Length fields, padding anomalies, smuggling indicators, and implementation fingerprinting.

## Packet anomaly indicators

### `initial_under_1200`

`1` when a client-to-server Initial is carried in a UDP length below 1200 bytes.

**ML use:** QUIC anti-amplification and datagram-size policy violation. RFC 9000 requires client Initial datagrams sent over IPv4/IPv6 to be padded to at least 1200 bytes until this requirement is satisfied by the protocol state.

**Caveat:** this implementation checks the UDP length field, so it represents a wire-observation policy signal and not endpoint-internal compliance.

### `invalid_cid_len`

`1` when either the DCID or SCID length in a Long Header is greater than 20 bytes.

**ML use:** malformed-header detection, parser abuse, and state-exhaustion probing.

### `malformed_varint`

`1` when a required QUIC varint cannot be decoded because the indicated 1/2/4/8-byte width exceeds the available payload.

**ML use:** Length-token/token-length manipulation, fuzzing, parser-stress input, and protocol violation detection.

### `truncated_header`

`1` when a required cleartext header component exceeds available data. Examples include truncated CIDs, Initial tokens, packet Length fields, or declared packet bodies.

**ML use:** packet truncation, offload-capture anomalies, malformed traffic, and boundary-condition attacks.

**Caveat:** capture truncation or NIC snaplen limits can produce the same indicator.

### `non_quic_on_udp443`

`1` when either UDP port is the configured QUIC port and `is_valid_quic` is false.

**ML use:** UDP/443 misuse, service probing, tunneling, fuzzing, and encrypted non-QUIC traffic identification.

**Caveat:** a valid private QUIC dialect, gQUIC variant, or unsupported future QUIC version may be counted as nonconforming.

### `nested_ip_tcp_udp_sig`

`1` when the first UDP payload byte matches a leading IPv4 signature (`0x40..0x4f`) or IPv6 signature (`0x60..0x6f`).

**ML use:** anomalous IP-in-UDP encapsulation, tunneling, or malformed nested packet indications.

**Caveat:** this is only a leading-nibble signature, not a validated nested packet. False positives are possible because encrypted/random payload can start with those values.

### `header_entropy`

Shannon entropy of the first 32 UDP payload bytes, in bits per byte, with range 0–8. The formula is:

$$
H=-\sum_{b=0}^{255} p(b)\log_2 p(b)
$$

Only the first 32 bytes are sampled to keep the operation bounded.

**ML use:** distinguishes highly structured cleartext/public headers from pseudorandom payload and complements protocol-validity checks.

**Caveat:** 32 bytes are a small sample; entropy is a structural heuristic, not an encryption detector.

### `payload_hash64`

A 64-bit FNV-1a hash of the complete UDP payload. The hash is computed on the wire bytes seen by the bridge.

**ML use:** replay fingerprints, duplicate 0-RTT payload identification, and repeated-payload analysis without retaining packet copies.

**Caveat:** hashes can collide. QUIC encryption normally changes ciphertext after retransmission due to packet-number and nonce changes, so absence of an identical hash does not prove absence of replay.

## Optional Initial-decryption hook fields

These fields are always present in the packet CSV schema, but the current public-salt Initial-decryption hook is a stub. All are `0` unless a full deterministic Initial decryption and TLS/QUIC frame parser is implemented and enabled.

### `has_sni`

Would indicate that a plaintext TLS `ClientHello` parsed from a decrypted Initial contains a Server Name Indication extension.

### `has_psk_ext`

Would indicate a TLS Pre-Shared Key extension, useful for 0-RTT/resumption analysis.

### `has_post_hs_auth`

Would indicate the TLS post-handshake authentication extension or associated negotiation state, where visible in ClientHello.

### `has_fallback_scsv`

Would indicate `TLS_FALLBACK_SCSV`, useful for fallback/downgrade investigation.

### `missing_mandatory_tp`

Would indicate missing mandatory QUIC transport parameters in decrypted TLS data.

### `forbidden_frame_in_initial`

Would indicate a QUIC frame type not permitted in Initial packet-number space.

### `crypto_offset_overlap`

Would indicate overlapping CRYPTO frame offsets/ranges that are suspicious or violate stream consistency rules.

### `has_app_close_0x1d`

Would indicate the legacy/application-level close code/frame identifier represented by `0x1d`, where that protocol interpretation is applicable.

# Module 2: CID/5-tuple flow features

Output: `m1_flows.csv`  
Structure: `m1_flow_features_t`  
State: up to `M1_MAX_FLOWS` active entries  
Association: learned DCID/SCID aliases, with directional 5-tuple fallback

Flow records are cumulative snapshots. They are emitted:

- periodically after `m1-snapshot-sec` (default 30 seconds), with `close_reason = 1`;
- when idle for `m1-idle-sec` (default 15 seconds), with `close_reason = 2`.

The flow table does not store packet histories. Size and IAT statistics are maintained using Welford's online algorithm with $O(1)$ memory.

## Identity and emission metadata

### `emitted_ns`

Time at which the snapshot or close record is emitted, in nanoseconds.

### `flow_id`

A monotonically increasing process-local identifier assigned to the active flow entry. It is not derived from a CID and is not stable across restarts.

### `client_ip`

Stable client endpoint IP selected when the flow is created. If capture begins with a C2S packet, it is that packet's source; if capture begins with an S2C packet, it is that packet's destination.

### `server_ip`

Server endpoint IP learned from the destination address of a valid client-to-server QUIC Initial packet. The value is retained for the lifetime of the flow after the first matching Initial is observed, including when capture began with a server response or another QUIC packet type.

If no valid C2S Initial is associated with the flow, the server endpoint could not be established and `server_ip` is exported as an empty CSV field (null). The extractor does not infer the flow's `server_ip` from arbitrary non-Initial QUIC packets merely because an address is present as their destination.

### `client_ip_version`

IP version of the client endpoint (`4` or `6`). The server address uses the same ordinary dotted-IPv4 or IPv6 text representation; when an Initial spanning a different IP version is observed, the exporter formats `server_ip` according to that Initial's IP version.

### `flow_duration_us`

Microseconds between the flow entry's first observed packet and the current snapshot/idle-expiry time.

### `close_reason`

| Value | Meaning |
|---:|---|
| `1` | Periodic snapshot; flow remains active |
| `2` | Idle expiry; flow aliases are removed and entry is released |

Snapshots retain cumulative values. Downstream consumers should not sum overlapping periodic snapshots as if they were disjoint intervals unless they subtract the previous snapshot.

## Volume and amplification

### `pkts_c2s`

Number of observed C2S UDP packets associated with the flow.

### `pkts_s2c`

Number of observed S2C UDP packets associated with the flow.

### `bytes_c2s`

Sum of complete captured packet lengths in the C2S direction. This uses `view->packet_len`, so it includes Ethernet/IP/UDP/QUIC bytes visible in the capture.

### `bytes_s2c`

Sum of complete captured packet lengths in the S2C direction.

### `bytes_pre_hs_c2s`

C2S packet bytes accumulated before `handshake_completed` becomes true.

### `bytes_pre_hs_s2c`

S2C packet bytes accumulated before `handshake_completed` becomes true.

### `amplification_ratio_pre_hs`

$$
\frac{\text{bytes\_pre\_hs\_s2c}}{\max(1,\text{bytes\_pre\_hs\_c2s})}
$$

**ML use:** reflection/amplification detection, Retry/Initial abuse, and asymmetric server responses.

**Caveat:** retransmission, capture loss, and lost C2S packets can inflate this ratio.

### `pkts_ratio_s2c_c2s`

$$
\frac{\text{pkts\_s2c}}{\max(1,\text{pkts\_c2s})}
$$

This captures response/request packet asymmetry independently of byte size.

## QUIC packet distribution

### `cnt_initial`

Number of packets classified as Initial.

**ML use:** Initial floods, failed handshake churn, and Retry/address-validation analysis.

### `cnt_0rtt`

Number of packets classified as 0-RTT.

**ML use:** 0-RTT flooding, replay candidates, and resumption behavior.

### `cnt_handshake`

Number of Handshake packets.

### `cnt_1rtt`

Number of Short Header packets, used as the visible proxy for 1-RTT traffic.

### `cnt_retry`

Number of Retry packets.

### `cnt_vn`

Number of Version Negotiation packets.

### `cnt_coalesced_total`

For datagrams with more than one visible QUIC packet, this adds that datagram's full visible packet count. Single-packet datagrams contribute zero.

**ML use:** unusual coalescing and dense response behavior.

### `cnt_malformed`

Number of flow-correlated packets with at least one of `malformed_varint`, `truncated_header`, or `invalid_cid_len`.

**Caveat:** malformed packets not already associated through a learned CID or tuple cannot create a flow and are therefore absent from flow-level counts.

## Packet-size statistics

Welford's recurrence maintains mean and sum of squared deviations. Exported variance is population variance:

$$
\sigma^2 = \frac{M_2}{N}
$$

where $N$ is the number of observed values. Values are packet lengths in bytes.

### `pkt_len_mean_c2s`

Mean observed complete packet length in the C2S direction.

### `pkt_len_var_c2s`

Population variance of C2S packet length.

### `pkt_len_min_c2s`

Minimum C2S complete packet length. It is `0` if no C2S packet was observed.

### `pkt_len_max_c2s`

Maximum C2S complete packet length. It is `0` if no C2S packet was observed.

### `pkt_len_mean_s2c`

Mean observed complete packet length in the S2C direction.

### `pkt_len_var_s2c`

Population variance of S2C packet length.

### `pkt_len_min_s2c`

Minimum S2C complete packet length. It is `0` if no S2C packet was observed.

### `pkt_len_max_s2c`

Maximum S2C complete packet length. It is `0` if no S2C packet was observed.

## Inter-arrival time statistics

IAT values are measured between consecutive packets in the same direction, not between arbitrary packets in the full bidirectional flow. Values are in microseconds and use the same Welford algorithm as packet sizes.

### `iat_mean_us_c2s`

Mean C2S inter-arrival time.

### `iat_var_us_c2s`

Population variance of C2S inter-arrival times.

### `iat_min_us_c2s`

Minimum C2S inter-arrival time. It remains `0` until at least two C2S packets are seen.

### `iat_max_us_c2s`

Maximum C2S inter-arrival time. It remains `0` until at least two C2S packets are seen.

### `iat_mean_us_s2c`

Mean S2C inter-arrival time.

### `iat_var_us_s2c`

Population variance of S2C inter-arrival times.

### `iat_min_us_s2c`

Minimum S2C inter-arrival time.

### `iat_max_us_s2c`

Maximum S2C inter-arrival time.

## Handshake progression and abuse indicators

### `initial_to_srv_resp_us`

Time in microseconds from the first observed Initial to the first observed S2C packet correlated to the flow.

**ML use:** server latency, timeout/flood reactions, and persistent response degradation.

**Caveat:** a server response can be observed after the first Initial even if it is not a direct semantic response to that Initial.

### `handshake_completed`

`1` once the flow has observed:

1. an Initial,
2. a Handshake packet, and
3. a Short Header/1-RTT packet.

This is a passive progression heuristic, not proof of successful TLS or QUIC cryptographic state.

### `dropped_shortly_after_hs`

`1` only when an idle-closed flow:

- completed the passive handshake progression,
- observed at most two 1-RTT packets, and
- became idle within two seconds of the first observed Handshake packet.

**ML use:** QUIC-loris/short post-handshake connection patterns.

**Caveat:** legitimate short-lived requests or asymmetric capture can look similar.

### `ip_migration_count`

Number of C2S packets whose source IP differs from the flow's original client IP but whose CID still maps to this active flow.

**ML use:** legitimate QUIC migration and suspicious CID reuse/spoofing.

**Caveat:** one client can migrate repeatedly; the counter is event-based, not distinct-path based.

### `distinct_src_ips`

Number of distinct C2S source IPs stored for the flow, capped at `M1_DISTINCT_IP_CAP` (8).

### `distinct_src_ip_values`

A pipe-separated CSV field containing those stored source addresses. The field is quoted in the CSV.

**Caveat:** after eight values, additional distinct source IPs do not increase this field.

### `ttl_min_c2s`, `ttl_max_c2s`

Minimum and maximum IPv4 TTL or IPv6 Hop Limit for C2S packets.

### `ttl_min_s2c`, `ttl_max_s2c`

Minimum and maximum TTL/Hop Limit for S2C packets.

### `ttl_divergence_count`

Number of packet updates for which the current directional TTL range differs (`min != max`), provided both directional ranges have been initialized.

**ML use:** route changes, middlebox effects, or injected/spoofed responses with inconsistent TTL histories.

**Caveat:** this is intentionally a cumulative event count, not a count of unique TTL values or route changes.

### `conflicting_initial_resp_count`

Number of S2C Initial packets whose SCID hash differs from the first S2C Initial SCID hash seen for the flow.

**ML use:** conflicting server responses, Version Forgery-like behavior, spoofed Retry/response hypotheses, and load-balancer consistency monitoring.

### `dup_0rtt_payload_count`

Number of 0-RTT packet payload hashes that match one of the last `M1_RECENT_0RTT_CAP` (8) hashes retained for the flow.

**ML use:** passive 0-RTT replay detection.

**Caveat:** hashes are not cryptographic collision guarantees, and retained history is deliberately bounded.

### `token_present`

`1` if any associated Initial packet had `token_len > 0`.

**ML use:** Retry/address-validation flows, token reuse analysis, and distinctions between first flight and Retry-assisted connection attempts.

### `spin_bit_transitions`

Number of transitions in the observed Short Header spin bit compared with the previous Short Header packet in the flow.

**ML use:** path/timing experiments and endpoint fingerprinting.

**Caveat:** spin behavior can be intentionally disabled or randomized by QUIC implementations, and transitions alone do not indicate an attack.

## Flow-table health

### `table_full_drops`

Process-global count of attempted new valid flows that could not be allocated because all `M1_MAX_FLOWS` entries were active. The same current value is copied into every emitted flow row.

**ML use:** sensor saturation, state-exhaustion pressure, and data-loss interpretation.

**Operational use:** values increasing rapidly indicate that flow capacity or idle timeout should be reviewed.

# Module 3: CID-independent aggregation

Output: `m1_aggregates.csv`  
Structure: `m1_agg_features_t`  
State: bounded hash tables for three independent windows  
Scope encodings:

| `scope` | Key | `src_ip` | `dst_ip` |
|---:|---|---|---|
| `1` | Source IP | populated | zero |
| `2` | Destination IP | zero | populated |
| `3` | Directional source/destination pair | populated | populated |

The module processes UDP, TCP, and ICMP/ICMPv6 traffic. It intentionally does not depend on successful CID correlation.

## Window identity and resource behavior

### `window_start_ns`

Start time of this key's current tumbling window, in nanoseconds. This begins at first observation for that key.

### `window_end_ns`

Time the record was closed/emitted. It is normally the first packet/periodic check after the nominal window duration, so it may be slightly larger than the nominal end.

### `window_sec`

Nominal duration: `1`, `30`, or `60` seconds in the default configuration.

### `scope`

Aggregation key type: source (`1`), destination (`2`), or directional pair (`3`).

### `ip_version`

IP version of the aggregation key.

### `src_ip`, `dst_ip`

Address components of the active scope. Unused components are zero.

### `packets`

All UDP, TCP, ICMP, ICMPv6, or other successfully parsed IP packets observed for the aggregation key during the window.

**ML use:** overall activity volume and denominator for several ratios.

## Scan and reconnaissance indicators

### `distinct_dst_ports_udp`

Number of distinct UDP destination ports stored in the window, capped at 64.

**ML use:** UDP port scanning and service enumeration.

### `distinct_dst_ports_tcp`

Number of distinct TCP destination ports stored in the window, capped at 64.

**ML use:** TCP reconnaissance, particularly when correlated with QUIC probing or state overflow.

### `distinct_dst_ips`

Number of distinct hashed destination IP values stored in the window, capped at 64.

**Interpretation:** especially useful in source-scoped records. Pair-scoped records naturally tend toward one destination unless an address collision or state reuse occurs.

### `udp_unreplied_ratio`

For a window entry with observed C2S UDP requests:

$$
\max\left(0, 1-\frac{\text{observed S2C UDP replies credited to client}}{\text{C2S UDP requests}}\right)
$$

The value is `0` if there are no C2S UDP packets.

**ML use:** scanning, reflection, spoofed-source floods, and dropped/blackholed service requests.

**Caveat:** this is not a full UDP transaction matcher. Replies are credited by reverse client address and window, not by port/CID transaction state. Asymmetric capture can make the ratio appear high.

### `non_quic_udp443_pps`

Count of UDP packets on the configured QUIC port that failed basic QUIC validation, divided by the nominal window duration.

$$
\frac{\text{non-QUIC UDP/QUIC-port packets}}{\text{window seconds}}
$$

## Destination pressure and amplification indicators

### `initial_pps`

Observed Initial packet count per second.

**ML use:** Initial/state-exhaustion flood rates.

### `total_udp443_pps`

All UDP packet counts where either endpoint port equals the configured QUIC port, divided by window seconds.

### `initial_under_1200_pps`

C2S Initial packets with UDP length below 1200 bytes, divided by window seconds.

### `distinct_src_ips_count`

Distinct hashed source IP values in the window, capped at 64.

**Interpretation:** most useful in destination-scoped records for spoofed/distributed Initial pressure.

### `distinct_dcids_count`

Distinct hashed visible long-header DCIDs in the window, capped at 64. A DCID from Short Header packets is not directly visible because its length is unknown in the cleartext parser.

### `ratio_hs_to_initial`

$$
\frac{\text{Handshake packet count}}{\max(1,\text{Initial packet count})}
$$

A sharp reduction can indicate incomplete handshakes or connection-state flooding.

**Caveat:** one successful connection can carry different numbers of Initial and Handshake packets; this is a signal rather than a formal success rate.

### `ratio_1rtt_to_initial`

$$
\frac{\text{Short Header/1-RTT packet count}}{\max(1,\text{Initial packet count})}
$$

Useful for quantifying connections that fail to reach established data transfer.

### `retry_pps`

Retry packet count per second.

**ML use:** address-validation storms, Retry loops, and spoofed/forged response analysis.

### `avg_amplification_ratio_pre_hs`

Average of pre-handshake amplification ratios from idle-closed flow records supplied to the source and destination scopes.

It is `0` if no qualifying closed flow has arrived during the window. It is an average of flow ratios, not a ratio of summed bytes.

## 0-RTT, session, and abort indicators

### `concurrent_0rtt_dcids`

Number of distinct hashed DCIDs observed in 0-RTT packets during the window, capped at 64.

The name describes simultaneous 0-RTT activity within the window; the module does not retain exact active-session lifetimes.

### `ratio_0rtt_to_total`

$$
\frac{\text{0-RTT packets}}{\text{all packets in the scope/window}}
$$

It is zero when the aggregate has no packets.

### `parallel_short_hs_drops_30s`

Count of idle-closed flows with `dropped_shortly_after_hs = 1`, attributed to the source-scoped aggregation entry.

The flow-close signal is accumulated into every active window length, but the field name specifically reflects the 30-second use case. Consumers should interpret it together with `window_sec`.

### `wave_burst_count_60s`

For the 60-second source window, incremented when at least three short post-handshake drops are already present and another qualifying close is processed.

It is a bounded operational approximation of repeated short-drop waves, not a spectral/periodicity detector.

### `new_initial_rate_per_src`

Initial packet count divided by window seconds. In a source-scoped record this directly represents the source's Initial rate; the same field is also emitted for destination and pair scopes, where it is their corresponding Initial rate.

### `dcid_reuse_across_flows_count`

Count of Initial packets whose hashed DCID was already in the bounded 64-entry DCID set. The implementation treats repeat Initial DCIDs as reuse candidates; it does not perform full connection-lifecycle reconstruction.

### `distinct_scids_received_per_src`

Distinct hashed SCIDs seen in a record's window, capped at 64. For source-scoped records it summarizes SCIDs associated with that source's observed packets.

### `ratio_sessions_without_1rtt`

$$
\frac{\text{idle-closed flows with `cnt_1rtt = 0`}}{\text{idle-closed flows seen}}
$$

Flow closures are attributed to source and destination scopes. A value near one indicates that most expiring flows never showed a Short Header/1-RTT packet.

### `short_aborted_hs_burst_count`

Count of idle-closed flows attributed to a source where either malformed packets were seen or passive `handshake_completed` remained false.

This is a coarse abort/incomplete-handshake burst indicator, not proof of a cryptographic oracle or specifically Bleichenbacher-like behavior.

## Cross-protocol and latency correlation

### `quic_fail_to_tcp443_count`

Count of TCP packets to port 443 that follow, within five seconds and for the reverse directional IP pair, a UDP observation that was either:

- non-valid QUIC,
- Version Negotiation, or
- an Initial.

The pair lookup is directional in the implementation: the TCP packet's reverse pair must match the prior UDP event key.

**ML use:** QUIC-to-TCP fallback and possible downgrade or service-discovery behavior.

**Caveat:** ordinary clients routinely fall back to TCP, so interpret with broader protocol, failure, and latency context.

### `udp_to_unexpected_tcp_resp_count`

Count of TCP packets observed within five seconds of a reverse-pair UDP event that was either malformed/non-valid QUIC or had a nested-IP signature.

**ML use:** encapsulation-related responses and unusual UDP-to-TCP reactions.

### `concurrent_tcp_syn_pps`

TCP packets with the SYN flag, divided by the window duration.

**ML use:** concurrent TCP connection pressure, SYN scanning, or multi-vector state-exhaustion attacks toward a destination.

### `concurrent_icmp_pps`

ICMP and ICMPv6 packet count divided by the window duration.

**ML use:** error/scan volume and multi-protocol correlation with UDP floods or state exhaustion.

### `dual_role_same_host_flows`

Boolean-like output set when an aggregation entry observes both a packet classified C2S and a packet classified S2C during the window.

**ML use:** candidate “selfie” or mirrored-flow behavior where an address acts as both client and server.

**Caveat:** this is primarily meaningful on an IP or pair whose traffic topology permits role reversal. It does not verify exact timestamp mirroring or semantic session identity.

### `avg_server_resp_latency_us`

Average `initial_to_srv_resp_us` supplied by idle-closed flow records during the window. It is emitted for source and destination scopes.

It is `0` if no closed flow contributed a nonzero server-response latency.

**ML use:** persistent server delay potentially caused by fuzzing, QUIC-loris activity, floods, resource pressure, or unrelated performance degradation.

# Bounded sketches and missing-data behavior

Distinct ports, IPs, DCIDs, and SCIDs use fixed-capacity direct sets with at most 64 entries. They provide deterministic, bounded memory rather than exact unbounded cardinality. Important consequences:

- Counts stop increasing once the set is full.
- IP and CID entries are represented by 64-bit FNV-style hashes, so accidental hash collisions can merge values.
- A flow retains at most 8 distinct source IP values and 8 recent 0-RTT hashes.
- Flow CID/tuple aliases are capped per entry.
- Aggregation key tables are bounded at 4096 slots per time window. When no slot is available, new updates can be omitted.
- Feature records that cannot obtain an export mempool object or enqueue into a full ring are counted and dropped rather than blocking the forwarding path.

Absent observations are normally represented by zero. For ML pipelines, preprocessing should distinguish:

- a meaningful measured zero;
- a zero caused by no observation in that direction;
- a zero caused by the optional Initial-decryption hook not being implemented/enabled;
- a capped/saturated cardinality;
- omitted data from a full flow table, aggregation table, or export queue.

# Using the features responsibly

Recommended practice is to combine feature families rather than relying on one indicator. For example, a suspected Initial flood is more credible when `initial_pps`, `distinct_dcids_count`, low `ratio_1rtt_to_initial`, source cardinality, response latency, and `table_full_drops` move together. Similarly, a suspected QUIC-loris pattern is stronger when short post-handshake drops coincide with few 1-RTT packets, abnormal IAT variance, and elevated 60-second wave counts.

No feature in this document performs payload reconstruction or content classification beyond the optional, currently stubbed Initial-decryption hook. The baseline Mode 1 design remains compatible with a gateway whose TLS keys are unavailable.
