# Mode 1 QUIC Feature Extractor TODO

- [x] Audit the forwarding loop and select integration points.
- [x] Confirm packet processing remains read-only and occurs before `rte_eth_tx_burst()`.
- [x] Add runtime configuration and compile-time module gates (`m1_config.h`).
- [x] Add bounds-checked L2/L3/L4/QUIC parsing (`m1_quic_parser`).
- [x] Add parser unit tests for v1/v2 Initial/Retry, 0-RTT, Short Header, coalescing, gQUIC, VN, and malformed input.
- [x] Implement per-packet features (`m1_pkt_extractor`).
- [x] Implement CID-correlated stateful flow features (`m1_flow_extractor`).
- [x] Implement 1s/30s/60s CID-independent aggregation (`m1_agg_extractor`).
- [x] Implement preallocated `rte_mempool` + `rte_ring` asynchronous CSV export (`m1_exporter`).
- [x] Wire the public Mode 1 pipeline facade (`m1_pipeline`).
- [x] Integrate initialization, processing, periodic flush, and shutdown into `flow_feature_extractor.c`.
- [x] Add application CLI module flags, QUIC port, windows, and output options.
- [x] Update the Makefile and add a dedicated parser test target.
- [x] Build with strict warnings and run parser tests/sanitizers.
- [x] Update README with CLI examples and exact CSV headers.
- [x] Verify disabled modules bypass immediately and no packet mutation/allocation occurs in the data path.
- [x] Wire `M1_MOD_INITIAL_DECRYPT` to a disabled-by-default, zero-allocation deterministic-decryption hook.

## Follow-up (not part of Mode 1 passive baseline)

- [ ] Implement RFC 9001 Initial HKDF-Expand-Label + AES-GCM decryption in the existing hook when public-salt decryption is explicitly enabled.
