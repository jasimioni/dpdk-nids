# QUIC Inspector TODO

## Completed

- [x] Add hard-coded NGINX QUIC gateway filtering for `192.168.250.10:443`.
- [x] Open `/var/lib/quic-keys/dpdk.sock` as an `AF_UNIX` datagram socket.
- [x] Set the UNIX key socket permissions to `0666`.
- [x] Remove the UNIX key socket and vhost-user sockets during shutdown or `SIGINT`/`SIGTERM`.
- [x] Parse `CLIENT_TRAFFIC_SECRET_0` and `SERVER_TRAFFIC_SECRET_0` datagrams.
- [x] Map key datagrams to sessions by 32-byte TLS `ClientRandom`.
- [x] Buffer QUIC UDP packets until application traffic secrets arrive.
- [x] Bound pending-packet decryption retries and discard exhausted packets.
- [x] Add `QUIC_INSPECTOR_DEBUG` environment-controlled verbose logging.
- [x] Pass `QUIC_INSPECTOR_DEBUG` through `run.sh`.
- [x] Add QUIC v1 Initial key derivation and a `ClientRandom` extraction implementation.
- [x] Add client Initial DCID/SCID session fields.
- [x] Add server SCID session fields.
- [x] Attempt directional bidirectional Short-Header DCID/SCID matching.
- [x] Derive 1-RTT `quic key`, `quic iv`, and `quic hp` secrets.
- [x] Implement QUIC Short-Header header-protection masking.
- [x] Implement AES-GCM packet decryption with nearby packet-number candidates.
- [x] Add a QUIC frame parser for PADDING, PING, CRYPTO, and STREAM frames.
- [x] Add HTTP/3 frame parsing and an `HEADERS`/QPACK boundary.
- [x] Add clean `make clean && make` support and build the inspector successfully.
- [x] Add packet and key receive diagnostics to `output.log`.
- [x] Update the README and run script for the current implementation.

- [x] Cap Initial packet processing by the QUIC packet-length field.
- [x] Add Initial header-protection and GCM-AAD construction diagnostics.
- [x] Add exact Short-Header AAD reserved/key-phase/PN-length construction.
- [x] Add 5-tuple fallback for live packet-to-key-session matching.
- [x] Add explicit packet-session matching diagnostics.
- [x] Add bounded nearby packet-number candidate testing for AES-GCM.

- [x] Populate bidirectional 5-tuple fields during fallback CID/session matching.
- [x] Correct Short-Header AAD reserved/key-phase/PN-length construction.

- [x] Parse cleartext client/server Initial and Handshake long headers for exact DCID/SCID lengths.
- [x] Separate client-Initial and server-Initial CID mapping logic.

- [x] Add Initial packet AES-GCM success/failure diagnostics.

- [x] Add exact per-direction DCID-length resolution for 1-RTT replay.
- [x] Remove duplicate server-SCID capture logic.

- [x] Add AES-128-GCM versus AES-256-GCM candidate logging based on secret length.
- [ ] Determine the negotiated QUIC AEAD suite from NGINX/OpenSSL and add ChaCha20-Poly1305 support if needed.

- [x] Add Initial packet-length mismatch diagnostics.
- [x] Add exact Short-Header AAD fixed/spin/key-phase/PN-length construction diagnostics.

- [x] Add raw Initial header-byte diagnostics.
- [x] Add 1-RTT header offset, DCID length, and PN-length hint diagnostics.

- [x] Allow Initial parsing to fall back to the UDP datagram end when a packet-length varint exceeds captured boundaries.

- [x] Correct QUIC varint decoding to retain the lower 6 bits of the first byte.

- [x] Correct 1-RTT HKDF Expand-Label prefix to tls13 quicv1.

- [x] Use OpenSSL HKDF EXPAND_ONLY mode with RFC 8446 HkdfLabel serialization.
- [x] Use the correct Initial and 1-RTT label prefix `tls13 `.

## Open: QUIC decryption and packet mapping

- [x] Confirm the Initial packet format and decrypt a QUIC v1 Initial packet successfully.
- [x] Verify that decrypted Initial `CRYPTO` bytes contain the TLS `ClientHello` and extract the 32-byte `ClientRandom` correctly.
- [x] Print successful Initial extraction lines: `mapped Initial packet to ClientRandom and client SCID`.
- [x] Capture the server SCID correctly from the server Initial/Handshake response.
- [x] Verify the application secret direction with successful client and server 1-RTT decryption.
- [x] Verify QUIC 1-RTT header-protection reserved-bit/AAD handling with live authentication.
- [x] Verify 1-RTT AES-128-GCM nonce construction with live client/server packets.
- [x] Add successful 1-RTT decrypt logging for packet number and plaintext length.
- [x] Resolve the initial absence of AES-GCM success in `output.log`.

- [ ] Verify the client Initial DCID is the DCID derived by NGINX for this connection.
- [ ] Replace the temporary 16-byte Short-Header DCID fallback with confirmed bidirectional SCID mapping.
- [ ] Verify packet-number-length decoding and RFC-aligned packet-number reconstruction.
- [ ] Replace nearby-packet brute-force search with a largest-PN reconstruction algorithm.
- [ ] Investigate why the 16-byte fallback CID is not the verified server/client SCID.
- [ ] Handle packet loss, retransmissions, connection migration, and multiple NEW_CONNECTION_ID values.
- [ ] Handle UDP datagrams containing multiple/coalesced QUIC packets.
- [ ] Verify the capture point and Ethernet/VLAN/GSO/segmentation assumptions.

- [ ] Split coalesced QUIC packets before encryption protection parsing.
- [ ] Track QUIC packet-number state separately for client and server directions.
- [ ] Feed QUIC QPACK encoder/decoder streams into the same per-session decoder state.

## Open: HTTP/3 decoding

- [ ] Feed the completed QPACK encoder stream and decoder stream state per QUIC connection.
- [ ] Maintain dynamic QPACK table state instead of creating a new decoder per field section.
- [ ] Handle blocked/dynamic QPACK fields and required insert count acknowledgements.
- [ ] Parse HTTP/3 DATA frames after header decoding.
- [ ] Reassemble STREAM data by stream ID and offset before QPACK decoding.
- [x] Print HTTP/3 request pseudo-headers: `:method`, `:scheme`, `:authority`, `:path`.
- [x] Print HTTP/3 response pseudo-header: `:status`.
- [x] Print ordinary HTTP/3 field lines where needed.
- [x] Verify request and response stream direction and stream-ID ownership.

## Open: validation

- [x] Run `make clean && make` after the cryptographic fixes.
- [x] Run `QUIC_INSPECTOR_DEBUG=1 ./run.sh > output.log 2>&1` against `https://192.168.250.10`.
- [x] Confirm at least one Initial packet and server SCID are mapped.
- [x] Confirm at least one 1-RTT client packet and one 1-RTT server packet authenticate successfully.
- [x] Confirm decrypted QUIC plaintext contains HTTP/3 STREAM and HEADERS frames.
- [x] Confirm the log prints `:method: GET` and `:path: /` for the live request.
- [x] Confirm the log prints the server `:status: 200` response.
- [x] Test acceptance: output must contain `:method: GET`, `:path: /`, and `:status`.
