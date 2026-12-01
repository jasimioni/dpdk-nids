# QUIC Inspector

This DPDK application inspects traffic forwarded between two vhost-user ports. It filters UDP traffic involving configured NGINX QUIC gateways, receives TLS 1.3 application traffic secrets from NGINX through a UNIX datagram socket, and attempts to decrypt QUIC 1-RTT packets and print HTTP/3 request or response field lines.

## Configured gateway

The gateway list is hard-coded in `quic_inspector.c`:

```text
192.168.250.10:443
```

UDP packets in which the source or destination IP and port contains this gateway are considered potentially QUIC or HTTPS traffic. TCP HTTPS traffic continues to use the existing flow-tracking path.

## Implementation

### Packet forwarding and flow tracking

- Initializes DPDK EAL and two vhost-user ports.
- Receives and forwards packets between ports 0 and 1.
- Builds IPv4/IPv6 5-tuple flow keys.
- Retains existing packet counters, packet samples, idle-expiry, and TCP FIN/RST behavior.
- Extracts QUIC long-header destination/source connection IDs for existing flow diagnostics.

### TLS key socket

At startup the application creates:

```text
/var/lib/quic-keys/dpdk.sock
```

It is an `AF_UNIX` datagram socket bound with mode `0666`. The socket is removed cleanly on normal exit and on `SIGINT` or `SIGTERM`.

NGINX's `SSLKEYLOGFILE`-style keylog hook sends datagrams containing:

```text
CLIENT_TRAFFIC_SECRET_0 <client_random> <secret>
SERVER_TRAFFIC_SECRET_0 <client_random> <secret>
```

The application hex-decodes the client random and secrets. The client random acts as the TLS session identifier in this mapping. Once a packet's QUIC DCID is known, it is associated with the matching session.

### Packet buffering and replay

Packets seen before either traffic secret is available are copied into a bounded pending-packet table. When the client or server secret is received, the main loop rechecks the pending table and tries to decrypt packets whose DCID matches a known session.

The pending and session tables are fixed-size to keep the DPDK forwarding path predictable:

- Maximum pending packets: 2048
- Maximum key sessions: 512
- Maximum copied packet length: 1500 bytes
- Maximum QUIC DCID length: 20 bytes

### QUIC 1-RTT protection

For a packet associated with a key session, the inspector derives:

- QUIC traffic key: `HKDF-Expand-Label(secret, "quic key")`
- QUIC traffic IV: `HKDF-Expand-Label(secret, "quic iv")`
- QUIC header-protection key: `HKDF-Expand-Label(secret, "quic hp")`

The packet-header protection mask is generated with AES-ECB. The packet number is unprotected and used to construct the AES-GCM nonce. Payload ciphertext and the 16-byte authentication tag are decrypted with AES-GCM using the derived key and IV.

The TLS secrets in the keylog lines determine whether a packet uses the client or server traffic secret based on its source/destination direction.

### HTTP/3 frame decoding

After successful authentication and decryption, the plaintext is inspected for QUIC STREAM frames. The stream payload is passed to `libnghttp3`'s QPACK decoder to process HTTP/3 field sections. Decoded field names and values are printed, for example:

```text
[quic-http3] :method: GET
[quic-http3] :path: /
[quic-http3] :status: 200
```

For QUIC/HTTP/3 packet inspection to work correctly, NGINX must provide both application traffic secrets while traffic is being captured and must keep QPACK encoder/decoder streams available to the decoder state.

## Debug mode

Set `QUIC_INSPECTOR_DEBUG` to a non-empty value to print verbose tracing:

```bash
QUIC_INSPECTOR_DEBUG=1 ./run.sh
```

The `run.sh` script preserves the variable into the `sudo` process. Debug output covers startup, gateway filtering, key datagrams, ClientRandom/DCID/SCID mapping, server SCID discovery, pending packet replay, packet decryption, and HTTP/3 field decoding.

## Build

Install DPDK and the required libraries:

```bash
sudo apt-get install libdpdk-dev libssl-dev libnghttp3-dev
```

Build:

```bash
cd /home/ubuntu/dpdk-nids/src/quic_inspector
make
```

## Run

Launch through the provided script:

```bash
cd /home/ubuntu/dpdk-nids/src/quic_inspector
sudo ./run.sh
```

The script uses the same vhost-user port layout as `vhost_bridge`:

```bash
sudo ./quic_inspector -l 4-5 --file-prefix=quic --no-pci \
  --vdev 'net_virtio_user0,path=/tmp/vhost-user1,server=1' \
  --vdev 'net_virtio_user1,path=/tmp/vhost-user2,server=1'
```

Stop with `Ctrl+C`. The application handles `SIGINT` and `SIGTERM`, closes the key socket, and removes `/var/lib/quic-keys/dpdk.sock`.

## Limitations

- The gateway IP and port are compile-time constants.
- Initial-packet processing derives QUIC v1 client Initial keys and extracts TLS ClientRandom from decrypted CRYPTO frames.
- One server SCID and client SCID are stored per session; connection migration or newly issued retirement IDs may require additional CID-table updates.
- Packet-number reconstruction currently assumes low packet-number values and does not yet maintain full largest-packet-number state for robust out-of-order recovery.
- HTTP/3 decoding must remain synchronized with QPACK encoder streams and dynamic QPACK state for all field sections.
- QPACK encoder-stream packets must be fed into the per-session decoder state before dynamically encoded fields can be resolved.
