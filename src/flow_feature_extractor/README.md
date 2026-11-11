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

## Notes

- This is a lightweight proof-of-concept flow inserter for feature extraction and debugging.
- The flow table is intentionally compact and fixed-size for simplicity.
- For production use, you would typically add a richer packet parser, flow expiry policies, and a more complete feature store.
