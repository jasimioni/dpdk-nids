# vhost_bridge

This small DPDK application forwards packets between two vhost-user ports and prints a summary for each packet it receives. It is intended to behave like a minimal two-port bridge for VM traffic, similar to a stripped-down `dpdk-testpmd` forwarding setup.

## What it does

- Creates a DPDK EAL instance using two vhost-user NICs.
- Receives bursts from port 0 and forwards them to port 1.
- Receives bursts from port 1 and forwards them to port 0.
- For each packet, prints the packet length, source/destination MAC addresses, and protocol details (IPv4/IPv6, TCP/UDP/ICMP, plus IP addresses).

## Build

Make sure the DPDK development package is installed and available in your environment, then build the app:

```bash
cd /home/ubuntu/dpdk-nids
make
```

If your DPDK installation is not in the default pkg-config path, source the DPDK environment first, for example:

```bash
source /opt/dpdk/x86_64-native-linuxapp-gcc/share/dpdk/dpdk-sdk-env.sh
# or a custom path used by your installation
```

Then run:

```bash
make clean && make
```

## Run

The application is meant to be launched with a vhost-user configuration similar to `dpdk-testpmd`:

```bash
sudo ./vhost_bridge -l 4-5 --file-prefix=mbx --no-pci \
  --vdev 'net_virtio_user0,path=/tmp/vhost-user1,server=1' \
  --vdev 'net_virtio_user1,path=/tmp/vhost-user2,server=1'
```

A typical test setup is:

```bash
sudo ./vhost_bridge -l 4-5 --file-prefix=mbx --no-pci \
  --vdev 'net_virtio_user0,path=/tmp/vhost-user1,server=1' \
  --vdev 'net_virtio_user1,path=/tmp/vhost-user2,server=1' --
```

The `--` is optional for this app because it does not define its own command-line parameters, but keeping it is harmless if you want to follow the `testpmd` layout.

## Example output

```text
vhost_bridge running. Forwarding packets from port 0 to 1, and 1 to 0.
[rx] port=0 len=78
[pkt] ETH 52:54:00:12:34:56 -> 52:54:00:aa:bb:cc  IP 10.0.0.10 -> 10.0.0.20  proto=UDP  ports=12345->53
```

## Notes

- The vhost-user sockets are created by DPDK automatically when the `net_virtio_user*` vdevs are started.
- The bridge is intentionally small and prints only the core packet metadata needed for debugging and packet inspection.
- For production-grade forwarding, you would usually add features such as rate limiting, VLAN handling, checksum validation, and traffic shaping.
