#!/bin/bash

sudo env QUIC_INSPECTOR_DEBUG="${QUIC_INSPECTOR_DEBUG:-}" ./quic_inspector -l 4-5 --file-prefix=quic --no-pci \
  --vdev 'net_virtio_user0,path=/tmp/vhost-user1,server=1' \
  --vdev 'net_virtio_user1,path=/tmp/vhost-user2,server=1'
