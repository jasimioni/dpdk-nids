#!/bin/bash

sudo ./vhost_bridge -l 4-5 --file-prefix=mbx --no-pci   --vdev 'net_virtio_user0,path=/tmp/vhost-user1,server=1'   --vdev 'net_virtio_user1,path=/tmp/vhost-user2,server=1'
