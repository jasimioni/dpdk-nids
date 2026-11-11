CC ?= gcc
APP := flow_feature_extractor
SRCS := flow_feature_extractor.c

PKG_CONFIG ?= pkg-config
DPDK_CFLAGS := $(shell $(PKG_CONFIG) --cflags libdpdk 2>/dev/null)
DPDK_LIBS := $(shell $(PKG_CONFIG) --libs libdpdk 2>/dev/null)

ifeq ($(strip $(DPDK_CFLAGS)),)
$(error libdpdk not found. Source your DPDK environment first, for example: export PKG_CONFIG_PATH=/usr/lib/x86_64-linux-gnu/pkgconfig)
endif

CFLAGS += -O2 -Wall -Wextra -std=c11 $(DPDK_CFLAGS)
LDLIBS += $(DPDK_LIBS)

all: $(APP)

$(APP): $(SRCS)
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDLIBS)

clean:
	rm -f $(APP)

.PHONY: all clean
