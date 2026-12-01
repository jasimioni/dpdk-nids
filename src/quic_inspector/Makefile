CC ?= gcc
APP := quic_inspector
SRCS := quic_inspector.c

PKG_CONFIG ?= pkg-config
DPDK_CFLAGS := $(shell $(PKG_CONFIG) --cflags libdpdk 2>/dev/null)
DPDK_LIBS := $(shell $(PKG_CONFIG) --libs libdpdk 2>/dev/null)
OPENSSL_CFLAGS := $(shell $(PKG_CONFIG) --cflags openssl 2>/dev/null)
OPENSSL_LIBS := $(shell $(PKG_CONFIG) --libs openssl 2>/dev/null)
NGHTTP3_CFLAGS := $(shell $(PKG_CONFIG) --cflags libnghttp3 2>/dev/null)
NGHTTP3_LIBS := $(shell $(PKG_CONFIG) --libs libnghttp3 2>/dev/null)

ifeq ($(strip $(DPDK_CFLAGS)),)
$(error libdpdk not found. Source your DPDK environment first.)
endif

CFLAGS += -O2 -Wall -Wextra -std=c11 $(DPDK_CFLAGS) $(OPENSSL_CFLAGS) $(NGHTTP3_CFLAGS)
LDLIBS += $(DPDK_LIBS) $(OPENSSL_LIBS) $(NGHTTP3_LIBS)

all: $(APP)

$(APP): $(SRCS)
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDLIBS)

clean:
	rm -f $(APP)

.PHONY: all clean
