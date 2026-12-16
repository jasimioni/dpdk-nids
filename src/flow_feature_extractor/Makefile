CC ?= gcc
APP := flow_feature_extractor
SRCS := flow_feature_extractor.c \
	features_m1/m1_config.c \
	features_m1/m1_quic_parser.c \
	features_m1/m1_pkt_extractor.c \
	features_m1/m1_flow_extractor.c \
	features_m1/m1_agg_extractor.c \
	features_m1/m1_exporter.c \
	features_m1/m1_pipeline.c

PKG_CONFIG ?= pkg-config
DPDK_CFLAGS := $(shell $(PKG_CONFIG) --cflags libdpdk 2>/dev/null)
DPDK_LIBS := $(shell $(PKG_CONFIG) --libs libdpdk 2>/dev/null)

ifeq ($(strip $(DPDK_CFLAGS)),)
$(error libdpdk not found. Source your DPDK environment first, for example: export PKG_CONFIG_PATH=/usr/lib/x86_64-linux-gnu/pkgconfig)
endif

# The build exposes all modules. Runtime --m1-modules can disable them.
# Override M1_COMPILE_FLAGS for a smaller compile-time build.
M1_COMPILE_FLAGS ?= -DENABLE_M1_PKT -DENABLE_M1_FLOW_CID -DENABLE_M1_AGG_NOCID
CFLAGS += -D_GNU_SOURCE -O2 -g -Wall -Wextra -Wshadow -std=c11 $(M1_COMPILE_FLAGS) $(DPDK_CFLAGS)
LDLIBS += $(DPDK_LIBS) -lm

all: $(APP)

$(APP): $(SRCS) $(shell find features_m1 -name '*.h' -type f)
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDLIBS)

test: test_m1_parser

test_m1_parser: features_m1/tests/test_m1_quic_parser.c \
	features_m1/m1_quic_parser.c features_m1/m1_config.c \
	features_m1/m1_quic_parser.h features_m1/m1_config.h
	$(CC) $(CFLAGS) -Ifeatures_m1 -o $@ \
		features_m1/tests/test_m1_quic_parser.c \
		features_m1/m1_quic_parser.c features_m1/m1_config.c $(LDLIBS)
	./test_m1_parser

test-sanitize:
	$(CC) -D_GNU_SOURCE $(M1_COMPILE_FLAGS) -O1 -g -std=c11 \
		-fsanitize=address,undefined -fno-omit-frame-pointer \
		-Wall -Wextra -Werror $(DPDK_CFLAGS) -Ifeatures_m1 \
		-o /tmp/test_m1_quic_parser \
		features_m1/tests/test_m1_quic_parser.c \
		features_m1/m1_quic_parser.c features_m1/m1_config.c $(LDLIBS)
	/tmp/test_m1_quic_parser

clean:
	rm -f $(APP) test_m1_parser

.PHONY: all clean test test-sanitize
