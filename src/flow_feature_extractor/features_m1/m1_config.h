#ifndef M1_CONFIG_H
#define M1_CONFIG_H

#include <stdint.h>

#define M1_MOD_PKT              (1u << 0)
#define M1_MOD_FLOW_CID         (1u << 1)
#define M1_MOD_AGG_NOCID        (1u << 2)
#define M1_MOD_INITIAL_DECRYPT  (1u << 3)
#define M1_MOD_ALL              (M1_MOD_PKT | M1_MOD_FLOW_CID | M1_MOD_AGG_NOCID)

/* Compile-time removal of individual modules. Runtime flags are additive. */
#if defined(ENABLE_M1_PKT)
#define M1_COMPILED_PKT 1
#else
#define M1_COMPILED_PKT 0
#endif
#if defined(ENABLE_M1_FLOW_CID)
#define M1_COMPILED_FLOW_CID 1
#else
#define M1_COMPILED_FLOW_CID 0
#endif
#if defined(ENABLE_M1_AGG_NOCID)
#define M1_COMPILED_AGG_NOCID 1
#else
#define M1_COMPILED_AGG_NOCID 0
#endif
#if defined(ENABLE_M1_INITIAL_DECRYPT)
#define M1_COMPILED_INITIAL_DECRYPT 1
#else
#define M1_COMPILED_INITIAL_DECRYPT 0
#endif

#ifndef M1_MAX_FLOWS
#define M1_MAX_FLOWS 4096u
#endif
#ifndef M1_AGG_CAPACITY
#define M1_AGG_CAPACITY 4096u
#endif
#ifndef M1_EXPORT_RING_SIZE
#define M1_EXPORT_RING_SIZE 4096u
#endif
#ifndef M1_EXPORT_BURST
#define M1_EXPORT_BURST 32u
#endif
#define M1_MAX_CID_LEN 20u
#define M1_MAX_TOKEN_LEN 4096u
#define M1_DISTINCT_IP_CAP 8u
#define M1_RECENT_0RTT_CAP 8u
#define M1_CID_SKETCH_CAP 64u

#ifndef M1_DEFAULT_IDLE_TIMEOUT_SEC
#define M1_DEFAULT_IDLE_TIMEOUT_SEC 15u
#endif
#ifndef M1_DEFAULT_SNAPSHOT_SEC
#define M1_DEFAULT_SNAPSHOT_SEC 30u
#endif
#ifndef M1_DEFAULT_QUIC_PORT
#define M1_DEFAULT_QUIC_PORT 443u
#endif

typedef struct m1_config {
    uint32_t enabled_modules;
    uint16_t quic_port;
    uint32_t idle_timeout_sec;
    uint32_t snapshot_interval_sec;
    uint32_t window_1s;
    uint32_t window_30s;
    uint32_t window_60s;
    char export_dir[256];
} m1_config_t;

static inline uint32_t m1_compiled_mask(void)
{
    return (M1_COMPILED_PKT ? M1_MOD_PKT : 0u) |
           (M1_COMPILED_FLOW_CID ? M1_MOD_FLOW_CID : 0u) |
           (M1_COMPILED_AGG_NOCID ? M1_MOD_AGG_NOCID : 0u) |
           (M1_COMPILED_INITIAL_DECRYPT ? M1_MOD_INITIAL_DECRYPT : 0u);
}

void m1_config_defaults(m1_config_t *cfg);
int m1_config_parse_app_args(m1_config_t *cfg, int argc, char **argv);
void m1_config_usage(const char *program);

#endif
