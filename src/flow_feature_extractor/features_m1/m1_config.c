#include "m1_config.h"

#include <errno.h>
#include <getopt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

void
m1_config_defaults(m1_config_t *cfg)
{
    if (cfg == NULL)
        return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->enabled_modules = M1_MOD_ALL;
    cfg->quic_port = M1_DEFAULT_QUIC_PORT;
    cfg->idle_timeout_sec = M1_DEFAULT_IDLE_TIMEOUT_SEC;
    cfg->snapshot_interval_sec = M1_DEFAULT_SNAPSHOT_SEC;
    cfg->window_1s = 1;
    cfg->window_30s = 30;
    cfg->window_60s = 60;
    snprintf(cfg->export_dir, sizeof(cfg->export_dir), ".");
}

static int
m1_parse_u32(const char *text, uint32_t min, uint32_t max, uint32_t *out)
{
    char *end = NULL;
    unsigned long value;

    if (text == NULL || out == NULL)
        return -1;
    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value < min || value > max)
        return -1;
    *out = (uint32_t)value;
    return 0;
}

int
m1_config_parse_app_args(m1_config_t *cfg, int argc, char **argv)
{
    enum {
        OPT_M1_MODULES = 1000,
        OPT_M1_PORT,
        OPT_M1_IDLE,
        OPT_M1_SNAPSHOT,
        OPT_M1_EXPORT,
        OPT_M1_HELP
    };
    static const struct option opts[] = {
        {"m1-modules", required_argument, NULL, OPT_M1_MODULES},
        {"m1-quic-port", required_argument, NULL, OPT_M1_PORT},
        {"m1-idle-sec", required_argument, NULL, OPT_M1_IDLE},
        {"m1-snapshot-sec", required_argument, NULL, OPT_M1_SNAPSHOT},
        {"m1-export-dir", required_argument, NULL, OPT_M1_EXPORT},
        {"m1-help", no_argument, NULL, OPT_M1_HELP},
        {NULL, 0, NULL, 0}
    };
    int option;

    if (cfg == NULL)
        return -1;
    optind = 1;
    while ((option = getopt_long(argc, argv, "", opts, NULL)) != -1) {
        uint32_t value;
        switch (option) {
        case OPT_M1_MODULES:
            cfg->enabled_modules = 0;
            if (strstr(optarg, "all") != NULL) cfg->enabled_modules = M1_MOD_ALL;
            if (strstr(optarg, "pkt") != NULL) cfg->enabled_modules |= M1_MOD_PKT;
            if (strstr(optarg, "flow") != NULL) cfg->enabled_modules |= M1_MOD_FLOW_CID;
            if (strstr(optarg, "agg") != NULL) cfg->enabled_modules |= M1_MOD_AGG_NOCID;
            if (strstr(optarg, "decrypt") != NULL) cfg->enabled_modules |= M1_MOD_INITIAL_DECRYPT;
            if (strstr(optarg, "none") != NULL) cfg->enabled_modules = 0;
            break;
        case OPT_M1_PORT:
            if (m1_parse_u32(optarg, 1, UINT16_MAX, &value) != 0)
                return -1;
            cfg->quic_port = (uint16_t)value;
            break;
        case OPT_M1_IDLE:
            if (m1_parse_u32(optarg, 1, 86400, &cfg->idle_timeout_sec) != 0)
                return -1;
            break;
        case OPT_M1_SNAPSHOT:
            if (m1_parse_u32(optarg, 1, 86400, &cfg->snapshot_interval_sec) != 0)
                return -1;
            break;
        case OPT_M1_EXPORT:
            if (strlen(optarg) >= sizeof(cfg->export_dir))
                return -1;
            snprintf(cfg->export_dir, sizeof(cfg->export_dir), "%s", optarg);
            break;
        case OPT_M1_HELP:
            m1_config_usage(argv[0]);
            return 1;
        default:
            return -1;
        }
    }
    cfg->enabled_modules &= m1_compiled_mask();
    return 0;
}

void
m1_config_usage(const char *program)
{
    fprintf(stderr,
            "Usage: %s [DPDK EAL options] -- [Mode 1 options]\n"
            "  --m1-modules all|none|pkt,flow,agg[,decrypt]\n"
            "  --m1-quic-port PORT              (default 443)\n"
            "  --m1-idle-sec SECONDS            (default %u)\n"
            "  --m1-snapshot-sec SECONDS        (default %u)\n"
            "  --m1-export-dir DIRECTORY        (default .)\n",
            program, M1_DEFAULT_IDLE_TIMEOUT_SEC, M1_DEFAULT_SNAPSHOT_SEC);
}
