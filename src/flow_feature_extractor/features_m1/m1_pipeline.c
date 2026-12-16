#include "m1_pipeline.h"

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include <rte_branch_prediction.h>
#include <rte_cycles.h>
#include <rte_lcore.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>

#include "m1_agg_extractor.h"
#include "m1_flow_extractor.h"
#include "m1_pkt_extractor.h"
#include "m1_quic_parser.h"

struct m1_ctx {
    m1_config_t cfg;
    uint64_t tsc_hz;
    m1_exporter_t *exporter;
    m1_flow_state_t *flow;
    m1_agg_state_t *agg;
    bool initialized;
} __rte_cache_aligned;

static void
m1_emit_pkt_cb(void *opaque, const m1_pkt_features_t *features)
{
    m1_ctx_t *ctx = opaque;
    (void)m1_exporter_enqueue_pkt(ctx->exporter, features);
}

static void
m1_emit_flow_cb(void *opaque, const m1_flow_features_t *features)
{
    m1_ctx_t *ctx = opaque;
    (void)m1_exporter_enqueue_flow(ctx->exporter, features);
    if (features->close_reason == 2)
        m1_agg_flow_closed(ctx->agg, features, rte_rdtsc());
}

static void
m1_emit_agg_cb(void *opaque, const m1_agg_features_t *features)
{
    m1_ctx_t *ctx = opaque;
    (void)m1_exporter_enqueue_agg(ctx->exporter, features);
}

m1_ctx_t *
m1_init(const m1_config_t *config)
{
    m1_ctx_t *ctx;
    if (config == NULL)
        return NULL;
    ctx = rte_zmalloc_socket("m1_pipeline", sizeof(*ctx),
                             RTE_CACHE_LINE_SIZE, rte_socket_id());
    if (ctx == NULL)
        return NULL;
    ctx->cfg = *config;
    ctx->cfg.enabled_modules &= m1_compiled_mask();
    ctx->tsc_hz = rte_get_tsc_hz();
    if (ctx->cfg.enabled_modules == 0) {
        ctx->initialized = true;
        return ctx;
    }
    ctx->exporter = m1_exporter_init(&ctx->cfg, rte_socket_id());
    if (ctx->exporter == NULL)
        goto fail;
    ctx->agg = m1_agg_init(&ctx->cfg, ctx->tsc_hz, m1_emit_agg_cb, ctx);
    if ((ctx->cfg.enabled_modules & M1_MOD_AGG_NOCID) && ctx->agg == NULL)
        goto fail;
    ctx->flow = m1_flow_init(&ctx->cfg, ctx->tsc_hz, m1_emit_flow_cb, ctx);
    if ((ctx->cfg.enabled_modules & M1_MOD_FLOW_CID) && ctx->flow == NULL)
        goto fail;
    if (m1_exporter_start(ctx->exporter) != 0)
        goto fail;
    ctx->initialized = true;
    return ctx;

fail:
    m1_destroy(ctx);
    return NULL;
}

void
m1_destroy(m1_ctx_t *ctx)
{
    uint64_t now;
    if (ctx == NULL)
        return;
    now = rte_rdtsc();
    if (ctx->flow != NULL)
        m1_flow_periodic(ctx->flow,
            now + (uint64_t)ctx->cfg.idle_timeout_sec * ctx->tsc_hz);
    if (ctx->agg != NULL)
        m1_agg_periodic(ctx->agg,
            now + (uint64_t)ctx->cfg.window_60s * ctx->tsc_hz);
    m1_exporter_stop(ctx->exporter);
    m1_flow_destroy(ctx->flow);
    m1_agg_destroy(ctx->agg);
    m1_exporter_destroy(ctx->exporter);
    rte_free(ctx);
}

void
m1_process_packet(m1_ctx_t *ctx, const struct rte_mbuf *mbuf,
                  uint64_t now_tsc)
{
    m1_packet_view_t view;
    m1_pkt_features_t pkt;
    m1_config_t internal_cfg;
    int parse_result;
    bool have_pkt = false;

    if (unlikely(ctx == NULL || mbuf == NULL ||
                 !ctx->initialized || ctx->cfg.enabled_modules == 0))
        return;
    parse_result = m1_parse_mbuf(mbuf, &view, ctx->cfg.quic_port);
    if (parse_result != 0 || view.ip_version == 0)
        return;

    if (ctx->cfg.enabled_modules & M1_MOD_PKT &&
        view.ip_proto == IPPROTO_UDP &&
        (ctx->cfg.enabled_modules & (M1_MOD_PKT | M1_MOD_FLOW_CID))) {
        internal_cfg = ctx->cfg;
        internal_cfg.enabled_modules |= M1_MOD_PKT;
        have_pkt = m1_pkt_extract(&internal_cfg, &view, mbuf->port,
                                  now_tsc, ctx->tsc_hz, &pkt) == 0;
        if (have_pkt && (ctx->cfg.enabled_modules & M1_MOD_PKT))
            m1_emit_pkt_cb(ctx, &pkt);
    }
    if ((ctx->cfg.enabled_modules & M1_MOD_FLOW_CID) && have_pkt)
        m1_flow_process(ctx->flow, &view, &pkt, now_tsc);
    if (ctx->cfg.enabled_modules & M1_MOD_AGG_NOCID) {
        if (!have_pkt) {
            /* Aggregation needs packet direction for TCP/ICMP too. */
            memset(&pkt, 0, sizeof(pkt));
            pkt.direction = (view.src_port == ctx->cfg.quic_port) ?
                            M1_DIR_S2C : M1_DIR_C2S;
        }
        m1_agg_process(ctx->agg, &view, &pkt, now_tsc);
    }
}

void
m1_periodic_flush(m1_ctx_t *ctx, uint64_t now_tsc)
{
    if (unlikely(ctx == NULL || !ctx->initialized ||
                 ctx->cfg.enabled_modules == 0))
        return;
    m1_flow_periodic(ctx->flow, now_tsc);
    m1_agg_periodic(ctx->agg, now_tsc);
    m1_exporter_drain_control(ctx->exporter, M1_EXPORT_BURST);
}

void
m1_get_export_stats(const m1_ctx_t *ctx, m1_export_stats_t *stats)
{
    if (ctx != NULL && stats != NULL)
        m1_exporter_get_stats(ctx->exporter, stats);
}
