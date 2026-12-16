#ifndef M1_PIPELINE_H
#define M1_PIPELINE_H

#include <stdint.h>
#include <rte_mbuf.h>

#include "m1_config.h"
#include "m1_exporter.h"

/* Cold initialization/cleanup; packet APIs allocate no memory. */
typedef struct m1_ctx m1_ctx_t;

m1_ctx_t *m1_init(const m1_config_t *config);
void m1_destroy(m1_ctx_t *ctx);
void m1_process_packet(m1_ctx_t *ctx, const struct rte_mbuf *mbuf,
                       uint64_t now_tsc);
void m1_periodic_flush(m1_ctx_t *ctx, uint64_t now_tsc);
void m1_get_export_stats(const m1_ctx_t *ctx, m1_export_stats_t *stats);

#endif
