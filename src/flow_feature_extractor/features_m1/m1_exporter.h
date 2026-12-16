#ifndef M1_EXPORTER_H
#define M1_EXPORTER_H

#include <stdint.h>
#include "m1_agg_extractor.h"
#include "m1_flow_extractor.h"
#include "m1_pkt_extractor.h"

typedef struct m1_exporter m1_exporter_t;

typedef struct m1_export_stats {
    uint64_t enqueued;
    uint64_t written;
    uint64_t dropped_ring_full;
    uint64_t dropped_pool_empty;
} m1_export_stats_t;

extern const char m1_pkt_csv_header[];
extern const char m1_flow_csv_header[];
extern const char m1_agg_csv_header[];

m1_exporter_t *m1_exporter_init(const m1_config_t *cfg, int socket_id);
void m1_exporter_destroy(m1_exporter_t *exporter);
int m1_exporter_start(m1_exporter_t *exporter);
void m1_exporter_stop(m1_exporter_t *exporter);
int m1_exporter_enqueue_pkt(m1_exporter_t *exporter,
                            const m1_pkt_features_t *features);
int m1_exporter_enqueue_flow(m1_exporter_t *exporter,
                             const m1_flow_features_t *features);
int m1_exporter_enqueue_agg(m1_exporter_t *exporter,
                            const m1_agg_features_t *features);
void m1_exporter_drain_control(m1_exporter_t *exporter, uint32_t max_records);
void m1_exporter_get_stats(const m1_exporter_t *exporter,
                           m1_export_stats_t *stats);

#endif
