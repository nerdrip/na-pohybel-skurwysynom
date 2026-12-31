#ifndef NPS_RECORD_H
#define NPS_RECORD_H
#include "sample.h"
#include <stddef.h>
#include <stdint.h>

#define NPS_LINE 320
struct identity {
    uint64_t ticks;
    uint64_t netns;
};
int nps_identity(int proc, const struct nps_sample *, struct identity *);
int nps_record(char out[NPS_LINE], const struct nps_sample *, struct identity,
               uint64_t hz, uint64_t boot_ns, uint64_t real_ns);
int nps_loss(char out[NPS_LINE], uint64_t lost, uint64_t now);
#endif
