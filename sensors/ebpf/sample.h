#ifndef NPS_SAMPLE_H
#define NPS_SAMPLE_H

#include <linux/types.h>

// Native little-endian fields. Destination bytes stay in network order.
struct nps_sample {
    __u64 boot_ns;
    __u64 cgroup;
    __u32 pid;
    __u32 tid;
    __u16 family;
    __u16 port;
    __u8 dst[16];
    __u32 reserved;
};

_Static_assert(sizeof(struct nps_sample) == 48, "unexpected event ABI");
#endif
