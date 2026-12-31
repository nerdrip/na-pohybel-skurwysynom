#ifndef NPS_FILTER_H
#define NPS_FILTER_H
#include "sample.h"

// CO-RE resolves the fields against the running kernel's BTF.
struct trace_event_raw_inet_sock_set_state {
    int newstate;
    __u16 dport;
    __u16 family;
    __u16 protocol;
    __u8 daddr[4];
    __u8 daddr_v6[16];
}
#if defined(__BPF__)
__attribute__((preserve_access_index))
#endif
;

enum { NPS_IPV4 = 2, NPS_IPV6 = 10, NPS_SYN_SENT = 2, NPS_TCP = 6 };

static __inline__ __attribute__((always_inline)) int
nps_select(const struct trace_event_raw_inet_sock_set_state *ctx, struct nps_sample *s)
{
    if (ctx->protocol != NPS_TCP || ctx->newstate != NPS_SYN_SENT || ctx->dport != 22)
        return 0;
    if (ctx->family != NPS_IPV4 && ctx->family != NPS_IPV6)
        return 0;
    s->family = ctx->family;
    s->port = 22;
    if (s->family == NPS_IPV4)
        __builtin_memcpy(s->dst, ctx->daddr, 4);
    else
        __builtin_memcpy(s->dst, ctx->daddr_v6, 16);
    return 1;
}
#endif
