// Read-only tracepoint. Never collect packets, commands, credentials or paths.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "filter.h"

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} drops SEC(".maps");

SEC("tracepoint/sock/inet_sock_set_state")
int nps_connect(struct trace_event_raw_inet_sock_set_state *ctx)
{
    struct nps_sample sample = {};
    if (!nps_select(ctx, &sample))
        return 0;
    __u64 id = bpf_get_current_pid_tgid();
    sample.boot_ns = bpf_ktime_get_boot_ns();
    sample.cgroup = bpf_get_current_cgroup_id();
    sample.pid = id >> 32;
    sample.tid = (__u32)id;

    if (bpf_ringbuf_output(&events, &sample, sizeof(sample), 0)) {
        __u32 key = 0;
        __u64 *count = bpf_map_lookup_elem(&drops, &key);
        if (count)
            __sync_fetch_and_add(count, 1);
    }
    return 0;
}

// No reliance on helpers reserved to GPL programs.
char nps_license[] SEC("license") = "Apache-2.0";
