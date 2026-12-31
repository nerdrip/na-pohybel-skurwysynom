// Optional, explicitly started by an administrator. The embedded object
// never comes from an event, configuration value or caller-supplied path.
#include "record.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

extern const unsigned char _binary_connect_bpf_o_start[];
extern const unsigned char _binary_connect_bpf_o_end[];
static volatile sig_atomic_t stopped;

struct reader {
    int proc;
    uint64_t hz;
    uint64_t skipped;
    uint64_t kernel;
};

static void stop(int unused)
{
    (void)unused;
    stopped = 1;
}

static uint64_t clock_ns(clockid_t clock)
{
    struct timespec ts;
    if (clock_gettime(clock, &ts) || ts.tv_sec < 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static int emit(const char *line, int len)
{
    // One bounded line and one write, also suitable for a local pipe.
    ssize_t n;
    do {
        n = write(STDOUT_FILENO, line, len);
    } while (n < 0 && errno == EINTR && !stopped);
    return n == len ? 0 : -EIO;
}

static int receive(void *context, void *data, size_t size)
{
    struct reader *r = context;
    struct identity id;
    char line[NPS_LINE];
    int len = -1;
    if (size == sizeof(struct nps_sample) && !nps_identity(r->proc, data, &id)) {
        uint64_t boot = clock_ns(CLOCK_BOOTTIME);
        uint64_t real = clock_ns(CLOCK_REALTIME);
        len = nps_record(line, data, id, r->hz, boot, real);
    }
    if (len < 0) {
        r->skipped++;
        return 0;
    }
    return emit(line, len);
}

static int report_drops(struct reader *r, int map, int cpus, uint64_t *counts)
{
    __u32 key = 0;
    if (bpf_map_lookup_elem(map, &key, counts))
        return -1;
    uint64_t total = 0;
    for (int i = 0; i < cpus; i++)
        total += counts[i];
    uint64_t lost = total - r->kernel + r->skipped;
    if (lost) {
        char line[NPS_LINE];
        int n = nps_loss(line, lost, clock_ns(CLOCK_REALTIME) / 1000000000);
        if (n < 0 || emit(line, n))
            return -1;
    }
    r->kernel = total;
    r->skipped = 0;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2 || strcmp(argv[1], "--observe")) {
        fputs("Usage: nps-tcp22 --observe\n", stderr);
        return 2;
    }
    struct reader r = {.proc = -1};
    struct bpf_object *obj = NULL;
    struct bpf_link *link = NULL;
    struct ring_buffer *ring = NULL;
    uint64_t *counts = NULL;
    int result = 1;
    long hz = sysconf(_SC_CLK_TCK);
    int cpus = libbpf_num_possible_cpus();
    if (hz <= 0 || 1000000000 % hz || cpus < 1 || cpus > 65536)
        goto done;
    r.hz = hz;
    r.proc = open("/proc", O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    counts = calloc(cpus, sizeof(*counts));
    if (r.proc < 0 || !counts)
        goto done;
    signal(SIGINT, stop);
    signal(SIGTERM, stop);
    signal(SIGPIPE, SIG_IGN);
    libbpf_set_print(NULL);
    obj = bpf_object__open_mem(_binary_connect_bpf_o_start,
        (uintptr_t)_binary_connect_bpf_o_end - (uintptr_t)_binary_connect_bpf_o_start,
        NULL);
    if (!obj || bpf_object__load(obj))
        goto done;
    int events = bpf_object__find_map_fd_by_name(obj, "events");
    int drops = bpf_object__find_map_fd_by_name(obj, "drops");
    struct bpf_program *program = bpf_object__find_program_by_name(obj, "nps_connect");
    if (events < 0 || drops < 0 || !program)
        goto done;
    ring = ring_buffer__new(events, receive, &r, NULL);
    if (!ring)
        goto done;
    link = bpf_program__attach_tracepoint(program, "sock", "inet_sock_set_state");
    if (!link)
        goto done;
    while (!stopped) {
        int n = ring_buffer__poll(ring, 1000);
        if (n < 0 && n != -EINTR)
            goto done;
        if (report_drops(&r, drops, cpus, counts))
            goto done;
    }
    bpf_link__destroy(link);
    link = NULL;
    if (ring_buffer__consume(ring) < 0 || report_drops(&r, drops, cpus, counts))
        goto done;
    result = 0;
done:
    if (link) bpf_link__destroy(link);
    if (ring) ring_buffer__free(ring);
    if (obj) bpf_object__close(obj);
    if (r.proc >= 0) close(r.proc);
    free(counts);
    if (result)
        fputs("NPS TCP/22 sensor unavailable or delivery interrupted. Check kernel, privileges and local sink.\n", stderr);
    return result;
}
