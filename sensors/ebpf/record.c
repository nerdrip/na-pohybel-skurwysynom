#include "record.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SECOND 1000000000ULL

static int positive(const char *text, char terminator, uint64_t *result)
{
    if (*text < '1' || *text > '9')
        return -1;
    errno = 0;
    char *end;
    uint64_t n = strtoull(text, &end, 10);
    if (errno || *end != terminator || (terminator == ']' && end[1]))
        return -1;
    *result = n;
    return 0;
}

static int start_ticks(int dir, uint64_t *ticks)
{
    int fd = openat(dir, "stat", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return -1;
    char data[4096];
    ssize_t n = read(fd, data, sizeof(data));
    close(fd);
    if (n <= 0 || n >= (ssize_t)sizeof(data))
        return -1;
    data[n] = 0;
    // The comm field may itself contain spaces, newlines and parentheses.
    const char *p = strrchr(data, ')');
    if (!p || p[1] != ' ')
        return -1;
    p += 2;
    for (int field = 3; field < 22; field++) {
        p = strchr(p, ' ');
        if (!p)
            return -1;
        p++;
    }
    return positive(p, ' ', ticks);
}

static int child_dir(int fd, const char *name)
{
    return openat(fd, name, O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
}

// Numeric IDs originate in the kernel. Keep descriptors pinned. Only read
// the namespace link text, never follow it or enter another namespace.
int nps_identity(int proc, const struct nps_sample *sample, struct identity *id)
{
    char name[16], link[64];
    int process = -1, tasks = -1, thread = -1, ns = -1, error = -1;
    uint64_t again;
    if (!sample->pid || !sample->tid)
        return -1;
    snprintf(name, sizeof(name), "%u", sample->pid);
    process = child_dir(proc, name);
    if (process < 0 || start_ticks(process, &id->ticks))
        goto done;
    tasks = child_dir(process, "task");
    if (tasks < 0)
        goto done;
    snprintf(name, sizeof(name), "%u", sample->tid);
    thread = child_dir(tasks, name);
    if (thread < 0)
        goto done;
    ns = child_dir(thread, "ns");
    if (ns < 0)
        goto done;
    ssize_t n = readlinkat(ns, "net", link, sizeof(link));
    if (n <= 0 || n >= (ssize_t)sizeof(link))
        goto done;
    link[n] = 0;
    if (strncmp(link, "net:[", 5) || positive(link + 5, ']', &id->netns))
        goto done;
    if (!start_ticks(process, &again) && again == id->ticks)
        error = 0;
done:
    if (ns >= 0) close(ns);
    if (thread >= 0) close(thread);
    if (tasks >= 0) close(tasks);
    if (process >= 0) close(process);
    return error;
}

int nps_record(char out[NPS_LINE], const struct nps_sample *s, struct identity id,
               uint64_t hz, uint64_t boot_ns, uint64_t real_ns)
{
    if (!hz || hz > SECOND || SECOND % hz || !s->pid || !s->tid ||
        !id.netns || !id.ticks || !s->cgroup || s->port != 22 ||
        (s->family != AF_INET && s->family != AF_INET6) || s->reserved)
        return -1;
    // If PID reuse cannot be excluded within a single USER_HZ tick,
    // exclude this sample from attribution and increment the loss count.
    if (id.ticks >= s->boot_ns / (SECOND / hz) || boot_ns < s->boot_ns ||
        boot_ns - s->boot_ns > 5 * SECOND || real_ns <= boot_ns - s->boot_ns)
        return -1;
    uint64_t at = (real_ns - (boot_ns - s->boot_ns)) / SECOND;
    char ip[INET6_ADDRSTRLEN];
    if (!inet_ntop(s->family, s->dst, ip, sizeof(ip)))
        return -1;
    int n = snprintf(out, NPS_LINE, "{\"v\":1,\"at\":%" PRIu64
        ",\"pid\":%u,\"start_ticks\":%" PRIu64 ",\"dst\":\"%s\",\"port\":22,"
        "\"cgroup\":%" PRIu64 ",\"netns\":%" PRIu64 ",\"lost\":0}\n",
        at, s->pid, id.ticks, ip, (uint64_t)s->cgroup, id.netns);
    return n > 0 && n < NPS_LINE ? n : -1;
}

int nps_loss(char out[NPS_LINE], uint64_t lost, uint64_t now)
{
    if (!lost || !now)
        return -1;
    int n = snprintf(out, NPS_LINE,
        "{\"v\":1,\"at\":%" PRIu64 ",\"lost\":%" PRIu64 "}\n", now, lost);
    return n > 0 && n < NPS_LINE ? n : -1;
}
