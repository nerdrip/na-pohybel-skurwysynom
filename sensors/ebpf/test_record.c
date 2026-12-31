// No kernel API, network, real clock or real process data in this binary.
#include "record.h"
#include "filter.h"
#include <arpa/inet.h>
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

int main(void)
{
    struct nps_sample s = {
        .boot_ns = 12000000000ULL, .cgroup = 7001,
        .pid = 42, .tid = 43, .family = AF_INET, .port = 22,
    };
    struct identity id;
    int fixture = open(".", O_RDONLY | O_DIRECTORY);
    assert(fixture >= 0);
    assert(!nps_identity(fixture, &s, &id));
    assert(id.ticks == 101 && id.netns == 9001);
    char out[NPS_LINE];
    uint64_t boot = 13500000000ULL, now = 1700000001500000000ULL;
    struct trace_event_raw_inet_sock_set_state ctx = {
        .newstate = NPS_SYN_SENT, .protocol = 17, .family = AF_INET, .dport = 22
    };
    assert(!nps_select(&ctx, &s));
    ctx.protocol = NPS_TCP;
    ctx.newstate = 10; // LISTEN
    assert(!nps_select(&ctx, &s));
    ctx.newstate = NPS_SYN_SENT;
    ctx.dport = 443;
    assert(!nps_select(&ctx, &s));
    ctx.dport = 22;
    assert(inet_pton(AF_INET, "192.0.2.1", ctx.daddr) == 1);
    assert(nps_select(&ctx, &s));
    assert(nps_record(out, &s, id, 100, boot, now) > 0);
    fputs(out, stdout);
    ctx.family = AF_INET6;
    assert(inet_pton(AF_INET6, "2001:db8::4", ctx.daddr_v6) == 1);
    assert(nps_select(&ctx, &s));
    assert(nps_record(out, &s, id, 100, boot, now) > 0);
    fputs(out, stdout);
    assert(nps_loss(out, 7, 1700000003) > 0);
    fputs(out, stdout);
    assert(nps_loss(out, 0, 1700000003) < 0);
    assert(nps_record(out, &s, id, 0, boot, now) < 0);
    assert(nps_record(out, &s, id, 100, boot + 5000000000ULL, now) < 0);
    assert(nps_record(out, &s, id, 100, boot - 2000000000ULL, now) < 0);
    s.port = 443;
    assert(nps_record(out, &s, id, 100, boot, now) < 0);
    s.port = 22;
    id.ticks = 1200;
    assert(nps_record(out, &s, id, 100, boot, now) < 0);
    id.ticks = 1400;
    assert(nps_record(out, &s, id, 100, boot, now) < 0);
    s.pid = 44;
    assert(nps_identity(fixture, &s, &id) < 0);
    s.pid = 45;
    assert(nps_identity(fixture, &s, &id) < 0);
    s.pid = 46;
    assert(nps_identity(fixture, &s, &id) < 0);
    close(fixture);
    return 0;
}
