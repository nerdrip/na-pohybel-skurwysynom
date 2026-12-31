#!/usr/bin/env python3
"""Measure an isolated Linux service cgroup or run synthetic checks. See docs/IDLE.md."""
import argparse
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time

SECOND = 1_000_000_000
WINDOW = 1800
RSS_LIMIT_KIB = 128 * 1024


class Incomplete(Exception):
    pass


def check(ok, reason='invalid_sample'):
    if not ok:
        raise Incomplete(reason)


def read(path):
    # Only kernel counters and synthetic fixtures. Do not copy data into errors.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        data = f.read(65537)
    check(0 < len(data) <= 65536)
    return data


def number(raw):
    check(re.fullmatch(rb'[0-9]{1,20}', raw))
    return int(raw)


def locate(root, smoke=False):
    for controller in ('', 'cpu,cpuacct', 'cpuacct,cpu', 'cpuacct'):
        base = root / controller
        if base.is_symlink():
            continue
        group = base if smoke else base / 'system.slice' / 'nps-agent.service'
        cpu = group / ('cpuacct.usage' if controller else 'cpu.stat')
        if cpu.is_file() and not group.is_symlink():
            return group, cpu
    raise Incomplete('cpu_controller_missing')


def cpu_ns(path):
    raw = read(path)
    if path.name == 'cpuacct.usage':
        return number(raw.strip())
    values = re.findall(rb'^usage_usec ([0-9]+)$', raw, re.M)
    check(len(values) == 1, 'cpu_counter_missing')
    return number(values[0]) * 1000


def members(group):
    check(not any(p.is_dir() for p in group.iterdir()), 'nested_group')
    ids = [number(x) for x in read(group / 'cgroup.procs').split()]
    check(1 <= len(ids) <= 64 and len(set(ids)) == len(ids), 'membership_incomplete')
    check(min(ids) > 0 and max(ids) <= 4194304)
    return set(ids)


def identity(proc, pid):
    prefix, sep, tail = read(proc / str(pid) / 'stat').rpartition(b') ')
    key = str(pid).encode() + b' ('
    fields = tail.split()
    check(sep and prefix.startswith(key) and len(fields) >= 20)
    check(fields[0] in (b'S', b'R', b'D', b'I'), 'inactive_process')
    # Linux stat fields 4 and 22. Do not retain command names.
    return number(fields[1]), number(fields[19]), prefix == key + b'nps-agent'


def snapshot(group, proc, smoke):
    pids = members(group)
    tree = {pid: identity(proc, pid) for pid in pids}
    roots = [pid for pid, (parent, _, agent) in tree.items()
             if (pid == 1 if smoke else agent and parent == 1)]
    check(len(roots) == 1, 'agent_missing_or_restarted')
    root = roots[0]
    seen = {root}
    while seen != pids:
        children = {pid for pid in pids - seen if tree[pid][0] in seen}
        check(children, 'foreign_process')
        seen.update(children)
    rss = 0
    for pid in pids:
        raw = read(proc / str(pid) / 'smaps_rollup')
        values = re.findall(rb'^Rss:\s+([0-9]+) kB$', raw, re.M)
        check(len(values) == 1 and number(values[0]) > 0, 'rss_missing')
        rss += number(values[0])
        check(identity(proc, pid) == tree[pid], 'process_changed')
    check(members(group) == pids, 'membership_changed')
    return (root, tree[root][1]), rss, len(pids)


def measure(paths, proc, smoke=False, now=time.monotonic_ns, sleep=time.sleep):
    group, cpu = paths
    duration = 3 if smoke else WINDOW
    initial = group.stat()
    peak = processes = 0
    first = now()
    for i in range(duration + 1):
        due = first + i * SECOND
        left = due - now()
        if left > 0:
            sleep(left / SECOND)
        stamp = now()
        counter = cpu_ns(cpu)
        agent, rss, count = snapshot(group, proc, smoke)
        check(os.path.samestat(initial, group.stat()), 'group_replaced')
        check(due <= stamp <= now() <= due + SECOND // 4, 'sampling_gap')
        if i == 0:
            first, baseline, start = stamp, counter, agent
        else:
            check(agent == start, 'agent_restarted')
            check(counter >= previous, 'cpu_counter_reset')
        previous = counter
        peak = max(peak, rss)
        processes = max(processes, count)
    elapsed = stamp - first
    used = counter - baseline
    # Compare exact integer values, never rounded percentages.
    within = used * 50 < elapsed and peak < RSS_LIMIT_KIB
    return dict(status='smoke' if smoke else ('pass' if within else 'over_budget'),
                cpu_controller='v2' if cpu.name == 'cpu.stat' else 'v1',
                clock='monotonic_ns', elapsed_ns=elapsed, samples=duration + 1,
                cpu_ns=used, cpu_one_core_pct=round(100 * used / elapsed, 6),
                peak_sampled_rss_kib=peak, peak_processes=processes)


def smoke_test():
    # Only a private PID and cgroup namespace. The observer and its own child
    # constitute the entire synthetic workload. EOF lets the child exit.
    check(os.getpid() == 1, 'private_container_required')
    paths = locate(Path('/sys/fs/cgroup'), True)
    check(members(paths[0]) == {1}, 'dedicated_group_required')
    reader, writer = os.pipe()
    pid = os.fork()
    if not pid:
        os.close(writer)
        os.read(reader, 1)
        os._exit(0)
    os.close(reader)
    try:
        result = measure(paths, Path('/proc'), True)
        check(result['peak_processes'] == 2, 'missing_child')
        return result
    finally:
        os.close(writer)
        os.waitpid(pid, 0)


def self_test():
    # Artificial cgroup v1/v2, procfs and clock. No live probes.
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        group = base / 'system.slice/nps-agent.service'
        group.mkdir(parents=True)
        pids = group / 'cgroup.procs'
        pids.write_bytes(b'42\n43\n44\n')
        cpu = group / 'cpu.stat'
        cpu.write_bytes(b'usage_usec 0\n')
        proc = base / 'proc'

        def fake(pid, parent, start, rss):
            path = proc / str(pid)
            path.mkdir(exist_ok=True, parents=True)
            comm = 'nps-agent' if pid == 42 else 'private) (fixture'
            stat = f'{pid} ({comm}) S {parent} ' + '0 ' * 17 + str(start)
            (path / 'stat').write_bytes(stat.encode())
            (path / 'smaps_rollup').write_bytes(f'Rss:  {rss} kB\n'.encode())

        fake(42, 1, 101, 10000)
        fake(43, 42, 102, 20000)
        fake(44, 43, 103, 30000)
        paths = locate(base)
        check(snapshot(group, proc, False) == ((42, 101), 60000, 3))

        def run(us, change=lambda: None, jitter=0):
            clock = [0]
            cpu.write_bytes(b'usage_usec 0\n')

            def tick(seconds):
                clock[0] += int(seconds * SECOND) + jitter
                cpu.write_bytes(f'usage_usec {us * (clock[0] // SECOND)}\n'.encode())
                change()

            return measure(paths, proc, False, lambda: clock[0], tick)

        def reject(fn, reason):
            try:
                fn()
            except Incomplete as exc:
                check(str(exc) == reason)
                return
            raise AssertionError()

        check(cpu_ns(cpu) == 0)
        v1 = base / 'cpuacct/cpuacct.usage'
        v1.parent.mkdir()
        v1.write_bytes(b'123456')
        check(locate(base, True)[1] == v1)
        check(cpu_ns(v1) == 123456)
        result = run(19999)
        check(result['status'] == 'pass' and result['samples'] == 1801)
        check(result['cpu_one_core_pct'] == 1.9999 and result['peak_sampled_rss_kib'] == 60000)
        check(run(20000)['status'] == 'over_budget')
        fake(44, 43, 103, RSS_LIMIT_KIB - 30000)
        check(run(0)['status'] == 'over_budget')
        reject(lambda: run(1, jitter=SECOND), 'sampling_gap')
        reject(lambda: run(1, lambda: fake(42, 1, 202, 10000)), 'agent_restarted')
        counters = iter((12, 4))
        reject(lambda: run(1, lambda: cpu.write_bytes(
            f'usage_usec {next(counters)}\n'.encode())), 'cpu_counter_reset')
        reject(lambda: run(1, lambda: cpu.write_bytes(b'unknown 0\n')), 'cpu_counter_missing')
        reject(lambda: run(1, lambda: pids.write_bytes(b'43\n44\n')), 'agent_missing_or_restarted')
        pids.write_bytes(b'42\n43\n')
        fake(43, 99, 102, 20000)
        reject(lambda: snapshot(group, proc, False), 'foreign_process')
        fake(43, 42, 102, 0)
        reject(lambda: snapshot(group, proc, False), 'rss_missing')


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Incomplete('invalid_arguments')


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    for name in ('self-test', 'container-smoke', 'isolated-vm'):
        mode.add_argument('--' + name, action='store_true')
    parser.add_argument('--after-inventory', action='store_true')
    parser.add_argument('--agent-version')
    parser.add_argument('--vcpus', type=int)
    parser.add_argument('--memory-mib', type=int)
    parser.add_argument('--injected-events', type=int)
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return dict(status='self_test_ok')
    check(sys.platform == 'linux', 'linux_required')
    if args.container_smoke:
        return smoke_test()
    check(args.after_inventory and args.injected_events == 0 and
          re.fullmatch(r'[0-9]{1,4}(\.[0-9]{1,4}){2}(-[0-9]{1,4})?', args.agent_version or '') and
          1 <= (args.vcpus or 0) <= 8192 and 1 <= (args.memory_mib or 0) <= 2**30,
          'vm_metadata_required')
    result = measure(locate(Path('/sys/fs/cgroup')), Path('/proc'))
    result.update(agent_version=args.agent_version, vcpus=args.vcpus,
                  memory_mib=args.memory_mib, injected_events=args.injected_events)
    return result


if __name__ == '__main__':
    try:
        report = main()
    except Incomplete as exc:
        report = dict(status='incomplete', reason=str(exc))
    except (OSError, KeyboardInterrupt):
        report = dict(status='incomplete', reason='read_failed_or_interrupted')
    except Exception:
        report = dict(status='incomplete', reason='internal_error')
    print(json.dumps(dict(v=1, **report), sort_keys=True))
    sys.exit({'over_budget': 1, 'incomplete': 2}.get(report['status'], 0))
