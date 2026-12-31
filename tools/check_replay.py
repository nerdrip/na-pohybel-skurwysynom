"""Offline v1 example oracle. Not a Linux sensor or a production rule engine."""
import argparse
import ipaddress
import json
from pathlib import Path
import subprocess

CASES = Path(__file__).resolve().parents[1] / 'fixtures' / 'cases.json'
LEVELS = dict(zip(
    'AUTH-01 AUTH-02 FIM-01 PERSIST-01 NET-01 CORR-01 CORR-02 HEALTH-01 HEALTH-02'.split(),
    'high medium high high high critical critical high critical'.split()))


def reference(sample):
    if sample['v'] != 1:
        raise ValueError('unknown contract')
    seen, hits, signals, logins, sockets, changes, beats = {}, {}, {}, {}, {}, {}, {}
    for e in sample['events']:
        host, at, kind, d = (e[k] for k in ('host', 'at', 'kind', 'data'))
        if e['id'] in seen:
            if e != seen[e['id']]:
                raise ValueError('conflicting event id')
            continue
        seen[e['id']] = e

        def hit(rule):
            hits.setdefault((host, rule), dict(host=host, rule=rule, at=at, severity=LEVELS[rule]))
            signals[host, rule] = at

        if kind == 'auth.success' and not d['approved']:
            if d['account'] == 'root' and d['method'] == 'password':
                hit('AUTH-01')
            times = logins.setdefault((host,d['src'],d['account'],d['method']), [])
            times.append(at)
            if len(times) >= 3 and all(abs(b-a-3600) <= 120 for a,b in zip(times[-3:],times[-2:])):
                hit('AUTH-02')
        elif kind == 'binary.changed' and not d['approved'] and d['before'] != d['image']:
            hit('FIM-01')
            changes[host,d['object']] = d['image']
        elif kind == 'persistence.changed' and not d['approved']:
            hit('PERSIST-01')
        elif kind == 'net.connect' and d['outbound'] and d['port'] == 22:
            key = (host,e['boot'],d['pid'],d['start_ticks'])
            ip = ipaddress.ip_address(d['dst'])
            address = getattr(ip, 'ipv4_mapped', None) or ip
            recent = sockets.setdefault(key, {})
            recent[address] = at
            if sum(at - earlier <= 60 for earlier in recent.values()) >= 20:
                hit('NET-01')
                if any(h == host and image == d['image'] for (h,_), image in changes.items()):
                    hit('CORR-02')
        elif kind == 'audit.state' and d['fresh'] and d['suspended']:
            hit('HEALTH-01')
        elif kind == 'heartbeat':
            if host not in beats or d['seq'] > beats[host][0]:
                beats[host] = d['seq'], at
        elif kind == 'tick' and host in beats and at - beats[host][1] >= 180:
            hit('HEALTH-02')
        if all((host,r) in signals and at-signals[host,r] <= 600
               for r in ('AUTH-01','FIM-01','PERSIST-01')):
            hit('CORR-01')
    return {'hits': sorted(hits.values(),key=lambda x:(x['at'],x['host'],x['rule']))}


def run(binary=None):
    cases = json.loads(CASES.read_text())
    if not cases or len({c['name'] for c in cases}) != len(cases):
        raise ValueError('empty or duplicate cases')
    for case in cases:
        sample = case['input']
        if reference(sample) != case['expected']:
            raise ValueError('fixture mismatch: ' + case['name'])
        if binary:
            result = subprocess.run([str(Path(binary).resolve()), 'replay','--contract','v1'],
                                    input=json.dumps(sample),capture_output=True,check=True,
                                    text=True,timeout=10)
            if json.loads(result.stdout) != case['expected']:
                raise ValueError('implementation mismatch: ' + case['name'])
        print('PASS',case['name'])
    print(len(cases), 'cases —', 'binary + fixtures' if binary else 'fixtures only')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary',help='trusted local npsctl build')
    run(parser.parse_args().binary)
