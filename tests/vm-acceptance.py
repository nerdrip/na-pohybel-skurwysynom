#!/usr/bin/env python3
"""Read-only acceptance probes for a disposable EL8 VM. See docs/VM.md.

The default mode never probes a machine. The synthetic exercise writes only
inside a new private temporary directory, after permanently dropping privileges.
No server logs, production database contents or credentials are collected.
"""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
from xml.etree import ElementTree

PANEL = Path('/run/nps/plesk')
SUMMARY = PANEL / 'summary.json'
DATABASE = Path('/var/lib/nps/nps.db')
CONFIG = Path('/etc/nps/agent.json')
BINARIES = ('/usr/bin/nps-agent', '/usr/bin/npsctl')
EXTENSION = Path('/usr/local/psa/admin/plib/modules/nps')
ENV = {'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C', 'TZ': 'UTC',
       'SYSTEMD_PAGER': '', 'SYSTEMD_COLORS': '0'}
LIMIT = 2 << 20


def require(ok):
    if not ok:
        raise ValueError('check failed')


def bounded(path, limit=LIMIT):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= limit)
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        require(os.path.samestat(before, os.fstat(fd)))
        data = stream.read(limit + 1)
    require(len(data) == before.st_size)
    return data


def command(*args):
    # Fixed paths and argument vectors. Never print subprocess output on failure.
    result = subprocess.run(args, timeout=20, check=True, env=ENV, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    require(len(result.stdout) <= LIMIT)
    return result.stdout


def metadata(path, uid, mode, directory=False):
    item = path.lstat()
    require((stat.S_ISDIR if directory else stat.S_ISREG)(item.st_mode))
    if not directory:
        require(item.st_nlink == 1)
    require(item.st_uid == uid and stat.S_IMODE(item.st_mode) == mode)
    return item


def acl_spec(uid, directory):
    base = ['group::---', 'other::---']
    if directory:
        return base + ['user::rwx', 'user:{}:--x'.format(uid), 'mask::--x',
                       'default:user::rwx', 'default:user:{}:r--'.format(uid),
                       'default:group::---', 'default:mask::r--', 'default:other::---']
    return base + ['user::rw-', 'user:{}:r--'.format(uid), 'mask::r--']


def check_acl(text, uid, directory):
    rows = [line.strip() for line in text.splitlines() if line.strip()]
    require(sorted(rows) == sorted(acl_spec(uid, directory)))


def check_meta(data):
    require(b'<!' not in data and b'\x00' not in data)
    root = ElementTree.fromstring(data)
    require(root.tag == 'module')
    for key, value in (('id', 'nps'), ('os', 'unix')):
        require(len(root.findall(key)) == 1 and root.findtext(key) == value)
    require(re.fullmatch(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}', root.findtext('version', '')))
    require(re.fullmatch(r'[0-9]{1,5}', root.findtext('release', '')))


def check_scenario(path, cli):
    snapshot = json.loads(bounded(path / 'summary.json'))
    rows = [json.loads(row) for row in bounded(path / 'alerts.jsonl').splitlines()]
    require(snapshot['v'] == 1 and snapshot['generated_at'] == 1700000068)
    require(len(snapshot['incidents']) == 1 and snapshot['incidents'] == json.loads(cli))
    incident = snapshot['incidents'][0]
    require(incident['state'] == 'acknowledged' and incident['severity'] == 'critical')
    require(incident['rule'] == 'CORR-01' and incident['first_at'] == 1700000000)
    require(incident['last_at'] == 1700000068 and incident['count'] == 3)
    require([e['rule'] for e in incident['events']] == ['AUTH-01', 'FIM-01', 'PERSIST-01', 'CORR-01'])
    require([m['reason'] for m in rows] == ['opened', 'escalated'])
    require([m['severity'] for m in rows] == ['high', 'critical'])
    require({m['incident_id'] for m in rows} == {incident['id']})


def demo():
    # The demo subcommand never reads the host's logs or uses delivery routes.
    os.chdir('/tmp')
    with tempfile.TemporaryDirectory(prefix='nps-vm-', dir='/tmp') as tmp:
        path = Path(tmp) / 'scenario'
        command(BINARIES[0], 'demo', str(path))
        cli = command(BINARIES[1], '--state', str(path), 'incidents', 'list', '--json')
        check_scenario(path, cli)


def as_account(account, test):
    groups = os.getgrouplist(account.pw_name, account.pw_gid)
    require(account.pw_uid != 0 and 0 not in groups)
    pid = os.fork()
    if pid == 0:
        try:
            os.chdir('/')
            os.umask(0o077)
            os.setgroups(groups)
            os.setgid(account.pw_gid)
            os.setuid(account.pw_uid)
            require(os.getuid() == os.geteuid() == account.pw_uid)
            test()
        except BaseException:
            os._exit(1)
        os._exit(0)
    _, status = os.waitpid(pid, 0)
    require(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0)


def permissions(panel):
    # DAC probe only. No live file content is read by this check.
    require(os.access(str(SUMMARY), os.R_OK) == panel)
    require(os.access(str(PANEL), os.X_OK) == panel)
    require(not os.access(str(PANEL), os.R_OK))
    for path in (SUMMARY, PANEL, PANEL.parent, DATABASE, DATABASE.parent, CONFIG):
        require(not os.access(str(path), os.W_OK))
    for path in (DATABASE, DATABASE.parent, CONFIG):
        require(not os.access(str(path), os.R_OK))


def check_os():
    require(sys.platform == 'linux' and os.uname().machine == 'x86_64' and os.geteuid() == 0)
    candidates = (Path('/usr/lib/os-release'), Path('/etc/os-release'))
    source = next(p for p in candidates if p.exists() and not p.is_symlink())
    release = bounded(source, 16384).decode('utf-8')
    require(re.search(r'^ID="?almalinux"?$', release, re.M))
    require(re.search(r'^VERSION_ID="?8(?:\.[0-9]+)?"?$', release, re.M))
    # sysfs reports virtual sizes. Never read more than the enforcement flag.
    with open('/sys/fs/selinux/enforce', 'rb') as mode:
        require(mode.read(8).strip() == b'1')


def check_packages():
    version = command('/usr/bin/rpm', '-q', '--queryformat', '%{VERSION}-%{RELEASE}.%{ARCH}', 'nps-agent')
    require(re.fullmatch(rb'[0-9]+\.[0-9]+\.[0-9]+-[0-9]+\.x86_64', version))
    for path in BINARIES:
        metadata(Path(path), 0, 0o755)
    info = command('/usr/bin/systemctl', 'show', 'nps-agent.service',
                   '--property=ActiveState,SubState,User,Group,NoNewPrivileges,RuntimeDirectoryPreserve')
    values = dict(line.split('=', 1) for line in info.decode('ascii').splitlines())
    require(values == {'ActiveState': 'active', 'SubState': 'running', 'User': 'nps',
                       'Group': 'nps', 'NoNewPrivileges': 'yes', 'RuntimeDirectoryPreserve': 'yes'})
    check_meta(bounded(EXTENSION / 'meta.xml', 65536))
    for path in (EXTENSION / 'scripts/nps-health.php', EXTENSION / 'controllers/IndexController.php',
                 Path('/usr/local/psa/admin/htdocs/modules/nps/index.php')):
        require(stat.S_ISREG(path.lstat().st_mode))


def check_live_files(agent, panel):
    metadata(DATABASE.parent, agent.pw_uid, 0o700, True)
    metadata(DATABASE, agent.pw_uid, 0o600)
    require(metadata(CONFIG, 0, 0o640).st_gid == agent.pw_gid)
    metadata(PANEL.parent, agent.pw_uid, 0o711, True)
    metadata(PANEL, agent.pw_uid, 0o710, True)
    file_info = metadata(SUMMARY, agent.pw_uid, 0o640)
    require(0 < file_info.st_size <= LIMIT and -30 <= time.time() - file_info.st_mtime <= 60)
    for path in (PANEL, SUMMARY):
        label = os.getxattr(str(path), 'security.selinux', follow_symlinks=False)
        require(label and b'unlabeled_t' not in label)
        acl = command('/usr/bin/getfacl', '-c', '-n', '-E', '-p', str(path))
        check_acl(acl.decode('ascii'), panel.pw_uid, path == PANEL)


def result(label, fn):
    try:
        fn()
    except Exception:
        print('FAIL', label, flush=True)
        return False
    print('PASS', label, flush=True)
    return True


def vm(args):
    if not result('el8-x86_64-selinux-enforcing', check_os):
        return 1
    try:
        import pwd
        agent = pwd.getpwnam('nps')
        panel, hosting, tester = [pwd.getpwuid(i) for i in
                                  (args.panel_uid, args.hosting_uid, args.tester_uid)]
        ids = {x.pw_uid for x in (agent, panel, hosting, tester)}
        require(len(ids) == 4 and 0 not in ids and agent.pw_shell.endswith('/nologin'))
    except Exception:
        print('FAIL isolated-accounts')
        return 1
    if not result('rpm-service-and-extension-files', check_packages):
        return 1
    statuses = [
        result('ownership-acl-context-freshness', lambda: check_live_files(agent, panel)),
        result('panel-read-only', lambda: as_account(panel, lambda: permissions(True))),
        result('hosting-denied', lambda: as_account(hosting, lambda: permissions(False))),
        result('isolated-scenario', lambda: as_account(tester, demo)),
    ]
    print('MANUAL session-roles, sw-engine, restart, upgrade, removal')
    return int(not all(statuses))


def must_fail(test):
    try:
        test()
    except (ValueError, KeyError, OSError):
        return
    raise AssertionError('unsafe fixture accepted')


def self_test():
    # No account lookup, live paths, server commands or network.
    with tempfile.TemporaryDirectory(prefix='nps-check-') as tmp:
        path = Path(tmp)
        item = {'id': 'I1', 'state': 'acknowledged', 'rule': 'CORR-01', 'severity': 'critical',
                'first_at': 1700000000, 'last_at': 1700000068, 'count': 3,
                'events': [{'rule': r} for r in ('AUTH-01','FIM-01','PERSIST-01','CORR-01')]}
        snapshot = {'v': 1, 'generated_at': 1700000068, 'incidents': [item]}
        file = path / 'summary.json'
        file.write_text(json.dumps(snapshot))
        file.chmod(0o640)
        metadata(file, os.getuid(), 0o640)
        must_fail(lambda: metadata(file, os.getuid() + 1, 0o640))
        must_fail(lambda: metadata(file, os.getuid(), 0o644))
        link = path / 'link'
        link.symlink_to(file)
        must_fail(lambda: bounded(link))
        alerts = [dict(incident_id='I1', reason=reason, severity=level)
                  for reason, level in [('opened','high'),('escalated','critical')]]
        capture = path / 'alerts.jsonl'
        capture.write_text(''.join(json.dumps(a) + '\n' for a in alerts))
        cli = json.dumps([item])
        check_scenario(path, cli)
        must_fail(lambda: check_scenario(path, '[]'))
        capture.write_text(json.dumps(alerts[0]))
        must_fail(lambda: check_scenario(path, cli))
        examples = [
            'user::rw-\nuser:123:r--\ngroup::---\nmask::r--\nother::---\n',
            'user::rwx\nuser:123:--x\ngroup::---\nmask::--x\nother::---\n'
            'default:user::rwx\ndefault:user:123:r--\ndefault:group::---\n'
            'default:mask::r--\ndefault:other::---\n',
        ]
        for directory, rows in enumerate(examples):
            check_acl(rows, 123, directory)
            must_fail(lambda: check_acl(rows + '\nuser:124:r--', 123, directory))
            must_fail(lambda: check_acl(rows, 999, directory))
            must_fail(lambda: check_acl(rows.replace(':r--', ':rw-'), 123, directory))
        xml = b'<module><id>nps</id><os>unix</os><version>0.1.0</version><release>1</release></module>'
        check_meta(xml)
        must_fail(lambda: check_meta(xml.replace(b'nps', b'other')))
        must_fail(lambda: check_meta(b'<!DOCTYPE module>' + xml))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--self-test', action='store_true')
    mode.add_argument('--vm', action='store_true', help='disposable local VM only')
    for role in ('panel', 'hosting', 'tester'):
        parser.add_argument('--' + role + '-uid', type=int)
    args = parser.parse_args()
    if args.self_test:
        return int(not result('temporary-fixtures-only', self_test))
    if None in (args.panel_uid, args.hosting_uid, args.tester_uid):
        parser.error('VM mode requires all three local test UIDs')
    return vm(args)


if __name__ == '__main__':
    sys.exit(main())
