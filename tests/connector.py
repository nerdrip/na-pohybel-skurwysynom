"""Check only local stdout from the actual CLI and synthetic demo state."""
import json
from pathlib import Path
import subprocess

FORMATS = (
    'alertmanager apprise discord elastic github gitlab gotify grafana graylog influx jira '
    'matrix mattermost opensearch pagerduty pushover slack splunk teams-workflows telegram '
    'ecs loki otlp'
).split()


def check(ok, label):
    if not ok:
        raise ValueError(label)


def run():
    demo = Path('build/demo')
    check((demo / '.nps-demo').is_file() and not demo.is_symlink(), 'make demo required')
    snapshot = json.loads((demo / 'summary.json').read_text('utf-8'))
    check(snapshot['generated_at'] == 1700000068 and len(snapshot['incidents']) == 1, 'unexpected demo')
    incident = snapshot['incidents'][0]
    check(incident['rule'] == 'CORR-01' and incident['severity'] == 'critical', 'escalation')
    cli = ['bin/npsctl', '--state', str(demo), 'export']
    for name in FORMATS:
        body = subprocess.check_output(cli + ['--redacted', '--format', name], text=True, timeout=10)
        check(body and body.endswith('\n'), 'empty or truncated ' + name)
        for word in (incident['id'], 'root password SSH', 'synthetic SSH', '192.0.2.', 'node-a.example'):
            check(word not in body, 'redaction ' + name)
        if name == 'influx':
            check('severity=critical open=1i 1700000068000000000' in body and len(body.splitlines()) == 5, name)
            continue
        if name in ('elastic', 'opensearch'):
            metadata, data = map(json.loads, body.splitlines())
            check('create' in metadata and data['nps']['rule'] == 'CORR-01', name)
        else:
            check(json.loads(body) and 'CORR-01' in body, name)
    for args in [['--format', 'matrix'], ['--redacted', '--format', 'invalid']]:
        result = subprocess.run(cli + args, timeout=10, capture_output=True)
        check(result.returncode != 0 and not result.stdout, 'unexpected fallback')
    print(f'PASS npsctl export, {len(FORMATS)} offline formats, redaction and invalid requests')


if __name__ == '__main__':
    run()
