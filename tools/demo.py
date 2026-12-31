"""Offline local scenario, no network and no system log access."""
from pathlib import Path
import tempfile, json, os, subprocess
base = Path('build')
base.mkdir(exist_ok=True)
target = base / 'demo'
with tempfile.TemporaryDirectory(dir=base) as tmp:
    path = Path(tmp) / 'data'
    # Keep even synthetic case identifiers out of automated build logs.
    subprocess.run(['bin/nps-agent', 'demo', path], check=True, stdout=subprocess.DEVNULL)
    messages = [json.loads(row) for row in (path/'alerts.jsonl').read_text().splitlines()]
    view = json.loads((path/'summary.json').read_text())
    assert [m['reason'] for m in messages] == ['opened', 'escalated']
    assert [m['severity'] for m in messages] == ['high','critical']
    assert len({m['incident_id'] for m in messages}) == len(view['incidents']) == 1
    assert view['incidents'][0]['state']=='acknowledged'
    cli = ['bin/npsctl', '--state', str(path)]
    data = json.loads(subprocess.check_output(cli + ['incidents', 'list', '--json']))
    assert data == view['incidents']
    subprocess.run(cli + ['export', '--redacted', '--dir', path/'evidence'], check=True)
    if target.exists():
        # Never replace an unrelated directory or follow symlinks.
        if not (target/'.nps-demo').is_file() or target.is_symlink() or not (target/'summary.json').is_file() or not (target/'alerts.jsonl').is_file():
            raise SystemExit('build/demo already exists and is not a demo')
        old=json.loads((target/'summary.json').read_text())
        if old.get('generated_at') != 1700000068 or old.get('channels',[{}])[0].get('id')!='capture':
            raise SystemExit('unexpected demo data')
        previous=base/'demo.previous'
        if previous.exists():
            if not (previous/'.nps-demo').is_file() or previous.is_symlink():
                raise SystemExit('existing build/demo.previous')
            import shutil
            shutil.rmtree(previous)
        target.rename(previous)
        (previous/'.nps-demo').touch()
    (path/'.nps-demo').touch()
    path.rename(target)
    print('PASS agent → WAL → CLI / capture / projection / evidence',target)
