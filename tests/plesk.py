"""Offline extension tests. Invoke from repository root with Python 3.10+ and PHP 8.1+."""
import argparse
import io
import json
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from xml.etree import ElementTree
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import package_plesk as pkg


def php(*args):
    return subprocess.run(['php', '-d', 'error_reporting=-1', '-d', 'display_errors=stderr', *args],
                          cwd=ROOT, timeout=20, stdout=subprocess.PIPE, check=True).stdout


def check(ok, label):
    if not ok:
        raise ValueError(label)


def test_archive(root):
    content = pkg.package()
    check(content == pkg.package(), 'ZIP not reproducible')
    with ZipFile(io.BytesIO(content)) as archive:
        check(archive.testzip() is None, 'CRC failed')
        check(archive.read('LICENSE') == (ROOT / 'LICENSE').read_bytes(), 'wrong distribution license')
        names = archive.namelist()
        check(names == sorted(pkg.FILES | {pkg.CATALOG}), 'unexpected ZIP contents')
        check([n for n in names if n.startswith('htdocs/') and n.endswith('.php')] == ['htdocs/index.php'], 'unexpected entrypoint')
        for f in archive.infolist():
            check(f.external_attr >> 16 == stat.S_IFREG | 0o644 and not f.extra, 'unsafe mode or extras')
            body = archive.read(f)
            if f.filename.endswith('.png'):
                pixels = (1024, 768) if 'screenshots/' in f.filename else tuple(map(int, Path(f.filename).stem.split('x')))
                check(body[:8] == b'\x89PNG\r\n\x1a\n' and struct.unpack('>II', body[16:24]) == pixels, 'PNG dimensions')
            else:
                check(not any(bad in body for bad in (b'node-a.example', b'T-2', b'fixtures/', b'BEGIN PRIVATE KEY')), 'fixture or key')
            path = root / f.filename
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
            if path.suffix in ('.phtml', '.php'):
                php('-l', path)
        meta = ElementTree.fromstring(archive.read('meta.xml'))
        check(meta.tag == 'module' and meta.findtext('id') == 'nps' and meta.findtext('os') == 'unix', 'metadata')
        check(meta.findtext('plesk_min_version') == '18.0.70', 'Plesk minimum')
        check(len(json.loads(archive.read(pkg.CATALOG))) == 196, 'registry count')
    print('PASS deterministic ZIP, metadata, icons, permissions, PHP lint')


def test_actions(root):
    def probe(role, method):
        return php('-d', 'disable_functions=posix_getpwnam', 'tests/plesk.endpoint.php', root, role, method).decode().strip()

    for role in ('none', 'client', 'reseller', 'impersonated', 'error'):
        for method in ('GET', 'POST'):
            check(probe(role, method) == 'STATUS-403', 'role: ' + role)
    for method in ('POST', 'DELETE', 'PUT', 'PATCH', 'OPTIONS', 'HEAD'):
        check(probe('admin', method) == 'STATUS-405', method)
    check(probe('admin', 'GET') == 'NPS-STATUS-200', 'admin')
    health = json.loads(probe('admin', 'probe'))
    check(health['settings'] == {'schema': 1} and health['projection'] == 'denied' and health['active'] is True, 'CLI')
    print('PASS SDK double, session/role/impersonation, read-only methods, settings and CLI probe')


def prepare_ui():
    target = ROOT / 'build/plesk-ui'
    target.mkdir(exist_ok=True, parents=True)
    for filename in ['plesk/htdocs/nps.css', 'plesk/htdocs/nps.js', 'tests/plesk.browser.mjs']:
        shutil.copyfile(ROOT / filename, target / Path(filename).name)
    for lang in ('pl', 'en', 'missing'):
        args = ['en', 'none'] if lang == 'missing' else [lang, 'data']
        (target / (lang + '.html')).write_bytes(php('tests/plesk.fixture.php', *args))
    print('Prepared synthetic pages in build/plesk-ui. Browser tests are a separate step.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--demo', type=Path, help='synthetic Go demo summary only')
    parser.add_argument('--ui', action='store_true', help='prepare offline pages for browser tests')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        test_archive(Path(temp))
        test_actions(Path(temp))
    print(php('tests/plesk.php', *([args.demo.resolve()] if args.demo else [])).decode(), end='')
    if args.ui:
        prepare_ui()
