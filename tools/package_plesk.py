"""Create an offline, deterministic Plesk ZIP from a closed list of files."""
import hashlib
import io
import json
from pathlib import Path
import re
import stat
from zipfile import ZipFile, ZipInfo, ZIP_STORED

ROOT = Path(__file__).resolve().parents[1]
PLESK = ROOT / 'plesk'
TARGET = ROOT / 'dist/nps-plesk.zip'
CATALOG = 'plib/library/catalog.json'
FILES = {
    'meta.xml', 'CHANGES.md', 'DESCRIPTION.md', 'LICENSE',
    'htdocs/index.php', 'htdocs/nps.css', 'htdocs/nps.js',
    'plib/controllers/IndexController.php', 'plib/library/Summary.php',
    *(f'plib/views/scripts/index/{page}.phtml' for page in ('index','cases','health','tools')),
    *(f'plib/scripts/{script}.php' for script in ('pre-install','post-install','pre-uninstall','nps-health')),
    *(f'_meta/icons/{px}x{px}.png' for px in (32, 64, 128)),
    '_meta/screenshots/1.png',
}


def catalog():
    """Only distribute public IDs, stages and groups. No probe paths or fixtures."""
    rows = json.loads((ROOT / 'contracts/tools.json').read_text('utf-8'))
    safe = [{k: row[k] for k in ('id', 'group', 'stage')} for row in rows]
    if not 1 <= len(safe) <= 256 or len({r['id'] for r in safe}) != len(safe):
        raise ValueError('invalid catalog length or duplicate IDs')
    for row in safe:
        if row['stage'] not in ('P0', 'P1', 'P2') or not all(
                re.fullmatch(r'[A-Za-z0-9._-]{1,64}', word) for word in row.values()):
            raise ValueError('invalid catalog item')
    return json.dumps(safe, separators=(',', ':')).encode('ascii')


def package():
    output = io.BytesIO()
    with ZipFile(output, 'w', compression=ZIP_STORED) as archive:
        for name in sorted(FILES | {CATALOG}):
            if name == CATALOG:
                data = catalog()
            else:
                path = (ROOT if name == 'LICENSE' else PLESK) / name
                if path.resolve() != path or not path.is_file() or path.stat().st_size > 2**20:
                    raise ValueError('unsafe package member: ' + name)
                data = path.read_bytes()
                if path.suffix != '.png':
                    data = data.decode('utf-8').replace('\r\n', '\n').encode('utf-8')
            info = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(info, data)
    return output.getvalue()


if __name__ == '__main__':
    content = package()
    TARGET.parent.mkdir(exist_ok=True)
    TARGET.write_bytes(content)
    print(hashlib.sha256(content).hexdigest(), TARGET.relative_to(ROOT))
