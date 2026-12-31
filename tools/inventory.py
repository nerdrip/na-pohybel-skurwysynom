"""Offline advisory inventory for NPS. No package execution, network or file reads on target."""
import argparse
import json
import os
from pathlib import Path
import stat

CATALOG = Path(__file__).resolve().parents[1] / 'contracts' / 'tools.json'
FLAGS = os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os,'O_PATH',os.O_RDONLY)


def probe(base, marker):
    parts = marker.strip('/').split('/')
    if any(p in ('','..','.') for p in parts) or not marker.startswith('/'):
        raise ValueError('invalid marker')
    fd = os.dup(base)
    try:
        for directory in parts[:-1]:
            nxt = os.open(directory, FLAGS, dir_fd=fd)
            os.close(fd)
            fd = nxt
        mode = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False).st_mode
        if stat.S_ISREG(mode) or stat.S_ISDIR(mode):
            return 'hint'
        return 'unverified'
    except FileNotFoundError:
        return 'not_observed'
    except OSError:
        return 'unverified'
    finally:
        os.close(fd)


def inventory(root, tools):
    base = os.open(root, FLAGS)
    rows=[]
    try:
        for item in tools:
            statuses = {probe(base,marker) for marker in item['markers']}
            status = ('manual' if not statuses else 'hint' if 'hint' in statuses
                      else 'unverified' if 'unverified' in statuses else 'not_observed')
            rows.append(dict(id=item['id'],status=status,group=item['group'],stage=item['stage']))
    finally:
        os.close(base)
    return rows


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='NPS — wskazówki o obecności składników. Bez uruchamiania binariów.')
    parser.add_argument('--root',default='/',help='Zaufany lokalny katalog główny lub punkt montowania obrazu tylko do odczytu')
    parser.add_argument('--json',action='store_true')
    parser.add_argument('--all',action='store_true',help='Uwzględnij też narzędzia bez śladu oraz ręczne integracje')
    args=parser.parse_args()
    tools = json.loads(CATALOG.read_text(encoding='utf-8'))
    rows=inventory(args.root,tools)
    if not args.all:
        rows=[r for r in rows if r['status'] in ('hint','unverified')]
    if args.json:
        print(json.dumps({'v':1,'observations':rows},indent=2))
    else:
        print('NPS · ślady lokalne. Obecność nie dowodzi działania ani integralności.')
        for r in rows:
            print('{stage:3} {group:16} {id:25} {status}'.format(**r))
