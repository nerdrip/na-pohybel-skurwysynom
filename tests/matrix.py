"""Run packaging checks in disposable containers. Download only OS build dependencies."""
from pathlib import Path
import subprocess as sp
import argparse
from concurrent.futures import ThreadPoolExecutor
IMAGES={
    "el8": "almalinux@sha256:768bedc30fe0a536adb0a65d2eddb7caad364e514fbddd0ae9e026975f590342",
    "el9": "almalinux@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047",
    "debian": "debian@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c",
    "ubuntu": "ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09"
}
ROOT=Path(__file__).resolve().parents[1]
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--cached',action='store_true')
    args=parser.parse_args()
    def run(item):
        name,image=item
        tag='nps-check:'+name
        if not args.cached:
            packages='dnf -y install systemd shadow-utils util-linux acl && dnf clean all' if name.startswith('el') else 'apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd passwd util-linux acl && apt-get clean'
            sp.run(['docker','build','-t',tag,'-'],input=f'FROM {image}\nRUN {packages}\n',text=True,check=True)
        args_docker=['docker','run','--rm','--network','none','--memory=512m','--pids-limit','128']
        for src,target in [('dist','packages'),('build/previous','previous'),('tests/package-smoke.sh','tests.sh'),('tests/agent-smoke.sh','sensor.sh'),('build/capture','capture')]:
            args_docker.extend(['-v',f'{ROOT/src}:/{target}:ro'])
        sp.run([*args_docker, '-v', f'{ROOT/"tests/package-refusal.sh"}:/refusal.sh:ro',
                tag, 'sh', '/refusal.sh'], check=True, timeout=60)
        sp.run([*args_docker,tag,'sh','/tests.sh'],check=True,timeout=140)
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(run,IMAGES.items()))
if __name__=='__main__':
    main()
