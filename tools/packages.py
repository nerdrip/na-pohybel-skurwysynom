"""Build unsigned Linux packages from a closed manifest in a temporary buildroot."""
import argparse
import json
import os
from pathlib import Path
import subprocess as sp
import shutil
import tempfile

VERSION = "0.1.0"
EPOCH = "1700000000"
os.environ.update(SOURCE_DATE_EPOCH=EPOCH, TZ="UTC", LC_ALL="C")
AGENT = {
    "usr/bin/nps-agent": "bin/nps-agent",
    "usr/bin/npsctl": "bin/npsctl",
    "usr/lib/systemd/system/nps-agent.service": "packaging/nps-agent.service",
    "usr/share/nps/nps-plesk.conf": "packaging/nps-plesk.conf",
    "etc/nps/agent.json": "packaging/agent.json",
}
UPDATER = {"usr/bin/nps-update": "bin/nps-update",
           "usr/lib/sysusers.d/nps-update.conf": "packaging/update/nps-update.conf",
           "usr/lib/tmpfiles.d/nps-update-tmpfiles.conf": "packaging/update/nps-update-tmpfiles.conf"}
for unit in ("nps-fetch@.service", "nps-update@.service", "nps-update@.timer"):
    UPDATER["usr/lib/systemd/system/"+unit] = "packaging/update/"+unit
HUB = {"usr/bin/nps-hub": "bin/nps-hub",
       "usr/lib/systemd/system/nps-hub.service": "packaging/nps-hub.service",
       "usr/lib/sysusers.d/nps-hub.conf": "packaging/nps-hub.conf"}
for component, manifest in (("nps-agent", AGENT), ("nps-update", UPDATER), ("nps-hub", HUB)):
    for notice in ("LICENSE", "THIRD_PARTY_NOTICES.txt"):
        manifest[f"usr/share/doc/{component}/{notice}"] = notice
RELOAD = """
if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
"""
ACCOUNTS = {
    "nps-agent": (("nps", "/var/lib/nps"),),
    "nps-hub": (("nps-hub", "/var/lib/nps-hub"), ("nps-ai", "/var/lib/nps-ai")),
    "nps-update": (("nps-fetch", "/var/cache/nps-update"),),
}
# The script uses fixed package constants. Do not silently give an existing
# login account, unrelated group or redirected data directory access to NPS.
PREFLIGHT = """
refuse_nps_account() {
    echo "NPS: incompatible service identity or unsafe directory. Review before installing." >&2
    exit 1
}
check_nps_account() {
    identity=$1
    home=$2
    test ! -L "$home" || refuse_nps_account
    if account=$(getent passwd "$identity"); then
        group=$(getent group "$identity") || refuse_nps_account
        uid=$(id -u "$identity") || refuse_nps_account
        gid=$(id -g "$identity") || refuse_nps_account
        test "$uid" -gt 0 && test "$uid" -lt 1000 || refuse_nps_account
        test "$gid" -gt 0 && test "$gid" -lt 1000 || refuse_nps_account
        test "$(getent passwd "$uid")" = "$account" || refuse_nps_account
        test "$(getent group "$gid")" = "$group" || refuse_nps_account
        test "$(id -G "$identity")" = "$gid" || refuse_nps_account
        case "$group" in "$identity":*:"$gid":) ;; *) refuse_nps_account ;; esac
        case "$account" in
            "$identity":*:"$uid":"$gid":*:"$home":/usr/sbin/nologin|"$identity":*:"$uid":"$gid":*:"$home":/sbin/nologin) ;;
            *) refuse_nps_account ;;
        esac
        if test -e "$home"; then
            test -d "$home" && test "$(stat -c '%u' "$home")" = "$uid" || refuse_nps_account
        fi
    else
        test "$?" -eq 2 || refuse_nps_account
        test ! -e "$home" || refuse_nps_account
        if getent group "$identity" >/dev/null; then
            refuse_nps_account
        else
            test "$?" -eq 2 || refuse_nps_account
        fi
    fi
}
"""

def preflight(name):
    checks = "".join(f"check_nps_account {user} {home}\n" for user, home in ACCOUNTS[name])
    if name == "nps-agent":
        checks += "test ! -L /etc/nps && test ! -L /etc/nps/agent.json || refuse_nps_account\n"
    return PREFLIGHT + checks

AGENT_POST = """
getent group nps >/dev/null || groupadd --system nps
getent passwd nps >/dev/null || useradd --system --gid nps --home-dir /var/lib/nps --shell /usr/sbin/nologin --no-create-home nps
test "$(id -u nps)" != 0
install -d -o nps -g nps -m 0700 /var/lib/nps
install -d -o root -g nps -m 0750 /etc/nps
chown root:nps /etc/nps/agent.json
chmod 0640 /etc/nps/agent.json
""" + RELOAD
UPDATER_POST = """
systemd-sysusers nps-update.conf
systemd-tmpfiles --create nps-update-tmpfiles.conf
""" + RELOAD
STOP = """
if [ -d /run/systemd/system ]; then systemctl disable --now nps-agent.service || :; fi
"""
STOP_UPDATE = """
if [ -d /run/systemd/system ]; then
    systemctl disable --now nps-update@plesk.timer nps-update@rules.timer || :
fi
"""
def prepare(dest, files):
    for name, src in files.items():
        path = dest/name
        path.parent.mkdir(parents=True,exist_ok=True)
        if Path(src).is_symlink() or not Path(src).is_file():
            raise ValueError(src)
        shutil.copyfile(src,path)
        path.chmod(0o755 if name.startswith('usr/bin/') else 0o640 if name.startswith('etc/') else 0o644)
        os.utime(path, (int(EPOCH),)*2)

def run(*a):
    sp.run(a,check=True)

def debian_copyright(license_text, notices):
    return (b"Copyright 2026 NPS contributors\nLicense: Apache-2.0\n"
            b"Third-party software: see the notices below.\n\n"
            + license_text + b"\n" + notices)

def build(name, files, post, stop, release, dist):
    with tempfile.TemporaryDirectory() as work:
        top = Path(work)
        root = top/'stage'
        prepare(root, files)
        if release == 0 and name == "nps-agent":
            # Make the old default file differ so both package managers exercise
            # their handling of locally modified configuration on upgrade.
            config=root/'etc/nps/agent.json'
            old=json.loads(config.read_text())
            old.pop("reviewed_policy",None)
            old.pop("fleet_aliases",None)
            config.write_text(json.dumps(old,separators=(',',':'))+'\n')
            os.utime(config,(int(EPOCH),)*2)
        requires = "systemd, shadow-utils" if name=="nps-agent" else "systemd" if post else ""
        pre = "%pre\nset -e\n" + preflight(name).replace("%", "%%")
        if name == "nps-agent":
            pre += "getent group nps >/dev/null || groupadd --system nps\n"
        filelist = "\n".join(("%config(noreplace) %attr(0640,root,nps) " if f.startswith('etc/') else '')+'/'+f for f in files)
        spec = top/'package.spec'
        spec.write_text(f"""Name: {name}
Version: {VERSION}
Release: {release}
Summary: NPS local security monitoring component
License: Apache-2.0
BuildArch: x86_64
AutoReqProv: no
{('Requires: '+requires) if requires else ''}
%description
NPS laboratory build. Unsigned. See the included Apache-2.0 license and third-party notices.
%install
mkdir -p %{{buildroot}}
cp -a {root}/. %{{buildroot}}/
%files
%defattr(-,root,root,-)
{filelist}
{pre}
%post
set -e
{post or ':'}
%preun
if [ "$1" = 0 ]; then
{stop or ':'}
fi
%postun
{RELOAD if post else ':'}
""")
        run("rpmbuild","--quiet","-bb","--define",f"_topdir {top}","--define","_buildhost builder.invalid",
            "--define","use_source_date_epoch_as_buildtime 1","--define","clamp_mtime_to_source_date_epoch 1",
            "--define","_binary_payload w2.xzdio","--define","_build_id_links none","--define","__os_install_post %{nil}",str(spec))
        rpm = next((top/'RPMS/x86_64').glob('*.rpm'))
        run("rpm","-K","--nosignature",str(rpm))
        shutil.copyfile(rpm,dist/rpm.name)
        ctrl=root/'DEBIAN'
        doc=root/'usr/share/doc'/name
        # Minimal images can exclude every doc file except copyright. Put the
        # complete notices there, even when the administrator filters docs.
        copyright_path = doc / 'copyright'
        copyright_path.write_bytes(debian_copyright((doc/'LICENSE').read_bytes(),
                                                   (doc/'THIRD_PARTY_NOTICES.txt').read_bytes()))
        copyright_path.chmod(0o644)
        (doc/'LICENSE').unlink()
        (doc/'THIRD_PARTY_NOTICES.txt').unlink()
        ctrl.mkdir()
        deps = 'systemd, passwd' if name=='nps-agent' else 'systemd' if post else ''
        (ctrl/'control').write_text(f"""Package: {name}
Version: {VERSION}-{release}
Architecture: amd64
Maintainer: NPS local builds <build@example.invalid>
Section: admin
Priority: optional
{('Depends: '+deps+chr(10)) if deps else ''}Description: NPS security monitoring component (unsigned test)
""")
        if name=="nps-agent":
            (ctrl/'conffiles').write_text('/etc/nps/agent.json\n')
        if post:
            for file,body in [('preinst',preflight(name)),('postinst',post),('prerm','if [ "$1" = remove ]; then\n'+stop+'\nfi\n'),('postrm',RELOAD)]:
                (ctrl/file).write_text('#!/bin/sh\nset -e\n'+body)
                (ctrl/file).chmod(0o755)
        deb=dist/f"{name}_{VERSION}-{release}_amd64.deb"
        run("dpkg-deb","--root-owner-group","-Zxz","-z2","--build",str(root),str(deb))
        run("dpkg-deb","-f",str(deb),"Package","Version","Architecture")

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument('--previous',action='store_true',help='create a synthetic older release for packaging tests')
    args=p.parse_args()
    dist=Path('build/previous' if args.previous else 'dist')
    dist.mkdir(exist_ok=True,parents=True)
    for name, files, post, stop in [('nps-agent',AGENT,AGENT_POST,STOP),('nps-update',UPDATER,UPDATER_POST,STOP_UPDATE),('nps-hub',HUB,'systemd-sysusers nps-hub.conf\n'+RELOAD,STOP.replace('nps-agent','nps-hub'))]:
        build(name,files,post,stop,0 if args.previous else 1,dist)
