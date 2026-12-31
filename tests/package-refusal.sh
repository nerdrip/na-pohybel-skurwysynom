#!/bin/sh
# Only run in the short-lived, networkless container created by tests/matrix.py.
set -eu
test -f /.dockerenv && test ! -d /run/systemd/system
test ! -e /usr/bin/nps-agent && test ! -e /etc/nps && test ! -e /var/lib/nps
. /etc/os-release
useradd --no-create-home --shell /bin/sh nps
original=$(getent passwd nps)
if command -v rpm >/dev/null; then
    if rpm -U /packages/nps-agent-*.rpm >/tmp/result 2>&1; then exit 1; fi
else
    if dpkg -i /packages/nps-agent_*.deb >/tmp/result 2>&1; then exit 1; fi
fi
grep -q 'NPS: incompatible service identity' /tmp/result
test ! -e /usr/bin/nps-agent && test ! -e /etc/nps && test ! -e /var/lib/nps
test "$original" = "$(getent passwd nps)"
echo "PASS $ID $VERSION_ID rejected an existing login account before unpacking"
