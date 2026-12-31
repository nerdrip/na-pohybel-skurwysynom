#!/bin/sh
# For disposable offline containers only. No live sensors or service startup.
set -eu
test -f /.dockerenv
test ! -d /run/systemd/system
. /etc/os-release
echo "$ID $VERSION_ID"
install_build() {
  if command -v rpm >/dev/null; then
    rpm -Uvh "$1"/*.rpm
  else
    dpkg --force-confold -i "$1"/*.deb
  fi
}
install_build /previous
test -x /usr/bin/npsctl
test "$(stat -c '%U:%G:%a' /etc/nps/agent.json)" = root:nps:640
test "$(stat -c '%U:%G:%a' /var/lib/nps)" = nps:nps:700
runuser -u nps -- nps-agent demo /var/lib/nps/scenario
runuser -u nps -- npsctl incidents list --state /var/lib/nps/scenario | grep -q CORR-01
test -x /usr/bin/nps-update && test -x /usr/bin/nps-hub
printf '\n' >> /etc/nps/agent.json
before=$(sha256sum /etc/nps/agent.json)
install_build /packages
test "$before" = "$(sha256sum /etc/nps/agent.json)"
for component in nps-agent nps-hub nps-update; do
  docs="/usr/share/doc/$component"
  if command -v rpm >/dev/null; then
    grep -q 'Apache License' "$docs/LICENSE"
    grep -q 'NPS third-party notices' "$docs/THIRD_PARTY_NOTICES.txt"
  else
    grep -q 'License: Apache-2.0' "$docs/copyright"
    grep -q 'END OF TERMS AND CONDITIONS' "$docs/copyright"
    grep -q 'NPS third-party notices' "$docs/copyright"
    grep -q 'Go standard library' "$docs/copyright"
  fi
done
runuser -u nps -- npsctl incidents list --state /var/lib/nps/scenario | grep -q acknowledged
if [ -x /capture ]; then sh /sensor.sh; else exit 1; fi
if command -v rpm >/dev/null; then
  rpm -e nps-agent nps-update nps-hub
else
  dpkg --remove nps-agent nps-update nps-hub
fi
test -s /var/lib/nps/scenario/nps.db
test ! -e /usr/bin/nps-agent
echo "PASS $ID $VERSION_ID offline install, synthetic upgrade, uninstall, evidence retained"
