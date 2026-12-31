#!/bin/sh
# Disposable, networkless container. No real log sources or service manager.
set -eu
test -f /.dockerenv && test ! -e /dev/log && test ! -e /run/systemd/system
test ! -e /var/lib/nps/nps.db
install -d -o nps -g nps -m 0711 /run/nps
install -d -m 0755 /etc/ssh /etc/systemd/system
test ! -e /var/log/secure && test ! -e /etc/ssh/sshd_config
printf 'fixture-a\n' >/etc/ssh/sshd_config
# Use a synthetic event time relative to the isolated collector sample.
printf '%s node-a.example sshd[84]: Accepted password for root from 192.0.2.9 port 43322 ssh2\n' "$(date -u +%FT%TZ)" > /var/log/secure
chmod 0644 /var/log/secure
sed -i 's/"auto"/"secure"/' /etc/nps/agent.json
/capture >/tmp/accepted &
sink=$!
runuser -u nps -- nps-agent serve &
agent=$!
wait_for() {
    i=0
    until grep -q "$1" "$2" 2>/dev/null; do
        i=$((i+1))
        if [ "$i" -gt 40 ]; then echo "timeout $1" >&2; exit 1; fi
        sleep 1
    done
}
wait_for AUTH-01 /tmp/accepted
id=$(runuser -u nps -- npsctl incidents list | awk '/AUTH-01/{print $1; exit}')
test -n "$id"
runuser -u nps -- npsctl incidents ack "$id" >/dev/null
printf 'fixture-b\n' > /etc/ssh/sshd_config
printf '# no executable\n' > /etc/systemd/system/nps-fixture.service
wait_for CORR-01 /tmp/accepted
wait_for CORR-01 /run/nps/plesk/summary.json
runuser -u nps -- npsctl incidents show "$id" | grep -q 'CORR-01 critical acknowledged'
test "$(stat -c '%U:%a' /run/nps/plesk/summary.json)" = nps:640
wait "$sink"
kill -TERM "$agent"
wait "$agent" || :
echo 'PASS unprivileged agent, synthetic SSH + FIM + systemd change, two syslog messages, CLI ack and projection'
