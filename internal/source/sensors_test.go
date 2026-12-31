package source

import (
	"encoding/json"
	"fmt"
	"nps/internal/normalize"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func fixtures(t *testing.T) (*Root, func(string, string)) {
	t.Helper()
	dir := t.TempDir()
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r, func(name, text string) {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
}
func TestLogin(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 10, 0, time.UTC)
	message := "Accepted password for root from 192.0.2.9 port 43322 ssh2"
	e, ok := SyslogSSH("Dec 31 23:59:58 node-a.example sshd[84]: "+message, strings.Repeat("a", 32), "node-a.example", now)
	if !ok || e.At != now.Unix()-12 || e.Method != "password" || e.Approved {
		t.Fatal(e)
	}
	j := journalLine{Cursor: "a", Micros: fmt.Sprint(e.At * 1000000), Boot: e.Boot, PID: "84", Comm: "sshd", Unit: "sshd.service", Message: message}
	copy, ok := journalEvent(j, e.Host, now.Unix())
	if !ok || copy.ID != e.ID {
		t.Fatal(copy)
	}
	j.Unit = "other.service"
	if _, ok = journalEvent(j, e.Host, now.Unix()); ok {
		t.Fatal("spoofed unit")
	}
	if strings.Contains(e.Detail, e.Src) {
		t.Fatal("redaction")
	}
	e, ok = SyslogSSH("2030-01-01T02:00:01+02:00 node-a.example sshd-session[21]: Accepted publickey for root from 2001:db8::1 port 5000 ssh2: ED25519 SHA256:TRAP", "boot", "node-a.example", now)
	if !ok || e.At != now.Unix()-9 || e.Method != "publickey" || strings.Contains(e.Detail, "TRAP") {
		t.Fatal(e)
	}
	e, ok = SSH("pam_unix(sshd:auth): authentication failure; logname= uid=0 rhost=192.0.2.1  user=root", "2", "a", "node-a.example", "sshd", now.Unix())
	if !ok || e.Kind != "auth.failure" {
		t.Fatal(e)
	}
}
func TestSyslogDaylightSaving(t *testing.T) {
	zone, err := time.LoadLocation("Europe/Warsaw")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 10, 25, 4, 0, 0, 0, zone)
	parse := func(stamp string) (normalize.Event, bool) {
		return SyslogSSH(stamp+" node.example sshd[84]: Accepted password for root from 192.0.2.9 port 43322 ssh2", "boot", "node.example", now)
	}
	early, a := parse("2026-10-25T02:30:00+02:00")
	late, b := parse("2026-10-25T02:30:00+01:00")
	if !a || !b || late.At-early.At != 3600 || late.ID == early.ID {
		t.Fatal("two distinct UTC instants in the repeated hour")
	}
	if e, ok := parse("Oct 25 02:30:00"); !ok || !strings.Contains(e.Detail, "ambiguous-offset") {
		t.Fatal("missing offset ambiguity")
	}
	if _, ok := parse("Mar 29 02:30:00"); ok {
		t.Fatal("nonexistent civil time in the spring gap")
	}
	if e, ok := parse("Oct 01 02:30:00"); !ok || strings.Contains(e.Detail, "ambiguous-offset") {
		t.Fatal("ordinary zero-padded date")
	}
}

func TestSafeInventory(t *testing.T) {
	dir := t.TempDir()
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err = os.Mkdir(filepath.Join(dir, "safe"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "safe", "tool"), []byte("do not run"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink("safe", filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/alias", "/alias/tool", "/safe/../safe/tool", "relative", "/safe//tool"} {
		if r.Probe(p) != "unverified" {
			t.Fatal(p)
		}
		if _, _, err = r.Read(p, 128); err == nil {
			t.Fatal("followed", p)
		}
	}
	if r.Probe("/safe/tool") != "hint" || r.Probe("/none") != "not_observed" {
		t.Fatal("probe")
	}
	rows := r.Inventory()
	manual := 0
	for _, it := range rows {
		if it.Status == "manual" {
			manual++
		}
		if it.Adapter == "active" {
			t.Fatal(it)
		}
	}
	if len(rows) != 196 || manual != 40 {
		t.Fatal(len(rows), manual)
	}
}
func TestTailAndRotation(t *testing.T) {
	r, put := fixtures(t)
	var c fileCursor
	var seen []string
	get := func(b []byte) bool { seen = append(seen, string(b)); return true }
	put("/log", "a\npartial")
	if dropped, err := r.tail("/log", &c, get); err != nil || dropped != 0 || c.Offset != 2 {
		t.Fatal(dropped, c, err)
	}
	put("/log", "a\npartial\n")
	r.tail("/log", &c, get)
	put("/log", "new\n")
	dropped, err := r.tail("/log", &c, get)
	if dropped != 1 || err != nil || strings.Join(seen, ",") != "a,partial,new" {
		t.Fatal(dropped, seen, err)
	}
	put("/log", strings.Repeat("x", 70000)+"\nb\n")
	if lost, _ := r.tail("/log", &c, get); lost < 1 || seen[len(seen)-1] != "b" {
		t.Fatal(lost)
	}
}
func TestFIMAndHealth(t *testing.T) {
	r, put := fixtures(t)
	put("/usr/bin/ssh", "test")
	put("/etc/systemd/system/one.service", "demo")
	c := Collector{Root: r, Host: "node.example", Boot: "a", Settings: Settings{SSH: "secure"}}
	cur := Cursor{Sources: map[string]Health{}}
	p := sample{&c, &cur, 1700000000, nil}
	p.fim()
	if len(p.events) > 0 {
		t.Fatal("baseline")
	}
	put("/usr/bin/ssh", "new!")
	put("/etc/systemd/system/one.service", "test")
	p.fim()
	if len(p.events) != 2 || p.events[0].Image == p.events[0].Before {
		t.Fatal(p.events)
	}
	put("/run/auditd.pid", "42\n")
	put("/proc/42/comm", "auditd\n")
	put("/proc/42/stat", "42 (audit daemon) S "+strings.Repeat("0 ", 18)+"100 0")
	put("/proc/uptime", "10000.0 0")
	put("/run/audit/auditd.state", "logging suspended = yes\nlost = 0\n")
	put("/etc/audit/auditd.conf", "write_logs = yes\nlog_file = /var/log/audit/audit.log\n")
	_, st, _ := r.Read("/run/audit/auditd.state", 128)
	now := st.ModTime()
	p.now = now.Unix()
	a, err := r.audit(now)
	if err != nil || !a.Suspended || !a.Fresh || a.Confirmed {
		t.Fatal(a, err)
	}
	p.diagnostics(now)
	if cur.AuditGap == 0 {
		t.Fatal("missing gap")
	}
	if b, err := r.audit(now.Add(61 * time.Second)); err != nil || b.Fresh {
		t.Fatal(b, err)
	}
	put("/run/audit/auditd.state", "logging suspended = no\n")
	p.diagnostics(now)
	if cur.AuditGap == 0 {
		t.Fatal("free space alone")
	}
	cur.AuditGap = now.Unix() - 5
	put("/var/log/audit/audit.log", "fixture\n")
	p.diagnostics(now.Add(time.Second))
	if cur.AuditGap != 0 {
		t.Fatal("confirmed recovery", cur.Sources)
	}
}
func TestSockets(t *testing.T) {
	b := []byte(" 0: 0100007F:BEEF 090200C0:0016 02 0 0 0 0 0 42\n1: 00000000:0016 00000000:0000 0A 0 0 0 0 0 1\n2: 0100007F:0016 090200C0:BEEF 01 0 0 0 0 0 2\n")
	got := sockets(b)
	if len(got) != 2 || got[0].dst != "192.0.2.9" || !got[1].listen {
		t.Fatal(got)
	}
	ip, _, ok := endpoint("B80D0120000000000000000001000000:0016")
	if !ok || ip.String() != "2001:db8::1" {
		t.Fatal(ip)
	}
}
func TestAdapterMatrix(t *testing.T) {
	keys := map[string]string{}
	cases := map[string]string{
		"fail2ban": "NOTICE [sshd] Ban 192.0.2.9", "clamav": "/TRAP: Demo FOUND", "yara": "Demo /TRAP",
		"gitleaks": `[{"RuleID":"abc","Secret":"TRAP"}]`,
		"falco":    `{"rule":"test","priority":"Critical","output":"TRAP"}`,
		"wazuh":    `{"rule":{"id":"1","level":12},"id":"a","full_log":"TRAP"}`,
		"syft":     `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"TRAP"}]}`,
		"trivy":    `{"SchemaVersion":2,"Results":[{"Target":"TRAP"}]}`,
		"grype":    `{"matches":[{"test":"TRAP"}]}`,
		"suricata": `{"event_type":"alert","alert":{"signature_id":1},"payload":"TRAP"}`,
		"restic":   fmt.Sprintf(`{"message_type":"summary","snapshot_id":"%s"}`, normalize.Hash("snapshot")),
		"osquery":  `{"name":"nps_services","action":"added","columns":{"secret":"TRAP"}}`,
	}
	for id := range adapters {
		t.Run(id, func(t *testing.T) {
			raw := cases[id]
			if id == "docker" || id == "podman" {
				raw = fmt.Sprintf(`{"Type":"container","Action":"start","id":"%s","label":"TRAP"}`, normalize.Hash("ctr"))
			}
			if raw == "" {
				raw = `{"v":1,"id":"e","scope":"TRAP","result":"detected","count":1,"token":"TRAP"}`
			}
			f, err := ParseExport(id, []byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(f)
			if strings.Contains(string(b), "TRAP") {
				t.Fatal("unredacted")
			}
			other, err := ParseExport(id, []byte(raw))
			if err != nil || other.Key != f.Key {
				t.Fatal("dedup")
			}
			if _, err = ParseExport(id, []byte(`{"v":99}`)); err == nil {
				t.Fatal("version")
			}
			if _, err = ParseExport(id, []byte("broken")); err == nil {
				t.Fatal("bad record")
			}
			r, put := fixtures(t)
			c := Collector{Root: r, Host: "node.example", Boot: "a", Settings: Settings{Exports: []string{id}}}
			cur := Cursor{Sources: map[string]Health{}, Files: map[string]*fileCursor{}}
			p := sample{&c, &cur, 1700000000, nil}
			p.exports()
			if cur.Sources[id].Status != "missing" {
				t.Fatal("lost input")
			}
			put("/var/lib/nps-input/"+id+".jsonl", raw+"\n")
			p.exports()
			p.exports()
			if len(p.events) != 1 {
				t.Fatal("cursor", p.events)
			}
			// Only the two WAF records have the same trusted scope and transaction.
			for other, key := range keys {
				twin := id == "modsecurity" && other == "imunify360" || id == "imunify360" && other == "modsecurity"
				if (p.events[0].ID == key) != twin {
					t.Fatal("source conflict", id, other)
				}
			}
			keys[id] = p.events[0].ID
			serialized, err := json.Marshal(p.events)
			if err != nil || strings.Contains(string(serialized), "TRAP") {
				t.Fatal("unredacted event")
			}
			if err := unix.Unlinkat(r.fd, "var/lib/nps-input/"+id+".jsonl", 0); err != nil {
				t.Fatal(err)
			}
			p.now++
			p.exports()
			p.exports()
			if cur.Sources[id].Status != "missing" || len(p.events) != 2 || p.events[1].Kind != "source.gap" {
				t.Fatal("missing export must create exactly one gap after a successful read")
			}
		})
	}
}
func FuzzSSH(f *testing.F) {
	f.Add("Accepted password for root from 192.0.2.9 port 4567 ssh2")
	f.Fuzz(func(t *testing.T, s string) {
		SSH(s, "1", "b", "a.example", "sshd", 0)
		SyslogSSH(s, "b", "a.example", time.Unix(1, 0))
	})
}
func FuzzPath(f *testing.F) {
	f.Add("/alias")
	f.Add("/a/../b")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) < 255 {
			r, err := Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			if r.Probe(s) == "hint" {
				t.Fatal("unexpected object")
			}
		}
	})
}
