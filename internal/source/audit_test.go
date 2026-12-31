//go:build linux

package source

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const auditState = "/run/audit/auditd.state"
const auditPID = "/run/audit/auditd.pid"
const auditCustomLog = "/var/log/TRAP/security/current.log"
const auditEpoch int64 = 1700000000

const auditStateFixture = `space left on partition = yes
Logging partition free space = 333333 MiB
space_left setting = 4096 MiB
admin_space_left setting = 256 MiB
logging suspended = yes
file system space action performed = yes
admin space action performed = no
disk error detected = no
current plugin queue depth = 1
plugin queue size = 800
plugin queue overflow detected = yes
plugin queueing suspended = no
lost = 0
dispatcher pid = 121
`
const auditConfFixture = `log_file = ` + auditCustomLog + `
write_logs = YES
space_left = 5%
admin_space_left = 256
space_left_action = SYSLOG
admin_space_left_action = suspend
disk_full_action = halt
disk_error_action = EXEC /TRAP
`

func auditFixture(t *testing.T) (*Root, func(string, string, int64)) {
	t.Helper()
	dir := t.TempDir()
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	put := func(name, text string, delta int64) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		stamp := time.Unix(auditEpoch+delta, 0)
		if err := os.Chtimes(p, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	put(auditPID, "42\n", -500)
	put("/proc/42/stat", "42 (auditd) S "+strings.Repeat("0 ", 18)+"152 0", 0)
	put("/proc/42/comm", "auditd\n", 0)
	put("/proc/uptime", "1000.27 0", 0)
	put(auditState, auditStateFixture, -10)
	put(auditConfigPath, auditConfFixture, -300)
	put(auditCustomLog, "TRAP", -20)
	return r, put
}

func TestAuditHealthDetails(t *testing.T) {
	r, put := auditFixture(t)
	now := time.Unix(auditEpoch, 0)
	report, err := r.audit(now)
	if err != nil || !report.Fresh || !report.Suspended || report.Confirmed || strings.Contains(report.Detail, "TRAP") {
		t.Fatal(report, err)
	}
	for _, part := range []string{"suspended=true age=10s write_logs=yes", ":1699999980", "cfg=5%/256MiB set=4096/256MiB free=333333MiB", "flags=YYNN act=syslog/suspend/halt/exec q=1/800:YN"} {
		if !strings.Contains(report.Detail, part) {
			t.Fatal(report.Detail, part)
		}
	}
	c := Collector{Root: r, Host: "node.example", Boot: "a"}
	cur := Cursor{Sources: map[string]Health{}}
	p := sample{&c, &cur, now.Unix(), nil}
	p.diagnostics(now)
	if len(p.events) != 1 || p.events[0].Kind != "audit.state" || cur.AuditGap != auditEpoch-10 {
		t.Fatal(p.events, cur.AuditGap)
	}
	healthy := strings.Replace(auditStateFixture, "suspended = yes", "suspended = no", 1)
	put(auditState, healthy, -5)
	put(auditCustomLog+".1", "recent rotated", -2)
	for _, test := range []struct {
		data    string
		seconds int64
	}{{"old", -6}, {"", -1}, {"future", 1}} {
		put(auditCustomLog, test.data, test.seconds)
		p.diagnostics(now)
		if cur.AuditGap == 0 {
			t.Fatal("unconfirmed restore", test)
		}
	}
	put(auditCustomLog, "new", -2)
	for _, flag := range []string{"disk error detected", "plugin queueing suspended", "space left on partition"} {
		v, w := "no", "yes"
		if flag == "space left on partition" {
			v, w = w, v
		}
		put(auditState, strings.Replace(healthy, flag+" = "+v, flag+" = "+w, 1), -5)
		p.diagnostics(now)
		if cur.AuditGap == 0 {
			t.Fatal("health fault", flag)
		}
	}
	put(auditState, healthy, -5)
	put(auditConfigPath, strings.Replace(auditConfFixture, "YES", "no", 1), -20)
	p.diagnostics(now)
	if cur.AuditGap == 0 {
		t.Fatal("write_logs disabled")
	}
	put(auditConfigPath, auditConfFixture, -20)
	p.diagnostics(now)
	if cur.AuditGap != 0 || !strings.Contains(cur.Sources["auditd"].Detail, "recovered gap=1699999990..1699999995") {
		t.Fatal(cur.Sources)
	}
}

type auditDenial struct {
	*Root
	name string
}

func (d auditDenial) Read(name string, max int64) ([]byte, os.FileInfo, error) {
	if name == d.name {
		return nil, nil, os.ErrPermission
	}
	return d.Root.Read(name, max)
}
func (d auditDenial) File(name string) (*os.File, error) {
	if name == d.name {
		return nil, os.ErrPermission
	}
	return d.Root.File(name)
}

func TestAuditACLAndUnits(t *testing.T) {
	r, put := auditFixture(t)
	now := time.Unix(auditEpoch, 0)
	put("/run/auditd.state", auditStateFixture, -10)
	put("/run/auditd.pid", "42", -10)
	for _, name := range []string{auditState, auditPID, "/proc/42/stat", "/proc/42/comm", "/proc/uptime"} {
		if s, err := inspectAudit(auditDenial{r, name}, now); !os.IsPermission(err) || s.Fresh || s.Confirmed {
			t.Fatal(name, s, err)
		}
	}
	for _, name := range []string{auditConfigPath, auditCustomLog} {
		if s, err := inspectAudit(auditDenial{r, name}, now); err != nil || !s.Fresh || !s.Suspended || s.Confirmed || !strings.Contains(s.Detail, "denied") {
			t.Fatal(name, s, err)
		}
	}
	put(auditState, `logging suspended = yes
Logging partition free space 555 MB
space_left setting 97 MB
admin_space_left setting 23 MB
file system space warning sent = yes
admin space warning sent = no
`, -60)
	if s, err := r.audit(now); err != nil || !s.Fresh || !strings.Contains(s.Detail, "set=97/23MiB free=555MiB flags=?YN?") {
		t.Fatal(s, err)
	}
	if s, err := r.audit(now.Add(time.Second)); err != nil || s.Fresh {
		t.Fatal(s, err)
	}
	for _, value := range []string{"0%", "100%", "-1", "1.5%", "NaN", "8GiB", strings.Repeat("5", 500)} {
		if auditThreshold(value) != "?" {
			t.Fatal(value)
		}
	}
}

func TestAuditLegacyLocation(t *testing.T) {
	r, put := fixtures(t)
	put("/run/auditd.state", auditStateFixture)
	put("/run/auditd.pid", "42")
	for _, name := range []string{"pid", "state"} {
		if _, _, err := auditRuntime(r, name, 65536); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAuditInstanceAndLimits(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		delta       int64
	}{
		{auditPID, "0", 0}, {auditPID, "4294967296", 0}, {"/proc/42/comm", "other", 0},
		{"/proc/42/stat", "41 (auditd) S " + strings.Repeat("0 ", 18) + "100 0", 0},
		{"/proc/42/stat", "42 (auditd) Z " + strings.Repeat("0 ", 18) + "100 0", 0},
		{"/proc/42/stat", "42 (auditd) S " + strings.Repeat("0 ", 18) + "99900 0", 0},
		{"/proc/uptime", "NaN 0", 0}, {auditState, auditStateFixture, 1},
		{auditState, auditStateFixture + "logging suspended = no", -1},
		{auditState, auditStateFixture + strings.Repeat("x", 65536), -1},
		{auditState, "logging suspended = perhaps", -1},
	} {
		r, put := auditFixture(t)
		put(tc.name, tc.value, tc.delta)
		if s, err := r.audit(time.Unix(auditEpoch, 0)); err == nil && (s.Fresh || s.Confirmed) {
			t.Fatal(tc.name, s)
		}
	}
	r, put := auditFixture(t)
	put(auditState, "logging suspended = no\n", -5)
	put(auditCustomLog, "new", -1)
	for _, cfg := range []string{
		"write_logs = yes\nlog_file = /etc/TRAP", "write_logs = yes\nlog_file = /var/log/../etc/TRAP",
		auditConfFixture + "write_logs = yes", auditConfFixture + strings.Repeat("x", 65536),
	} {
		put(auditConfigPath, cfg, -6)
		if s, err := r.audit(time.Unix(auditEpoch, 0)); err != nil || s.Confirmed || strings.Contains(s.Detail, "TRAP") {
			t.Fatal(s, err)
		}
	}
	put(auditConfigPath, strings.NewReplacer("5%", "99999999", "256", "99999999", "SYSLOG", "suspend", "halt", "suspend", "EXEC", "suspend").Replace(auditConfFixture), -10)
	put(auditState, strings.NewReplacer("4096", "99999999", "256", "99999999", "333333", "99999999", "= 1\n", "= 99999999\n", "= 800", "= 99999999").Replace(auditStateFixture), -1)
	s, err := r.audit(time.Unix(auditEpoch, 0))
	if err != nil || len(s.Detail) > 208 || strings.Contains(s.Detail, "TRAP") {
		t.Fatal(s, err, len(s.Detail))
	}
}

type auditSwitch struct {
	*Root
	next func(string) (*os.File, error)
}

func (s auditSwitch) File(name string) (*os.File, error) {
	return s.next(name)
}

func TestAuditLogAndInstanceChangeDuringSample(t *testing.T) {
	r, put := auditFixture(t)
	now := time.Unix(auditEpoch, 0)
	put(auditState, "logging suspended = no\n", -5)
	put(auditCustomLog, "current", -2)
	put(auditCustomLog+".1", "rotated", -1)
	count := 0
	swap := auditSwitch{r, func(name string) (*os.File, error) {
		count++
		if count == 2 {
			return r.File(name + ".1")
		}
		return r.File(name)
	}}
	if s, err := inspectAudit(swap, now); err != nil || s.Confirmed || !strings.Contains(s.Detail, ":changed") {
		t.Fatal(s, err)
	}
	restart := auditSwitch{r, func(name string) (*os.File, error) {
		put("/proc/42/stat", "42 (auditd) S "+strings.Repeat("0 ", 18)+"200 0", 0)
		return r.File(name)
	}}
	if s, err := inspectAudit(restart, now); err == nil || s.Fresh || s.Confirmed {
		t.Fatal(s, err)
	}
}

func FuzzAuditReport(f *testing.F) {
	f.Add(auditStateFixture)
	f.Add("logging suspended = no\n")
	f.Add("logging suspended = yes\nlogging suspended = no\n")
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 65536 {
			return
		}
		a, err := parseAuditReport([]byte(raw))
		if err != nil {
			return
		}
		if a.suspended != "Y" && a.suspended != "N" {
			t.Fatal("missing explicit state")
		}
		for _, n := range []string{a.low, a.critical, a.free, a.depth, a.size} {
			if n != "?" && (numeric(n) < 0 || len(n) > 8) {
				t.Fatal("unbounded metadata")
			}
		}
	})
}
