package source

import (
	"encoding/json"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func cpuStat(pid, ticks, start int64) string {
	return fmt.Sprintf("%d (sensitive) TRAP) S %s%d 0 %s%d 0", pid, strings.Repeat("0 ", 10), ticks, strings.Repeat("0 ", 6), start)
}

func TestCPUWindow(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit float64
		delta int64
		alert bool
	}{
		{"two cores", 0, 6000, false}, {"over two", 0, 6001, true},
		{"80 percent", 0.5, 1200, false}, {"quota exceeded", 0.5, 1201, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rec CPURecord
			for n := int64(0); n <= 10; n++ {
				_, high := rec.observe("same", n*3000, n*tc.delta, tc.limit)
				if high != (n == 10 && tc.alert) {
					t.Fatalf("step %d high=%t", n, high)
				}
			}
			rec.Alerted = true
			if _, high := rec.observe("same", 33000, 11*tc.delta, tc.limit); high {
				t.Fatal("duplicate")
			}
			_, _ = rec.observe("other", 36000, 12*tc.delta, tc.limit)
			if len(rec.Samples) != 1 || rec.Alerted {
				t.Fatal("identity reuse")
			}
			rec.observe("other", 43000, 13*tc.delta, tc.limit)
			if len(rec.Samples) != 1 {
				t.Fatal("gap not reset")
			}
			rec.observe("other", 46000, 1, tc.limit)
			if len(rec.Samples) != 1 {
				t.Fatal("counter not reset")
			}
			rec.observe("other", 44000, 2, tc.limit)
			if len(rec.Samples) != 1 {
				t.Fatal("clock not reset")
			}
		})
	}
}

func TestCPUWithCgroupAndContainer(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy=%t", legacy), func(t *testing.T) {
			dir := t.TempDir()
			write := func(path, body string) {
				t.Helper()
				path = filepath.Join(dir, path)
				if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(path, []byte(body), 0600); e != nil {
					t.Fatal(e)
				}
			}
			root, e := Open(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			base := "/sys/fs/cgroup"
			if legacy {
				base += "/cpu,cpuacct"
				write("/proc/42/cgroup", "1:cpu,cpuacct:/TRAP/a\n")
				write(base+"/TRAP/cpu.cfs_quota_us", "50000\n")
				write(base+"/TRAP/cpu.cfs_period_us", "100000\n")
				write(base+"/TRAP/a/cpu.cfs_quota_us", "-1\n")
				write(base+"/TRAP/a/cpu.cfs_period_us", "100000\n")
			} else {
				write("/proc/42/cgroup", "0::/TRAP/a\n")
				write(base+"/TRAP/cpu.max", "50000 100000\n")
				write(base+"/TRAP/a/cpu.max", "max 100000\n")
			}
			if e = os.Mkdir(filepath.Join(dir, "proc/42/ns"), 0700); e != nil {
				t.Fatal(e)
			}
			if e = os.Symlink("net:[901]", filepath.Join(dir, "proc/42/ns/net")); e != nil {
				t.Fatal(e)
			}
			if e = os.Symlink("TRAP", filepath.Join(dir, "proc/42/exe")); e != nil {
				t.Fatal(e)
			}
			var st unix.Stat_t
			if e = unix.Stat(filepath.Join(dir, base, "TRAP/a"), &st); e != nil {
				t.Fatal(e)
			}
			aliases := map[string]string{fmt.Sprintf("%d:901", st.Ino): "app-1"}
			c := Collector{Root: root, Host: "node-a.example", Boot: "a", Settings: Settings{ContainerAliases: aliases}}
			cursor := Cursor{Sources: map[string]Health{}}
			p := sample{&c, &cursor, 1700000000, nil}
			for n := int64(0); n <= 11; n++ {
				write("/proc/uptime", fmt.Sprintf("%d.00 0.00", 1000+n*30))
				write("/proc/42/stat", cpuStat(42, n*1300, 123))
				p.now += 30
				p.cpu()
				if n == 5 {
					raw, e := json.Marshal(cursor)
					if e != nil || strings.Contains(string(raw), "TRAP") {
						t.Fatal("sensitive cursor")
					}
					p.c = &Cursor{}
					if e = json.Unmarshal(raw, p.c); e != nil {
						t.Fatal(e)
					}
				}
			}
			if len(p.events) != 1 || p.events[0].Kind != "cpu.high" || p.events[0].PID != 42 || p.events[0].Start != 123 || !strings.Contains(p.events[0].Detail, "container=app-1") || !strings.Contains(p.events[0].Detail, "quota=0.500") {
				t.Fatal(p.events, p.c.Sources)
			}
			raw, e := json.Marshal(p.events)
			if e != nil || strings.Contains(string(raw), "TRAP") {
				t.Fatal("sensitive event")
			}
			// New start time cannot inherit responsibility on a reused PID.
			write("/proc/42/stat", cpuStat(42, 500000, 124))
			write("/proc/uptime", "1360.00 0.00")
			p.cpu()
			if len(p.c.CPU["42"].Samples) != 1 || len(p.events) != 1 {
				t.Fatal("pid reuse")
			}
			write("/proc/42/cgroup", "0::/../../TRAP")
			write("/proc/uptime", "1390.00 0.00")
			p.cpu()
			if p.c.Sources["cpu"].Status != "partial" || len(p.c.CPU["42"].Samples) != 1 {
				t.Fatal("untrusted group")
			}
		})
	}
}

func TestCPUCostBoundAndSourceLoss(t *testing.T) {
	r, put := fixtures(t)
	c := Collector{Root: r, Host: "node-a.example", Boot: "a"}
	cur := Cursor{Sources: map[string]Health{}}
	p := sample{&c, &cur, 1700000000, nil}
	put("/proc/uptime", "10.00 0.00")
	for n := int64(1); n <= maxPIDs+5; n++ {
		put(fmt.Sprintf("/proc/%d/stat", n), cpuStat(n, 100, 2))
	}
	p.cpu()
	if len(cur.CPU) != maxPIDs || cur.Sources["cpu"].Status != "partial" {
		t.Fatal(len(cur.CPU), cur.Sources)
	}
	put("/proc/uptime", "not a clock")
	p.cpu()
	if cur.CPU != nil || cur.Sources["cpu"].Status != "error" || len(p.events) != 1 || p.events[0].Kind != "source.gap" {
		t.Fatal("source loss")
	}
}

func TestEBPFContract(t *testing.T) {
	r, put := fixtures(t)
	c := Collector{Root: r, Host: "node-a.example", Boot: "a", Settings: Settings{EBPF: true, ContainerAliases: map[string]string{"7001:9001": "app-1", "1:2": "<TRAP>"}}}
	cur := Cursor{Sources: map[string]Health{}, Files: map[string]*fileCursor{}}
	p := sample{&c, &cur, 1700000010, nil}
	put("/var/lib/nps-input/ebpf.jsonl", `{"v":1,"at":1700000000,"pid":42,"start_ticks":101,"dst":"192.0.2.1","port":22,"cgroup":7001,"netns":9001,"lost":0}
{"v":1,"at":1700000003,"lost":7}
`)
	p.exports()
	if len(p.events) != 2 || p.events[0].Kind != "net.connect" || !strings.Contains(p.events[0].Detail, "container=app-1") || cur.Sources["ebpf"].Dropped != 7 || cur.Sources["ebpf"].Status != "gap" {
		t.Fatal(p.events, cur.Sources)
	}
	if !strings.Contains(p.scope(1, 2), "unknown") {
		t.Fatal("unsafe alias")
	}
	p.exports()
	if len(p.events) != 2 {
		t.Fatal("replayed records")
	}
}
