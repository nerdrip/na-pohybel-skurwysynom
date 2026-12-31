package source

import (
	"encoding/json"
	"fmt"
	"nps/internal/normalize"
	"nps/internal/policy"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Settings struct {
	SSH              string             `json:"ssh"`
	Exports          []string           `json:"exports"`
	Exceptions       []policy.Exception `json:"exceptions"`
	EBPF             bool               `json:"ebpf"`
	ContainerAliases map[string]string  `json:"container_aliases"`
	CPUKnown         []string           `json:"cpu_known"`
}
type Cursor struct {
	CPU        map[string]CPURecord
	Files      map[string]*fileCursor
	Journal    string
	Images     map[string]string
	Listen     map[string]bool
	Sources    map[string]Health
	AuditGap   int64
	AuditStamp int64
	Iteration  uint64
	Boot       string
}

func (c *Cursor) file(name string) *fileCursor {
	if c.Files[name] == nil {
		c.Files[name] = &fileCursor{}
	}
	return c.Files[name]
}

type Collector struct {
	Watcher  *Watcher
	Root     *Root
	Host     string
	Boot     string
	Settings Settings
	Journal  func(string, string, int64) (string, []normalize.Event, error)
}
type sample struct {
	*Collector
	c      *Cursor
	now    int64
	events []normalize.Event
}

func (p *sample) emit(id string, e normalize.Event) {
	if len(p.events) >= 8000 {
		h := p.c.Sources[id]
		h.ID = id
		h.Dropped++
		h.Status = "gap"
		p.c.Sources[id] = h
		return
	}
	if e.Host == "" {
		e.Host = p.Host
	}
	if e.Boot == "" {
		e.Boot = p.Boot
	}
	if e.Source == "" {
		e.Source = id
	}
	if e.At == 0 {
		e.At = p.now
	}
	if e.ID == "" {
		b, _ := json.Marshal(e)
		e.ID = normalize.Hash(string(b))
	}
	for _, x := range p.Settings.Exceptions {
		if x.Allows(e) {
			e.Approved = true
			break
		}
	}
	h := p.c.Sources[id]
	h.LastEvent = max(h.LastEvent, e.At)
	p.c.Sources[id] = h
	p.events = append(p.events, e)
}
func (p *sample) health(id, detail string, err error, lost int64, partial bool) {
	old := p.c.Sources[id]
	h := old
	h.ID = id
	h.Detail = detail
	switch {
	case os.IsNotExist(err):
		h.Status = "missing"
	case os.IsPermission(err):
		h.Status = "denied"
	case err != nil:
		h.Status = "error"
	default:
		h.Status = "ok"
		h.LastSuccess = p.now
		if partial {
			h.Status = "partial"
		}
	}
	if lost > 0 {
		h.Status = "gap"
		h.Dropped += lost
	}
	p.c.Sources[id] = h
	if lost > 0 || err != nil && old.LastSuccess != 0 && (old.Status == "ok" || old.Status == "partial" || old.Status == "stale") {
		p.emit(id, normalize.Event{Kind: "source.gap", Detail: fmt.Sprintf("source gap since=%d dropped=%d", old.LastSuccess, lost)})
	}
}
func (p *sample) ssh(now time.Time) {
	mode := p.Settings.SSH
	if mode == "journal" || mode == "auto" {
		cursor, es, err := p.Journal(p.c.Journal, p.Host, p.now)
		var lost int64
		if err == nil {
			p.c.Journal = cursor
			for _, e := range es {
				p.emit("journald", e)
			}
		} else if p.c.Journal != "" {
			p.c.Journal = ""
			lost = 1
		}
		p.health("journald", "SSH units and NPS updater; verify journal ACL", err, lost, false)
		if err == nil || mode == "journal" {
			delete(p.c.Sources, "sshd")
			return
		}
	}
	for _, name := range []string{"secure", "auth.log"} {
		if mode != "auto" && mode != name {
			continue
		}
		dropped, err := p.Root.tail("/var/log/"+name, p.c.file(name), func(b []byte) bool {
			e, ok := SyslogSSH(string(b), p.Boot, p.Host, now)
			if ok {
				p.emit("sshd", e)
			}
			return ok || !bytesLogin(b)
		})
		if mode == "auto" && name == "secure" && err != nil {
			continue
		}
		p.health("sshd", "SSH /var/log/"+name+"; check group or read ACL", err, dropped, false)
		return
	}
}
func bytesLogin(b []byte) bool {
	s := string(b)
	return strings.Contains(s, "sshd") && (strings.Contains(s, "Accepted ") || strings.Contains(s, "Failed "))
}

var protected = []string{"/usr/bin/ssh", "/usr/sbin/sshd", "/usr/bin/sudo", "/usr/bin/nps-agent", "/usr/bin/npsctl", "/etc/ssh/sshd_config", "/etc/sudoers", "/etc/group", "/etc/passwd", "/etc/audit/auditd.conf", "/etc/nps/agent.json", "/root/.ssh/authorized_keys", "/etc/crontab"}
var watchDirs = []string{"/etc/systemd/system", "/etc/cron.d", "/etc/ssh/sshd_config.d", "/etc/sudoers.d", "/etc/systemd/system/sshd.service.d", "/etc/php-fpm.d"}

func (p *sample) fim() {
	paths := append([]string{}, protected...)
	failed := 0
	unavailable := map[string]bool{}
	for _, dir := range watchDirs {
		names, err := p.Root.list(dir, 256)
		if err != nil && !os.IsNotExist(err) {
			unavailable[dir] = true
			failed++
		}
		for _, n := range names {
			if dir == "/etc/systemd/system" && !strings.HasSuffix(n, ".service") && !strings.HasSuffix(n, ".timer") {
				continue
			}
			paths = append(paths, dir+"/"+n)
		}
	}
	sort.Strings(paths)
	initial := p.c.Images == nil
	if initial {
		p.c.Images = map[string]string{}
	}
	present := map[string]bool{}
	remaining := int64(64 << 20)
	for _, path := range paths {
		present[path] = true
		b, _, err := p.Root.Read(path, min(remaining, 32<<20))
		if err != nil {
			if !os.IsNotExist(err) {
				failed++
			} else {
				delete(present, path)
			}
			continue
		}
		remaining -= int64(len(b))
		image := normalize.Hash(string(b))
		previous := p.c.Images[path]
		if !initial && image != previous {
			kind := "binary.changed"
			id := "fim"
			if strings.Contains(path, "systemd/") || strings.Contains(path, "cron") || strings.HasSuffix(path, "authorized_keys") {
				kind = "persistence.changed"
				id = "systemd"
			}
			p.emit(id, normalize.Event{Kind: kind, Object: path, Before: previous, Image: image, Detail: "object=" + normalize.Hash(path)[:12] + " baseline=previous observation"})
		}
		p.c.Images[path] = image
	}
	{
		for path, image := range p.c.Images {
			if !present[path] && !unavailable[filepath.Dir(path)] {
				p.emit("fim", normalize.Event{Kind: "binary.changed", Before: image, Object: path, Detail: "removed object=" + normalize.Hash(path)[:12]})
				delete(p.c.Images, path)
			}
		}
	}
	p.health("fim", fmt.Sprintf("previous observation; %d digests; %d unavailable; verify file ACL", len(p.c.Images), failed), nil, 0, failed > 0)
	p.health("systemd", "unit files and selected drop-ins, no symlinks", nil, 0, failed > 0)
}
func (p *sample) network() {
	needed := map[string]socket{}
	listens := map[string]bool{}
	errors := 0
	for _, file := range []string{"tcp", "tcp6"} {
		b, _, err := p.Root.Read("/proc/net/"+file, 4<<20)
		// /proc/net is a magic symlink. Use the numeric PID directory instead.
		if err != nil {
			b, _, err = p.Root.Read(fmt.Sprintf("/proc/%d/net/%s", os.Getpid(), file), 4<<20)
		}
		if err != nil {
			errors++
			continue
		}
		for _, s := range sockets(b) {
			if s.listen {
				key := fmt.Sprintf("%s/%d", s.dst, s.port)
				listens[key] = true
				if p.c.Listen != nil && !p.c.Listen[key] {
					p.emit("procfs", normalize.Event{Kind: "listener.changed", Object: key, Detail: fmt.Sprintf("wildcard listener port=%d; reachability unknown", s.port)})
				}
			} else {
				needed["socket:["+s.inode+"]"] = s
			}
		}
	}
	if errors == 0 {
		p.c.Listen = listens
	}
	count := len(needed)
	missing := p.Root.processes(needed, func(e normalize.Event) { p.emit("procfs", e) })
	var err error
	if errors == 2 {
		err = ErrInvalid
	}
	p.health("procfs", fmt.Sprintf("TCP/22 SYN_SENT sampled; current netns; short sessions missed; sockets=%d unattributed=%d", count, missing), err, 0, true)
}
func (p *sample) diagnostics(now time.Time) {
	report, err := p.Root.audit(now)
	if err == nil && report.Fresh {
		if report.Suspended {
			if p.c.AuditGap == 0 {
				p.c.AuditGap = report.Stamp
				p.emit("auditd", normalize.Event{Kind: "audit.state", Fresh: true, Suspended: true, Detail: report.Detail})
			}
		} else if report.Confirmed && p.c.AuditGap > 0 && report.Stamp > p.c.AuditGap {
			report.Detail += fmt.Sprintf(" recovered gap=%d..%d", p.c.AuditGap, report.Stamp)
			p.c.AuditGap = 0
		}
		p.c.AuditStamp = report.Stamp
	}
	if err != nil {
		report.Detail = "check auditd report, PID and ACL"
	}
	if p.c.AuditGap > 0 {
		report.Detail += fmt.Sprintf(" unresolved gap since %d", p.c.AuditGap)
	}
	p.health("auditd", report.Detail, err, 0, !report.Confirmed || p.c.AuditGap > 0)
	if err == nil && !report.Fresh {
		h := p.c.Sources["auditd"]
		h.Status = "stale"
		h.LastSuccess = p.c.AuditStamp
		p.c.Sources["auditd"] = h
	}
	for _, path := range []string{"/var/log", "/var/lib/nps"} {
		id := "disk-log"
		if path == "/var/lib/nps" {
			id = "disk-state"
		}
		space, nodes, err := p.Root.Disk(path)
		detail := "check mount and ACL"
		if err == nil {
			detail = fmt.Sprintf("free=%d%% free-inodes=%d%%", space, nodes)
		}
		if err == nil && min(space, nodes) < 15 {
			kind := "disk.low"
			if min(space, nodes) < 5 {
				kind = "disk.full"
			}
			p.emit(id, normalize.Event{Kind: kind, Detail: detail})
		}
		p.health(id, detail, err, 0, false)
	}
	b, _, err := p.Root.Read("/sys/fs/selinux/enforce", 128)
	mode := "unknown"
	if err == nil {
		if strings.TrimSpace(string(b)) == "1" {
			mode = "enforcing"
		} else {
			mode = "permissive"
		}
	}
	p.health("selinux", "SELinux "+mode, err, 0, false)
	if load, _, err := p.Root.Read("/proc/loadavg", 512); err == nil {
		fields := strings.Fields(string(load))
		if len(fields) >= 3 {
			a, e1 := strconv.ParseFloat(fields[0], 64)
			b, e2 := strconv.ParseFloat(fields[1], 64)
			if e1 == nil && e2 == nil {
				p.health("load", fmt.Sprintf("load 1min=%.2f 5min=%.2f", a, b), nil, 0, false)
			}
		}
	} else {
		p.health("load", "loadavg unavailable", err, 0, false)
	}
}
func (p *sample) exports() {
	for _, id := range p.Settings.Exports {
		if !HasAdapter(id) {
			continue
		}
		path := "/var/lib/nps-input/" + id + ".jsonl"
		dropped, err := p.Root.tail(path, p.c.file(id), func(b []byte) bool {
			f, err := ParseExport(id, b)
			if err != nil {
				return false
			}
			kind := "adapter.observation"
			if f.Alert {
				kind = "adapter.alert"
			} else {
				// The same transaction may be observed first and flagged later.
				// Keep both, while still merging repeated reports of each class.
				f.Key = normalize.Hash("observation|" + f.Key)
			}
			p.emit(id, normalize.Event{ID: f.Key, Source: id, Kind: kind, Object: f.Scope, Detail: f.Detail()})
			return true
		})
		p.health(id, "operator export v1; check producer freshness", err, dropped, true)
		if err == nil && dropped == 0 {
			if f, e := p.Root.File(path); e == nil {
				st, e := f.Stat()
				f.Close()
				if e == nil && (st.ModTime().Unix() < p.now-3600 || st.ModTime().Unix() > p.now+30) {
					h := p.c.Sources[id]
					h.Status = "stale"
					h.Detail = "export timestamp outside -3600/+30s; verify producer"
					p.c.Sources[id] = h
				}
			}
		}
	}
	if p.Settings.EBPF {
		var lost int64
		dropped, err := p.Root.tail("/var/lib/nps-input/ebpf.jsonl", p.c.file("ebpf"), func(b []byte) bool {
			var rec struct {
				V                   int
				At, PID, Port, Lost int64
				Start               int64 `json:"start_ticks"`
				Cgroup, Netns       uint64
				Dst                 string
			}
			if normalize.Strict(b, &rec) != nil || rec.V != 1 || rec.At > p.now+30 || rec.At < p.now-86400 || rec.Lost < 0 {
				return false
			}
			if rec.Lost > 0 {
				lost += min(rec.Lost, 100000000)
				return true
			}
			if rec.PID <= 0 || rec.Start <= 0 || rec.Port != 22 || normalize.Address(rec.Dst) == "" {
				return false
			}
			p.emit("ebpf", normalize.Event{ID: normalize.Hash(string(b)), At: rec.At, Kind: "net.connect", PID: rec.PID, Start: rec.Start, Dst: normalize.Address(rec.Dst), Port: 22, Outbound: true, Detail: "attempt " + p.scope(rec.Cgroup, rec.Netns)})
			return true
		})
		p.health("ebpf", "optional connection attempts; operator feed", err, dropped+lost, true)
	} else {
		p.c.Sources["ebpf"] = Health{ID: "ebpf", Status: "unconfigured", Detail: "sampling only"}
	}
}
func (c *Collector) Poll(cur *Cursor, now time.Time) ([]normalize.Event, []Health) {
	if cur.Files == nil {
		cur.Files = map[string]*fileCursor{}
	}
	if cur.Sources == nil {
		cur.Sources = map[string]Health{}
	}
	p := sample{c, cur, now.Unix(), nil}
	for id := range cur.Sources {
		if HasAdapter(id) && !slices.Contains(c.Settings.Exports, id) {
			delete(cur.Sources, id)
		}
	}
	if cur.Boot != c.Boot {
		cur.Boot = c.Boot
		cur.Iteration = 0
		cur.Listen = nil
	}
	p.ssh(now)
	dirty := false
	if c.Watcher != nil {
		var lost int64
		var partial bool
		dirty, lost, partial = c.Watcher.Changes()
		p.health("inotify", "wakeup only; periodic bounded FIM", nil, lost, partial)
		if partial && cur.Iteration%30 == 0 {
			dirty = true
		}
		if lost > 0 {
			dirty = true
		}
	} else {
		cur.Sources["inotify"] = Health{ID: "inotify", Status: "unconfigured", Detail: "polling FIM only"}
	}
	if dirty || cur.Iteration%900 == 0 || c.Watcher == nil && cur.Iteration%5 == 0 {
		p.fim()
	}
	if cur.Iteration%5 == 0 {
		p.network()
		p.exports()
	}
	if cur.Iteration%30 == 0 {
		p.diagnostics(now)
		p.cpu()
	}
	cur.Iteration++
	var hs []Health
	for _, h := range cur.Sources {
		hs = append(hs, h)
	}
	sort.Slice(hs, func(i, j int) bool { return hs[i].ID < hs[j].ID })
	return p.events, hs
}
func Live(root *Root, host string, settings Settings) (*Collector, error) {
	boot, _, err := root.Read("/proc/sys/kernel/random/boot_id", 128)
	if err != nil {
		return nil, err
	}
	id := strings.ReplaceAll(strings.TrimSpace(string(boot)), "-", "")
	if len(id) != 32 || host == "" {
		return nil, ErrInvalid
	}
	return &Collector{Root: root, Host: host, Boot: id, Settings: settings, Journal: journal}, nil
}
