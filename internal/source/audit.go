//go:build linux

package source

import (
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"nps/internal/normalize"
)

const auditConfigPath = "/etc/audit/auditd.conf"
const auditDefaultLog = "/var/log/audit/audit.log"

type auditFiles interface {
	Read(string, int64) ([]byte, os.FileInfo, error)
	File(string) (*os.File, error)
	list(string, int) ([]string, error)
}

// audit-userspace changed its runtime directory. A denied or unstable
// current file must never select a more permissive fallback.
func auditRuntime(r auditFiles, name string, limit int64) ([]byte, os.FileInfo, error) {
	b, st, err := r.Read("/run/audit/auditd."+name, limit)
	if os.IsNotExist(err) {
		return r.Read("/run/auditd."+name, limit)
	}
	return b, st, err
}

type auditInstance struct {
	pid   string
	start int64
}

func auditIdentity(r auditFiles) (auditInstance, error) {
	var a auditInstance
	b, _, err := auditRuntime(r, "pid", 64)
	if err != nil {
		return a, err
	}
	id := numeric(strings.TrimSpace(string(b)))
	if id < 1 || id > 1<<22 {
		return a, ErrInvalid
	}
	pid := strconv.FormatInt(id, 10)
	dir := "/proc/" + pid
	comm, _, err := r.Read(dir+"/comm", 256)
	if err != nil {
		return a, err
	}
	if strings.TrimSpace(string(comm)) != "auditd" {
		return a, ErrInvalid
	}
	raw, _, err := r.Read(dir+"/stat", 8192)
	if err != nil {
		return a, err
	}
	start, _ := processTicks(raw, pid)
	tail := strings.Fields(string(raw[strings.LastIndexByte(string(raw), ')')+1:]))
	if start <= 0 || len(tail) == 0 || len(tail[0]) != 1 || !strings.Contains("RSDTt", tail[0]) {
		return a, ErrInvalid
	}
	return auditInstance{pid, start}, nil
}

// Keep diagnostics bounded even with hostile numeric fields.
func auditNumber(v string) string {
	n := numeric(v)
	if n < 0 || n > 99999999 {
		return "?"
	}
	return strconv.FormatInt(n, 10)
}
func auditThreshold(v string) string {
	if s, ok := strings.CutSuffix(v, "%"); ok {
		if numeric(s) > 0 && numeric(s) < 100 {
			return auditNumber(s) + "%"
		}
		return "?"
	}
	if n := auditNumber(v); n != "?" {
		return n + "MiB"
	}
	return "?"
}
func auditFlag(v string) string {
	switch v {
	case "yes":
		return "Y"
	case "no":
		return "N"
	}
	return "?"
}

type auditReport struct {
	suspended, room, space, admin, disk, overflow, paused string
	free, low, critical, depth, size                      string
}

func parseAuditReport(raw []byte) (auditReport, error) {
	// Older auditd releases used "MB" for powers of 1024 and omitted
	// the equals sign before a size. Ignore locale-dependent timestamps.
	a := auditReport{"?", "?", "?", "?", "?", "?", "?", "?", "?", "?", "?", "?"}
	flags := map[string]*string{
		"logging suspended": &a.suspended, "space left on partition": &a.room,
		"file system space action performed": &a.space, "file system space warning sent": &a.space,
		"admin space action performed": &a.admin, "admin space warning sent": &a.admin,
		"disk error detected": &a.disk, "plugin queue overflow detected": &a.overflow,
		"plugin queueing suspended": &a.paused,
	}
	sizes := map[string]*string{
		"logging partition free space": &a.free, "space_left setting": &a.low, "admin_space_left setting": &a.critical,
	}
	seen := map[*string]bool{}
	for _, line := range strings.Split(strings.ToLower(string(raw)), "\n") {
		key, val, eq := strings.Cut(line, "=")
		key = strings.Join(strings.Fields(key), " ")
		val = strings.TrimSpace(val)
		if field := flags[key]; field != nil {
			if !eq || seen[field] || auditFlag(val) == "?" {
				return auditReport{}, ErrInvalid
			}
			*field = auditFlag(val)
			seen[field] = true
			continue
		}
		switch key {
		case "current plugin queue depth":
			a.depth = auditNumber(val)
		case "plugin queue size":
			a.size = auditNumber(val)
		default:
			if !eq {
				parts := strings.Fields(key)
				if len(parts) < 3 {
					continue
				}
				key = strings.Join(parts[:len(parts)-2], " ")
				val = strings.Join(parts[len(parts)-2:], " ")
			}
			if field := sizes[key]; field != nil {
				f := strings.Fields(val)
				if len(f) == 2 && (f[1] == "mb" || f[1] == "mib") {
					*field = auditNumber(f[0])
				}
			}
		}
	}
	if a.suspended == "?" {
		return auditReport{}, ErrInvalid
	}
	return a, nil
}

type auditConfig struct {
	writes, log, low, critical string
	actions                    [4]string
}

func auditStatus(err error) string {
	if os.IsPermission(err) {
		return "denied"
	}
	if os.IsNotExist(err) {
		return "missing"
	}
	return "invalid"
}

func readAuditConfig(r auditFiles) auditConfig {
	c := auditConfig{"?", auditDefaultLog, "?", "?", [4]string{"?", "?", "?", "?"}}
	b, _, err := r.Read(auditConfigPath, 65536)
	if err != nil {
		c.writes = auditStatus(err)
		c.log = ""
		return c
	}
	actions := map[string]int{"space_left_action": 0, "admin_space_left_action": 1, "disk_full_action": 2, "disk_error_action": 3}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		lower := strings.ToLower(v)
		switch k {
		case "log_file":
			c.log = v
		case "write_logs":
			if lower == "yes" || lower == "no" {
				c.writes = lower
			}
		case "space_left":
			c.low = auditThreshold(v)
		case "admin_space_left":
			c.critical = auditThreshold(v)
		default:
			idx, ok := actions[k]
			if !ok {
				continue
			}
			f := strings.Fields(lower)
			if len(f) > 0 {
				switch f[0] {
				case "ignore", "syslog", "rotate", "email", "exec", "suspend", "single", "halt":
					c.actions[idx] = f[0]
				}
			}
		}
		if seen[k] {
			c.writes = "invalid"
			c.log = ""
			return c
		}
		seen[k] = true
	}
	return c
}

// Match configured custom locations to directory entries within the allowed
// subtree. No symlink traversal, globbing, recursive scan or reading log data.
func auditLogPath(r auditFiles, name string) (string, error) {
	if name == auditDefaultLog {
		return auditDefaultLog, nil
	}
	sub, ok := strings.CutPrefix(name, "/var/log/")
	if !ok || path.Clean(name) != name || len(name) > 1024 || strings.Count(sub, "/") > 3 {
		return "", ErrInvalid
	}
	dir := "/var/log"
	for _, segment := range strings.Split(sub, "/") {
		names, err := r.list(dir, 512)
		if err != nil {
			return "", err
		}
		matched := ""
		for _, entry := range names {
			if entry == segment {
				matched = entry
				break
			}
		}
		if matched == "" {
			return "", os.ErrNotExist
		}
		dir += "/" + matched
	}
	return dir, nil
}

// Require a nonempty file still present at the active log name, never a
// rotated predecessor. The ACL check uses an ordinary read-only descriptor.
func auditLog(r auditFiles, name string, now time.Time) (string, time.Time) {
	if name == "" {
		return "?", time.Time{}
	}
	alias := "default:"
	if name != auditDefaultLog {
		alias = normalize.Hash(name)[:8] + ":"
	}
	dest, err := auditLogPath(r, name)
	if err != nil {
		return alias + auditStatus(err), time.Time{}
	}
	f, err := r.File(dest)
	if err != nil {
		return alias + auditStatus(err), time.Time{}
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return alias + auditStatus(err), time.Time{}
	}
	if st.Size() == 0 {
		return alias + "empty", time.Time{}
	}
	check, err := r.File(dest)
	if err != nil {
		return alias + auditStatus(err), time.Time{}
	}
	defer check.Close()
	fin, err := check.Stat()
	if err != nil || !os.SameFile(st, fin) || fin.Size() < st.Size() || fin.ModTime().Before(st.ModTime()) {
		return alias + "changed", time.Time{}
	}
	m := fin.ModTime().Unix()
	if m < 1 || fin.ModTime().After(now) || m > 9999999999 {
		return alias + "invalid", time.Time{}
	}
	return alias + strconv.FormatInt(m, 10), fin.ModTime()
}

func inspectAudit(r auditFiles, now time.Time) (auditSample, error) {
	var s auditSample
	first, err := auditIdentity(r)
	if err != nil {
		return s, err
	}
	raw, st, err := auditRuntime(r, "state", 65536)
	if err != nil {
		return s, err
	}
	a, err := parseAuditReport(raw)
	if err != nil {
		return s, err
	}
	b, _, err := r.Read("/proc/uptime", 256)
	if err != nil {
		return s, err
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return s, ErrInvalid
	}
	whole, frac, ok := strings.Cut(fields[0], ".")
	if !ok || numeric(whole) < 0 || numeric(frac) < 0 || len(frac) > 2 {
		return s, ErrInvalid
	}
	uptime := 100*numeric(whole) + numeric((frac + "0")[:2])
	c := readAuditConfig(r)
	log, mtime := auditLog(r, c.log, now)
	last, err := auditIdentity(r)
	if err != nil {
		return s, err
	}
	if first != last {
		return s, ErrInvalid
	}
	s.Stamp = st.ModTime().Unix()
	age := now.Sub(st.ModTime())
	s.Fresh = age >= 0 && age <= 60*time.Second && uptime-first.start >= age.Milliseconds()/10
	s.Suspended = a.suspended == "Y"
	s.Confirmed = s.Fresh && !s.Suspended && c.writes == "yes" && !mtime.IsZero() && !mtime.Before(st.ModTime()) && a.disk != "Y" && a.room != "N" && a.paused != "Y"
	ageLabel := "stale"
	if s.Fresh {
		ageLabel = strconv.FormatInt(int64(age/time.Second), 10) + "s"
	}
	s.Detail = fmt.Sprintf("suspended=%t age=%s write_logs=%s log=%s cfg=%s/%s set=%s/%sMiB free=%sMiB flags=%s%s%s%s act=%s q=%s/%s:%s%s",
		s.Suspended, ageLabel, c.writes, log, c.low, c.critical, a.low, a.critical, a.free, a.room, a.space, a.admin, a.disk, strings.Join(c.actions[:], "/"), a.depth, a.size, a.overflow, a.paused)
	return s, nil
}
