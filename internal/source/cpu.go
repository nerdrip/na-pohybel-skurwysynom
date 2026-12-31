//go:build linux

package source

import (
	"fmt"
	"golang.org/x/sys/unix"
	"nps/internal/normalize"
	"sort"
	"strconv"
	"strings"
)

const (
	maxPIDs    = 256
	maxEntries = 4096
	maxGroups  = 128
	cpuWindow  = 30000 // five minutes in USER_HZ=100 ticks on Linux x86_64
)

// The cursor deliberately stores counters and an opaque identity only.
type CPURecord struct {
	Identity   string
	Samples    [][2]int64 // monotonic elapsed and (user + system), both in ticks
	Alerted    bool
	KnownImage string `json:",omitempty"`
}

type cpuGroup struct {
	id    uint64
	cores float64 // 0 means no finite limit was observed
}

func (p *sample) scope(cg, ns uint64) string {
	name := p.Settings.ContainerAliases[fmt.Sprintf("%d:%d", cg, ns)]
	if !normalize.ValidID(name) || cg == 0 || ns == 0 {
		name = "unknown"
	}
	return fmt.Sprintf("cgroup=%d netns=%d container=%s", cg, ns, name)
}

func numeric(s string) int64 {
	n, e := strconv.ParseUint(s, 10, 52)
	if e != nil {
		return -1
	}
	return int64(n)
}
func elapsed(raw []byte) int64 {
	f := strings.Fields(string(raw))
	if len(f) < 1 {
		return 0
	}
	s, cs, ok := strings.Cut(f[0], ".")
	if !ok || len(cs) != 2 || numeric(s) < 0 || numeric(cs) < 0 {
		return 0
	}
	return numeric(s)*100 + numeric(cs)
}

// /proc/<pid>/stat fields 14, 15 and 22. comm may contain a ')' or spaces.
func processTicks(raw []byte, pid string) (start, total int64) {
	text := string(raw)
	i := strings.LastIndexByte(text, ')')
	if i < 1 || !strings.HasPrefix(text, pid+" (") {
		return 0, 0
	}
	f := strings.Fields(text[i+1:])
	if len(f) < 20 {
		return 0, 0
	}
	user, system := numeric(f[11]), numeric(f[12])
	if user < 0 || system < 0 {
		return 0, 0
	}
	return numeric(f[19]), user + system
}
func quota(raw []byte) (float64, bool) {
	fields := strings.Fields(string(raw))
	if len(fields) != 2 || numeric(fields[1]) <= 0 {
		return 0, false
	}
	if fields[0] == "max" {
		return 0, true
	}
	n := numeric(fields[0])
	if n <= 0 {
		return 0, false
	}
	return float64(n) / float64(numeric(fields[1])), true
}

func namespace(ref string) uint64 {
	if !strings.HasPrefix(ref, "net:[") || !strings.HasSuffix(ref, "]") {
		return 0
	}
	n, err := strconv.ParseUint(ref[5:len(ref)-1], 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// Only inspect the kernel-provided magic link in a verified procfs.
// The target name itself is never used to open a file.
func (r *Root) executableID(dir string) string {
	fd, err := r.open(dir, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return ""
	}
	defer fd.Close()
	var fs unix.Statfs_t
	var st unix.Stat_t
	n := int(fd.Fd())
	if unix.Fstatfs(n, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC || unix.Fstatat(n, "exe", &st, 0) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return ""
	}
	return fmt.Sprintf("%d:%d:%d:%d:%d", st.Dev, st.Ino, st.Size, st.Mtim.Sec, st.Mtim.Nsec)
}

// Use file contents only as lookup keys into a bounded directory inventory.
// Never concatenate a path from /proc/<pid>/cgroup into a filename.
type groupIndex struct {
	root     *Root
	groups   map[string]cpuGroup
	children map[string]map[string]string
	left     int
}

func (g *groupIndex) lookup(raw []byte) (cpuGroup, bool) {
	for _, line := range strings.Split(string(raw), "\n") {
		path, ok := strings.CutPrefix(line, "0::/")
		dir := "/sys/fs/cgroup"
		legacy := !ok
		if legacy {
			fields := strings.SplitN(line, ":", 3)
			if len(fields) != 3 || numeric(fields[0]) <= 0 || !strings.Contains(","+fields[1]+",", ",cpu,") || !strings.HasPrefix(fields[2], "/") {
				continue
			}
			path = fields[2][1:]
			dir = ""
			for _, candidate := range []string{"/sys/fs/cgroup/cpu,cpuacct", "/sys/fs/cgroup/cpuacct,cpu", "/sys/fs/cgroup/cpu"} {
				fd, err := g.root.open(candidate, unix.O_PATH|unix.O_DIRECTORY)
				if err == nil {
					fd.Close()
					dir = candidate
					break
				}
			}
			if dir == "" {
				continue
			}
		}
		parts := strings.Split(path, "/")
		if len(parts) > 6 {
			return cpuGroup{}, false
		}
		var current cpuGroup
		for _, part := range parts {
			if path != "" {
				if _, exists := g.children[dir]; !exists {
					g.children[dir] = map[string]string{}
					if g.left > 0 {
						entries, _ := g.root.list(dir, min(g.left, 512))
						g.left -= len(entries)
						for _, name := range entries {
							if name != "." && name != ".." {
								g.children[dir][name] = dir + "/" + name
							}
						}
					}
				}
				dir = g.children[dir][part]
				if dir == "" {
					return cpuGroup{}, false
				}
			}
			if cached, ok := g.groups[dir]; ok {
				if cached.id == 0 {
					return cpuGroup{}, false
				}
				current = cached
				continue
			}
			if len(g.groups) >= maxGroups {
				return cpuGroup{}, false
			}
			g.groups[dir] = cpuGroup{}
			fd, err := g.root.open(dir, unix.O_PATH|unix.O_DIRECTORY)
			if err != nil {
				return cpuGroup{}, false
			}
			var st unix.Stat_t
			err = unix.Fstat(int(fd.Fd()), &st)
			fd.Close()
			if err != nil {
				return cpuGroup{}, false
			}
			current.id = st.Ino
			if path != "" {
				var b []byte
				var e error
				if legacy {
					q, _, err := g.root.Read(dir+"/cpu.cfs_quota_us", 64)
					if err != nil {
						return cpuGroup{}, false
					}
					period, _, err := g.root.Read(dir+"/cpu.cfs_period_us", 64)
					if err != nil {
						return cpuGroup{}, false
					}
					if strings.TrimSpace(string(q)) == "-1" {
						q = []byte("max")
					}
					b = append(append(q, ' '), period...)
				} else {
					b, _, e = g.root.Read(dir+"/cpu.max", 128)
				}
				limit, valid := quota(b)
				if e != nil || !valid {
					return cpuGroup{}, false
				}
				if limit > 0 && (current.cores == 0 || limit < current.cores) {
					current.cores = limit
				}
			}
			g.groups[dir] = current
		}
		return current, true
	}
	return cpuGroup{}, false
}

// Evaluate rolling windows at least five minutes wide. Discontinuities
// invalidate the baseline, including PID reuse, migration and quota change.
func (r *CPURecord) observe(id string, at, ticks int64, limit float64) (float64, bool) {
	if n := len(r.Samples); n > 0 {
		last := r.Samples[n-1]
		if r.Identity != id || at <= last[0] || at-last[0] > 6000 || ticks < last[1] {
			*r = CPURecord{}
		}
	}
	r.Identity = id
	r.Samples = append(r.Samples, [2]int64{at, ticks})
	for len(r.Samples) > 1 && (at-r.Samples[1][0] >= cpuWindow || len(r.Samples) > 16) {
		r.Samples = r.Samples[1:]
	}
	first := r.Samples[0]
	if at-first[0] < cpuWindow {
		return 0, false
	}
	avg := float64(ticks-first[1]) / float64(at-first[0])
	if avg <= 2 && (limit <= 0 || avg <= limit*0.8) {
		r.Alerted = false
		return avg, false
	}
	return avg, !r.Alerted
}

func (p *sample) cpu() {
	nowRaw, _, e := p.Root.Read("/proc/uptime", 128)
	now := elapsed(nowRaw)
	entries, listErr := p.Root.list("/proc", maxEntries)
	if e != nil || now <= 0 || listErr != nil && len(entries) == 0 {
		p.c.CPU = nil
		p.health("cpu", "uptime or process list unavailable", ErrInvalid, 0, true)
		return
	}
	pids := entries[:0]
	for _, name := range entries {
		if pid := numeric(name); pid > 0 && pid <= 1<<22 && strconv.FormatInt(pid, 10) == name {
			pids = append(pids, name)
		}
	}
	sort.Strings(pids)
	count := len(pids)
	if count > maxPIDs {
		// Stay on the same cohort long enough to make a full measurement.
		start := int(now/60000%int64((count+maxPIDs-1)/maxPIDs)) * maxPIDs
		pids = pids[start:min(start+maxPIDs, count)]
	}
	index := groupIndex{p.Root, map[string]cpuGroup{}, map[string]map[string]string{}, maxEntries}
	next := make(map[string]CPURecord, len(pids))
	gaps, unknownGroup, missingImage, unidentified := 0, 0, 0, 0
	hashes := 1 // kernelImage reads at most 16 MiB per round
	known := map[string]bool{}
	for _, d := range p.Settings.CPUKnown {
		if normalize.ValidDigest(d) {
			known[d] = true
		}
	}
	for _, name := range pids {
		path := "/proc/" + name
		first, _, e := p.Root.Read(path+"/stat", 4096)
		start, ticks := processTicks(first, name)
		if e != nil || start <= 0 || start > now {
			gaps++
			continue
		}
		raw, _, _ := p.Root.Read(path+"/cgroup", 4096)
		group, ok := index.lookup(raw)
		if !ok {
			unknownGroup++
		}
		ns := namespace(p.Root.readlink(path+"/ns", "net"))
		exe := p.Root.executableID(path)
		if ns == 0 || exe == "" {
			unidentified++
		}
		// Identity only. No path, command or process name leaves this scope.
		id := normalize.Hash(fmt.Sprintf("%s/%d/%d/%d/%g/%s/%s", p.Boot, start, group.id, ns, group.cores, normalize.Hash(string(raw)), exe))
		r := p.c.CPU[name]
		if r.KnownImage != "" && !known[r.KnownImage] {
			r.Alerted = false
			r.KnownImage = ""
		}
		avg, high := r.observe(id, now, ticks, group.cores)
		image := ""
		if high && exe != "" && len(known) > 0 && hashes > 0 {
			hashes--
			fd, err := p.Root.open(path, unix.O_PATH|unix.O_DIRECTORY)
			if err == nil {
				image = kernelImage(fd, start)
				fd.Close()
			}
		}
		after, _, e := p.Root.Read(path+"/stat", 4096)
		end, final := processTicks(after, name)
		if e != nil || start != end || final < ticks || exe != p.Root.executableID(path) {
			gaps++
			continue
		}
		if high {
			again, _, _ := p.Root.Read(path+"/cgroup", 4096)
			if string(raw) != string(again) || ns != namespace(p.Root.readlink(path+"/ns", "net")) {
				gaps++
				continue
			}
			if image == "" && len(known) > 0 {
				missingImage++
			}
			if known[image] {
				r.KnownImage = image
			} else {
				r.KnownImage = ""
				detail := fmt.Sprintf("avg=%.3f cores window>=%ds quota=unknown %s", avg, cpuWindow/100, p.scope(group.id, ns))
				if group.cores > 0 {
					detail = fmt.Sprintf("avg=%.3f cores window>=%ds quota=%.3f %s", avg, cpuWindow/100, group.cores, p.scope(group.id, ns))
				}
				pid := numeric(name)
				p.emit("procfs", normalize.Event{Kind: "cpu.high", PID: pid, Start: start, Image: image, Detail: detail})
			}
			r.Alerted = true
		}
		next[name] = r
	}
	p.c.CPU = next
	detail := fmt.Sprintf("CPU 5min; sampled=%d/%d unavailable=%d quota-unknown=%d digest-unknown=%d limited=%d", len(next), count, gaps, unknownGroup, missingImage, unidentified)
	p.health("cpu", detail, nil, 0, listErr != nil || count > maxPIDs || len(next) == 0 || gaps+unknownGroup+missingImage+unidentified > 0)
}
