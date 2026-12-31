package source

import (
	"encoding/hex"
	"golang.org/x/sys/unix"
	"net/netip"
	"nps/internal/normalize"
	"os"
	"strconv"
	"strings"
	"time"
)

type socket struct {
	dst, inode string
	port       int64
	listen     bool
}

func endpoint(s string) (netip.Addr, int64, bool) {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	p, err := strconv.ParseInt(port, 16, 32)
	if err != nil || p < 0 || p > 65535 {
		return netip.Addr{}, 0, false
	}
	b, err := hex.DecodeString(host)
	if err != nil || len(b) != 4 && len(b) != 16 {
		return netip.Addr{}, 0, false
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	a, ok := netip.AddrFromSlice(b)
	return a.Unmap(), p, ok
}
func sockets(data []byte) []socket {
	var out []socket
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		local, lp, ok := endpoint(f[1])
		if !ok {
			continue
		}
		remote, rp, ok := endpoint(f[2])
		if !ok {
			continue
		}
		if f[3] == "0A" && local.IsUnspecified() {
			out = append(out, socket{local.String(), f[9], lp, true})
		}
		// SYN_SENT confirms a local initiate. ESTABLISHED alone does not.
		if f[3] == "02" && rp == 22 && f[9] != "0" {
			out = append(out, socket{remote.String(), f[9], rp, false})
		}
	}
	return out
}
func procStart(b []byte) int64 {
	i := strings.LastIndexByte(string(b), ')')
	if i < 1 {
		return 0
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 20 {
		return 0
	}
	t, _ := strconv.ParseInt(f[19], 10, 64)
	return t
}
func (r *Root) readlink(dir, name string) string {
	f, err := r.open(dir, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return ""
	}
	defer f.Close()
	b := make([]byte, 128)
	n, err := unix.Readlinkat(int(f.Fd()), name, b)
	if err != nil || n == len(b) {
		return ""
	}
	return string(b[:n])
}
func (r *Root) processes(needed map[string]socket, emit func(normalize.Event)) int {
	if len(needed) == 0 {
		return 0
	}
	dirs, _ := r.list("/proc", 8192)
	for _, s := range dirs {
		pid, err := strconv.ParseInt(s, 10, 32)
		if err != nil || pid <= 0 {
			continue
		}
		dir := "/proc/" + s
		before, _, err := r.Read(dir+"/stat", 8192)
		if err != nil {
			continue
		}
		start := procStart(before)
		if start <= 0 {
			continue
		}
		names, err := r.list(dir+"/fd", 512)
		if err != nil {
			continue
		}
		for _, name := range names {
			ref := r.readlink(dir+"/fd", name)
			sock, ok := needed[ref]
			if !ok {
				continue
			}
			after, _, err := r.Read(dir+"/stat", 8192)
			if err != nil || start != procStart(after) || ref != r.readlink(dir+"/fd", name) {
				continue
			}
			// /proc/PID/exe is kernel-provided. Never follow the untrusted target path from readlink.
			image := ""
			fd, err := r.open(dir, unix.O_PATH|unix.O_DIRECTORY)
			if err == nil {
				image = kernelImage(fd, start)
				fd.Close()
			}
			if check, _, err := r.Read(dir+"/stat", 8192); err != nil || procStart(check) != start {
				continue
			}
			emit(normalize.Event{Kind: "net.connect", PID: pid, Start: start, Image: image, Port: sock.port, Dst: sock.dst, Outbound: true, Object: ref, Detail: "sampled SYN_SENT TCP/22; host netns only"})
			delete(needed, ref)
		}
		if len(needed) == 0 {
			break
		}
	}
	return len(needed)
}
func kernelImage(fd *os.File, start int64) string {
	var fs unix.Statfs_t
	if unix.Fstatfs(int(fd.Fd()), &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return ""
	}
	// Only the kernel magic link is eligible; verify the image is still the same inode.
	n, err := unix.Openat(int(fd.Fd()), "exe", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	f := os.NewFile(uintptr(n), "exe")
	defer f.Close()
	a, err := f.Stat()
	if err != nil || !a.Mode().IsRegular() || a.Size() > 16<<20 || start <= 0 {
		return ""
	}
	data := make([]byte, a.Size())
	if _, err = f.ReadAt(data, 0); err != nil {
		return ""
	}
	b, err := f.Stat()
	if err != nil || a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) {
		return ""
	}
	var st, st2 unix.Stat_t
	if unix.Fstat(n, &st) != nil || unix.Fstatat(int(fd.Fd()), "exe", &st2, 0) != nil || st.Dev != st2.Dev || st.Ino != st2.Ino {
		return ""
	}
	return normalize.Hash(string(data))
}
func (r *Root) Disk(path string) (uint64, uint64, error) {
	f, err := r.open(path, unix.O_PATH)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	var s unix.Statfs_t
	if err = unix.Fstatfs(int(f.Fd()), &s); err != nil {
		return 0, 0, err
	}
	return s.Bavail * 100 / max(1, s.Blocks), s.Ffree * 100 / max(1, s.Files), nil
}

type auditSample struct {
	Suspended, Fresh, Confirmed bool
	Detail                      string
	Stamp                       int64
}

func (r *Root) audit(now time.Time) (auditSample, error) {
	return inspectAudit(r, now)
}
