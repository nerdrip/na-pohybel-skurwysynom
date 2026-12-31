//go:build linux

package source

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path"
	"sort"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	watchMask = unix.IN_ATTRIB | unix.IN_CLOSE_WRITE | unix.IN_MODIFY |
		unix.IN_CREATE | unix.IN_DELETE | unix.IN_MOVED_FROM | unix.IN_MOVED_TO |
		unix.IN_DELETE_SELF | unix.IN_MOVE_SELF
	topology      = unix.IN_CREATE | unix.IN_DELETE | unix.IN_MOVED_FROM | unix.IN_MOVED_TO
	detached      = unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_UNMOUNT | unix.IN_IGNORED
	maxWatchReads = 4
)

type watchRoute struct {
	directory bool
	all       bool
	children  map[string]bool
}

type generation struct {
	fd      int
	routes  map[int]*watchRoute
	partial bool
}

// Watcher is only a wake-up source. All data still comes from a bounded,
// descriptor-based FIM pass. It never interprets an event name as a path.
type Watcher struct {
	mu    sync.Mutex
	root  *Root
	g     generation
	retry bool
}

func watchPlan() map[string]*watchRoute {
	plan := map[string]*watchRoute{}
	include := func(name string, dir, all bool) *watchRoute {
		if plan[name] == nil {
			plan[name] = &watchRoute{children: map[string]bool{}}
		}
		r := plan[name]
		r.directory = r.directory || dir
		r.all = r.all || all
		return r
	}
	add := func(name string, directory bool) {
		include(name, directory, true)
		for name != "/" {
			parent := path.Dir(name)
			include(parent, true, false).children[path.Base(name)] = true
			name = parent
		}
	}
	for _, file := range protected {
		add(file, false)
	}
	for _, dir := range watchDirs {
		add(dir, true)
	}
	return plan
}

func duplicate(fd int) (int, error) {
	return unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
}

func (r *Root) watchFD(name string, directory bool) (*os.File, error) {
	if name == "/" {
		fd, e := duplicate(r.fd)
		if e != nil {
			return nil, e
		}
		return os.NewFile(uintptr(fd), name), nil
	}
	flags := unix.O_PATH
	if directory {
		flags |= unix.O_DIRECTORY
	}
	return r.open(name, flags)
}

func (g *generation) add(r *Root, name string, route *watchRoute) error {
	f, e := r.watchFD(name, route.directory)
	if e != nil {
		return e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return e
	}
	if route.directory && !st.IsDir() || !route.directory && !st.Mode().IsRegular() {
		return ErrInvalid
	}
	// O_NOFOLLOW was applied to the original path and all its ancestors.
	// Dereference only the kernel's magic link to the still-open descriptor.
	mask := uint32(watchMask)
	if route.directory {
		mask |= unix.IN_ONLYDIR
	}
	wd, e := unix.InotifyAddWatch(g.fd, fmt.Sprintf("/proc/self/fd/%d", f.Fd()), mask)
	if e != nil {
		return e
	}
	if existing := g.routes[wd]; existing != nil {
		// Hardlinks or bind mounts can share a watch descriptor.
		existing.all = existing.all || route.all
		for child := range route.children {
			existing.children[child] = true
		}
	} else {
		g.routes[wd] = route
	}
	return nil
}

// Install the replacement set while the old descriptor is still active.
// A separate instance prevents stale IN_IGNORED from invalidating new IDs.
func (w *Watcher) rebuild() error {
	fd, e := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if e != nil {
		return e
	}
	next := generation{fd: fd, routes: map[int]*watchRoute{}}
	plan := watchPlan()
	names := make([]string, 0, len(plan))
	for name := range plan {
		names = append(names, name)
	}
	sort.Strings(names) // attach ancestors first, including absent target parents
	for _, name := range names {
		err := next.add(w.root, name, plan[name])
		if err == nil {
			continue
		}
		if name == "/" {
			unix.Close(fd)
			return err
		}
		// A missing file will be discovered when its watched parent changes.
		if !os.IsNotExist(err) {
			next.partial = true
		}
	}
	if w.g.fd >= 0 {
		unix.Close(w.g.fd)
	}
	w.g = next
	return nil
}

func (r *Root) Watch() (*Watcher, error) {
	fd, e := duplicate(r.fd)
	if e != nil {
		return nil, e
	}
	w := &Watcher{root: &Root{fd: fd}, g: generation{fd: -1}}
	if e = w.rebuild(); e != nil {
		w.Close()
		return nil, e
	}
	return w, nil
}

func (w *Watcher) Close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.g.fd >= 0 {
		unix.Close(w.g.fd)
		w.g.fd = -1
	}
	if w.root != nil {
		w.root.Close()
		w.root = nil
	}
}

type changes struct {
	dirty, rebuild bool
	lost           int64
}

func (c *changes) gap() {
	c.dirty = true
	c.rebuild = true
	c.lost++
}

func (g *generation) parse(data []byte, c *changes) {
	const header = unix.SizeofInotifyEvent
	for len(data) > 0 {
		if len(data) < header {
			c.gap()
			return
		}
		wd := int(int32(binary.NativeEndian.Uint32(data)))
		mask := binary.NativeEndian.Uint32(data[4:])
		size := binary.NativeEndian.Uint32(data[12:])
		data = data[header:]
		if uint64(size) > uint64(len(data)) {
			c.gap()
			return
		}
		name := data[:size]
		data = data[size:]
		if mask&unix.IN_Q_OVERFLOW != 0 || g.routes[wd] == nil {
			c.gap()
			continue
		}
		r := g.routes[wd]
		if mask&detached != 0 {
			c.dirty = true
			c.rebuild = true
			if mask&unix.IN_UNMOUNT != 0 {
				c.lost++
			}
			continue
		}
		if len(name) > 0 {
			end := bytes.IndexByte(name, 0)
			if end < 0 {
				c.gap()
				return
			}
			name = name[:end]
		}
		targeted := r.children[string(name)]
		if r.all || targeted || len(name) == 0 {
			c.dirty = true
		}
		if targeted && mask&(topology|unix.IN_ATTRIB) != 0 || len(name) == 0 && mask&unix.IN_ATTRIB != 0 {
			c.rebuild = true
		}
	}
}

// Changes never waits for events. lost is a lower bound on discontinuities,
// not an estimate of the number of unobserved writes.
func (w *Watcher) Changes() (dirty bool, lost int64, partial bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.g.fd < 0 {
		return false, 0, true
	}
	c := changes{rebuild: w.retry}
	var buf [16384]byte
	for n := 0; n < maxWatchReads; n++ {
		count, e := unix.Read(w.g.fd, buf[:])
		if e == unix.EAGAIN {
			break
		}
		if e != nil || count <= 0 {
			c.gap()
			break
		}
		w.g.parse(buf[:count], &c)
		if n == maxWatchReads-1 {
			c.gap()
		}
	}
	if c.rebuild {
		retrying := w.retry
		w.retry = w.rebuild() != nil
		if w.retry && !retrying {
			c.gap()
		}
		if retrying && !w.retry {
			c.dirty = true
		}
	}
	return c.dirty, c.lost, w.g.partial || w.retry
}
