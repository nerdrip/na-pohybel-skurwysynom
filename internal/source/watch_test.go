//go:build linux

package source

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func watchCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func expectChange(t *testing.T, w *Watcher, want bool, limited bool) {
	t.Helper()
	dirty, lost, partial := w.Changes()
	if dirty != want || lost != 0 || partial != limited {
		t.Fatalf("got dirty=%v lost=%d partial=%v", dirty, lost, partial)
	}
}

func TestWatchFixture(t *testing.T) {
	base := t.TempDir()
	root, e := Open(base)
	watchCheck(t, e)
	w, e := root.Watch()
	root.Close() // independent lifetime
	watchCheck(t, e)
	defer w.Close()
	expectChange(t, w, false, false)
	watchCheck(t, os.WriteFile(filepath.Join(base, "unrelated"), nil, 0600))
	expectChange(t, w, false, false)
	bin := filepath.Join(base, "usr/bin")
	watchCheck(t, os.MkdirAll(bin, 0700))
	target := filepath.Join(bin, "ssh")
	watchCheck(t, os.WriteFile(target, []byte("fictional"), 0600))
	expectChange(t, w, true, false)
	expectChange(t, w, false, false)
	watchCheck(t, os.WriteFile(target, []byte("changed"), 0600))
	expectChange(t, w, true, false)
	// Replacement of a protected file requires a watch on the new inode.
	tmp := filepath.Join(bin, "tmp")
	watchCheck(t, os.WriteFile(tmp, []byte("next"), 0600))
	expectChange(t, w, false, false)
	watchCheck(t, os.Rename(tmp, target))
	expectChange(t, w, true, false)
	watchCheck(t, os.WriteFile(target, []byte("new inode"), 0600))
	expectChange(t, w, true, false)
	watchCheck(t, os.Rename(bin, filepath.Join(base, "retired")))
	expectChange(t, w, true, false)
	watchCheck(t, os.WriteFile(filepath.Join(base, "retired/ssh"), nil, 0600))
	expectChange(t, w, false, false)
	watchCheck(t, os.Mkdir(bin, 0700))
	watchCheck(t, os.WriteFile(target, nil, 0600))
	expectChange(t, w, true, false)
	watchCheck(t, os.Chmod(target, 0640))
	expectChange(t, w, true, false)
	w.Close()
	expectChange(t, w, false, true)
}

func TestWatchDirectoryAndSymlink(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "etc/systemd/system")
	watchCheck(t, os.MkdirAll(dir, 0700))
	fake := filepath.Join(base, "unwatched")
	watchCheck(t, os.Mkdir(fake, 0700))
	// Never follow this link. A real replacement later restores coverage.
	watchCheck(t, os.Symlink(fake, filepath.Join(base, "etc/cron.d")))
	r, e := Open(base)
	watchCheck(t, e)
	defer r.Close()
	w, e := r.Watch()
	watchCheck(t, e)
	defer w.Close()
	expectChange(t, w, false, true)
	watchCheck(t, os.WriteFile(filepath.Join(fake, "job"), nil, 0600))
	expectChange(t, w, false, true)
	unit := filepath.Join(dir, "one.service")
	watchCheck(t, os.WriteFile(unit, []byte("fixture"), 0600))
	expectChange(t, w, true, true)
	watchCheck(t, os.Remove(unit))
	expectChange(t, w, true, true)
	cron := filepath.Join(base, "etc/cron.d")
	watchCheck(t, os.Remove(cron))
	watchCheck(t, os.Mkdir(cron, 0700))
	expectChange(t, w, true, false)
	watchCheck(t, os.WriteFile(filepath.Join(cron, "new-entry"), nil, 0600))
	expectChange(t, w, true, false)
}

func TestWatchOverflow(t *testing.T) {
	g := generation{fd: -1, routes: map[int]*watchRoute{1: {directory: true, all: true}}}
	for _, fault := range []string{"overflow", "truncated", "length", "unknown", "unmount", "unterminated"} {
		raw := make([]byte, unix.SizeofInotifyEvent)
		binary.NativeEndian.PutUint32(raw, 1)
		switch fault {
		case "overflow":
			binary.NativeEndian.PutUint32(raw[4:], unix.IN_Q_OVERFLOW)
		case "truncated":
			raw = raw[:2]
		case "length":
			binary.NativeEndian.PutUint32(raw[12:], ^uint32(0))
		case "unknown":
			binary.NativeEndian.PutUint32(raw, 42)
		case "unmount":
			binary.NativeEndian.PutUint32(raw[4:], unix.IN_UNMOUNT)
		case "unterminated":
			binary.NativeEndian.PutUint32(raw[12:], 2)
			raw = append(raw, 'a', 'b')
		}
		var c changes
		g.parse(raw, &c)
		if !c.dirty || !c.rebuild || c.lost != 1 {
			t.Fatal(fault, c)
		}
	}
}

func FuzzWatchEvent(f *testing.F) {
	f.Add(make([]byte, unix.SizeofInotifyEvent))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 16384 {
			return
		}
		g := generation{fd: -1, routes: map[int]*watchRoute{0: {directory: true, all: true}}}
		var c changes
		g.parse(data, &c)
		if c.lost > 0 && (!c.dirty || !c.rebuild) {
			t.Fatal(c)
		}
	})
}
