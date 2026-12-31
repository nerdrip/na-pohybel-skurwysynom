package update

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var errUnsafe = errors.New("unsafe update path, permissions or size")

// Open every component through its parent descriptor. O_NONBLOCK prevents
// a replaced spool file or FIFO from hanging the installer.
func readRegular(path string, max int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errUnsafe
	}
	fd, e := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	names := strings.Split(path[1:], "/")
	for i, name := range names {
		flags := syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
		if i < len(names)-1 {
			flags |= syscall.O_DIRECTORY
		}
		next, err := syscall.Openat(fd, name, flags, 0)
		syscall.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > max || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil, errUnsafe
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	end, err := f.Stat()
	if err != nil || int64(len(data)) != st.Size() || end.Size() != st.Size() || !end.ModTime().Equal(st.ModTime()) {
		return nil, errUnsafe
	}
	return data, nil
}

// Only write into pre-provisioned directories controlled by the process
// owner. The untrusted downloader cannot write into the installer tree.
func trustedDir(path string, uid int, forbid fs.FileMode) error {
	st, e := os.Lstat(path)
	if e != nil || !st.IsDir() || int(st.Sys().(*syscall.Stat_t).Uid) != uid || st.Mode().Perm()&forbid != 0 {
		return errUnsafe
	}
	return nil
}
func atomicWrite(path string, data []byte, perm fs.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".nps-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(perm)
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func lock(dir string) (*os.File, error) {
	f, e := os.OpenFile(filepath.Join(dir, "install.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another installation holds the lock")
	}
	return f, nil
}
