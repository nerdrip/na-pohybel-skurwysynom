//go:build linux

package source

import (
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"strings"
)

var ErrInvalid = errors.New("source invalid or unstable")

type Root struct{ fd int }

func Open(root string) (*Root, error) {
	fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	return &Root{fd}, nil
}
func (r *Root) Close() { unix.Close(r.fd) }
func (r *Root) open(path string, flags int) (*os.File, error) {
	if !strings.HasPrefix(path, "/") {
		return nil, ErrInvalid
	}
	parts := strings.Split(path[1:], "/")
	fd, err := duplicate(r.fd)
	if err != nil {
		return nil, err
	}
	for i, s := range parts {
		if s == "" || s == "." || s == ".." {
			unix.Close(fd)
			return nil, ErrInvalid
		}
		mode := unix.O_PATH | unix.O_DIRECTORY
		if i == len(parts)-1 {
			mode = flags
		}
		next, err := unix.Openat(fd, s, mode|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}
func (r *Root) File(path string) (*os.File, error) {
	f, err := r.open(path, unix.O_RDONLY)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, ErrInvalid
	}
	return f, nil
}
func (r *Root) Read(path string, max int64) ([]byte, os.FileInfo, error) {
	f, err := r.File(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	a, err := f.Stat()
	if err != nil || a.Size() > max {
		return nil, nil, ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(data)) > max {
		return nil, nil, ErrInvalid
	}
	b, err := f.Stat()
	if err != nil || a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) {
		return nil, nil, ErrInvalid
	}
	pathfd, err := r.open(path, unix.O_PATH)
	if err != nil {
		return nil, nil, err
	}
	defer pathfd.Close()
	c, err := pathfd.Stat()
	if err != nil || !os.SameFile(b, c) {
		return nil, nil, ErrInvalid
	}
	return data, b, nil
}
func (r *Root) list(dir string, n int) ([]string, error) {
	f, err := r.open(dir, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(n + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(names) > n {
		return names[:n], ErrInvalid
	}
	return names, nil
}
func (r *Root) Probe(path string) string {
	f, err := r.open(path, unix.O_PATH)
	if os.IsNotExist(err) {
		return "not_observed"
	}
	if err != nil {
		return "unverified"
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || (!st.Mode().IsRegular() && !st.IsDir()) {
		return "unverified"
	}
	return "hint"
}
