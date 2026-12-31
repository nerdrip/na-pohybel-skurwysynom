package update

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

type fakePanel struct {
	current   health
	next      Build
	calls     int
	checks    int
	interrupt string
}

func (f *fakePanel) inspect() (health, error) {
	f.checks++
	if f.interrupt == "uninstalled" && f.checks == 2 {
		return health{}, errHealth
	}
	if f.interrupt == "changed" && f.checks == 2 {
		f.current.Release++
	}
	return f.current, nil
}
func (f *fakePanel) upgrade() error {
	f.calls++
	if f.interrupt == "failure" {
		return os.ErrInvalid
	}
	f.current.Build = f.next
	if f.interrupt == "crash" {
		panic("lost power")
	}
	if f.interrupt == "acl" {
		f.current.Projection = "denied"
	}
	return nil
}

func setup(t *testing.T, part string) (installer, *fakePanel) {
	f := &fakePanel{next: plugin().Build, current: health{
		Build: Build{"0.0.9", 1}, ID: "nps", Active: true, Settings: settings{1}, Projection: "ok", Protocol: 1, Plesk: "18.0.70", PHP: "8.2.0",
	}}
	p := policyFile{V: 1, Component: part, Mode: "private", Host: "repo.example", IP: "192.0.2.25", WindowUTC: []int{time.Now().UTC().Hour()}, PrivateOnly: true, TestedOn: "18.0.70"}
	p.Initial = f.current.Build
	must(t, p.validate(part))
	return installer{state: t.TempDir(), active: filepath.Join(t.TempDir(), "active.json"), policy: p, panel: f, consent: func() bool { return true }}, f
}

func TestOfflineInstall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i, f := setup(t, "plesk")
		r := newRepo(t, 1)
		root := r.anchor(t)
		v := plugin()
		data := makeZip(t, v, nil)
		repo := r.publish(t, v, data, 1)
		spool := filepath.Join(t.TempDir(), "download.bundle")
		_, err := capture(i.policy, root, repo.local(t, root), spool)
		must(t, err)
		raw, err := os.ReadFile(spool)
		must(t, err)
		var p proof
		must(t, strict(raw, &p))
		for path := range p {
			if strings.HasPrefix(path, "targets/") {
				p[path][1] ^= 1
			}
		}
		writeProof(t, spool, p)
		if _, e := i.offline(spool, root, false); e == nil || f.calls != 0 {
			t.Fatal("untrusted spool accepted")
		}
		must(t, atomicWrite(spool, raw, 0600))
		i.policy.WindowUTC = []int{(time.Now().UTC().Hour() + 1) % 24}
		state, e := i.offline(spool, root, false)
		must(t, e)
		if state != "pending" || f.calls != 0 {
			t.Fatal("installed outside window")
		}
		time.Sleep(time.Hour)
		state, e = i.offline(spool, root, false)
		must(t, e)
		if state != "active" || f.calls != 1 {
			t.Fatal("not installed", state)
		}
		installed, e := readRegular(i.file("nps.zip"), maxZip)
		must(t, e)
		if !bytes.Equal(installed, data) {
			t.Fatal("staging mismatch")
		}
		_, e = i.offline(spool, root, false)
		must(t, e)
		if f.calls != 1 {
			t.Fatal("duplicate install")
		}
		old := v
		old.Version = "0.0.9"
		writeProof(t, spool, r.publish(t, old, makeZip(t, old, nil), 2))
		if _, e = i.offline(spool, root, false); !errors.Is(e, errCompatibility) {
			t.Fatal("validly signed older release accepted", e)
		}
		writeProof(t, spool, r.publish(t, v, makeZip(t, v, []entry{{"another", "v2", 0644}}), 3))
		if _, e = i.offline(spool, root, false); !errors.Is(e, errCompatibility) {
			t.Fatal("release changed without bump", e)
		}
		if f.calls != 1 {
			t.Fatal("unwanted reinstall")
		}
	})
}

func TestPreflight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := plugin()
		r := newRepo(t, 1)
		root := r.anchor(t)
		data := makeZip(t, v, nil)
		p := r.publish(t, v, data, 1)
		target, e := verify("plesk", root, &transport{origin: "https://repo.example", get: p.read}, "")
		must(t, e)
		for _, fault := range []string{"uninstalled", "disabled", "changed", "php", "plesk", "projection", "schema", "role", "maintenance-consent", "catalog", "manual", "rollback-clock", "data-swapped"} {
			i, f := setup(t, "plesk")
			f.interrupt = fault
			x := target
			switch fault {
			case "disabled":
				f.current.Active = false
			case "php":
				f.current.PHP = "8.0.30"
			case "plesk":
				f.current.Plesk = "18.0.71"
			case "projection":
				f.current.Protocol = 2
			case "schema":
				f.current.Settings.Schema = 3
			case "role":
				f.current.ID = "other"
			case "maintenance-consent":
				n := 0
				i.consent = func() bool { n++; return n == 1 }
			case "catalog", "manual":
				i.policy.Mode = fault
			case "rollback-clock":
				must(t, atomicWrite(i.file("journal.json"), []byte(fmt.Sprintf(`{"stage":"active","at":"2030-01-01T00:00:00Z","highest":{"version":"0.0.9","release":1},"sha256":"%s"}`, strings.Repeat("a", 64))), 0600))
			case "data-swapped":
				x.data = []byte("wrong")
			}
			if _, e := i.apply(x, false); e == nil || f.calls != 0 {
				t.Fatal("unwanted install", fault)
			}
		}
	})
}
func writeProof(t *testing.T, path string, p proof) {
	data, e := json.Marshal(p)
	must(t, e)
	must(t, atomicWrite(path, data, 0600))
}

func TestRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := plugin()
		r := newRepo(t, 1)
		root := r.anchor(t)
		for _, fault := range []string{"crash", "failure", "acl"} {
			i, f := setup(t, "plesk")
			f.interrupt = fault
			path := filepath.Join(t.TempDir(), "spool")
			writeProof(t, path, r.publish(t, v, makeZip(t, v, nil), 1))
			if fault == "crash" {
				func() {
					defer func() {
						if recover() != "lost power" {
							t.Fatal("expected interruption")
						}
					}()
					_, _ = i.offline(path, root, false)
				}()
			} else if _, e := i.offline(path, root, false); !errors.Is(e, errHalted) {
				t.Fatal("expected hold", e)
			}
			if _, e := i.offline(path, root, false); !errors.Is(e, errHalted) || f.calls != 1 {
				t.Fatal("repeated interrupted call", e)
			}
			f.interrupt = ""
			switch fault {
			case "failure":
				if _, e := i.offline(path, root, true); e == nil {
					t.Fatal("retrying failed release")
				}
				repair := v
				repair.Release = 2
				f.next = repair.Build
				writeProof(t, path, r.publish(t, repair, makeZip(t, repair, nil), 2))
				status, e := i.offline(path, root, true)
				if e != nil || status != "repair-approved" || f.calls != 1 {
					t.Fatal("manual repair approval", status, e)
				}
				_, e = i.offline(path, root, false)
				must(t, e)
				if f.calls != 2 || f.current.Build != repair.Build {
					t.Fatal("not recovered")
				}
			case "acl", "crash":
				if fault == "acl" {
					if _, e := i.offline(path, root, true); e == nil {
						t.Fatal("broken projection")
					}
					f.current.Projection = "ok"
				}
				status, e := i.offline(path, root, true)
				if e != nil || status != "active" || f.calls != 1 {
					t.Fatal("did not reconcile", status, e)
				}
			}
		}
	})
}

func TestRules(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i, f := setup(t, "rules")
		v := plugin()
		v.Component = "rules"
		v.MinPlesk = ""
		v.MinPHP = ""
		repo := newRepo(t, 1)
		path := filepath.Join(t.TempDir(), "raw")
		good := []byte(`{"v":1,"net_window_seconds":60,"net_threshold":20}`)
		writeProof(t, path, repo.publish(t, v, good, 1))
		_, e := i.offline(path, repo.anchor(t), false)
		must(t, e)
		for n, b := range []string{
			`{"v":1,"net_window_seconds":60,"net_threshold":20,"run":"unknown"}`,
			`{"v":1,"net_window_seconds":60,"net_threshold":9999999}`,
		} {
			v.Release++
			writeProof(t, path, repo.publish(t, v, []byte(b), int64(n+2)))
			if _, e = i.offline(path, repo.anchor(t), false); !errors.Is(e, errPackage) {
				t.Fatal("bad rules accepted", e)
			}
			got, e := readRegular(i.active, 1024)
			must(t, e)
			if !bytes.Equal(got, good) {
				t.Fatal("working rule set lost")
			}
		}
		if f.checks != 0 || f.calls != 0 {
			t.Fatal("crossed component boundary")
		}
	})
}
func TestFilesystem(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "pkg")
	alias := filepath.Join(dir, "alias")
	must(t, os.WriteFile(file, []byte("ok"), 0600))
	must(t, os.Symlink(file, alias))
	if _, e := readRegular(alias, 128); e == nil {
		t.Fatal("symlink accepted")
	}
	via := filepath.Join(dir, "sub")
	must(t, os.Symlink(dir, via))
	if _, e := readRegular(filepath.Join(via, "pkg"), 128); e == nil {
		t.Fatal("directory symlink accepted")
	}
	if _, e := readRegular(file, 1); e == nil {
		t.Fatal("invalid size")
	}
	must(t, os.Link(file, filepath.Join(dir, "hard")))
	if _, e := readRegular(file, 128); e == nil {
		t.Fatal("hardlink accepted")
	}
	fifo := filepath.Join(dir, "pipe")
	must(t, syscall.Mkfifo(fifo, 0600))
	if _, e := readRegular(fifo, 128); e == nil {
		t.Fatal("fifo accepted")
	}
	held, e := lock(dir)
	must(t, e)
	defer held.Close()
	if _, e := lock(dir); e == nil {
		t.Fatal("concurrent lock accepted")
	}
}
