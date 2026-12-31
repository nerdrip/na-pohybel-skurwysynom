package update

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	base      = "/var/lib/nps-updater"
	configDir = "/etc/nps-update"
	spool     = "/var/cache/nps-update"
)

func synchronized() bool {
	var t syscall.Timex
	state, err := syscall.Adjtimex(&t) // read-only, Modes=0
	return err == nil && state >= 0 && state < 5 && t.Status&0x0040 == 0
}

func trustedRead(path string, limit int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0022 != 0 {
		return nil, errUnsafe
	}
	return readRegular(path, limit)
}

func capture(p policyFile, root []byte, remote getFile, path string) (verified, error) {
	files := proof{}
	v, e := verify(p.Component, root, &transport{origin: p.origin(), get: remote, captured: files}, "")
	if e != nil {
		return verified{}, e
	}
	raw, err := json.Marshal(files)
	if err != nil || len(raw) > maxBundle {
		return verified{}, errTrust
	}
	return v, atomicWrite(path, raw, 0600)
}
func (i installer) offline(path string, root []byte, recoverOnly bool) (string, error) {
	file, err := lock(i.state)
	if err != nil {
		return "", err
	}
	defer file.Close()
	// Reject a bad local clock before touching the trusted metadata cache.
	if _, err = i.load(); err != nil {
		return "", err
	}
	raw, err := readRegular(path, maxBundle)
	if err != nil {
		return "", err
	}
	var files proof
	// No legitimate map contains more than 16 root entries, the three
	// required documents and one target. Base64 never contains a colon.
	if bytes.Count(raw, []byte(":")) > maxRoots+4 || strict(raw, &files) != nil || len(files) > maxRoots+4 {
		return "", errTrust
	}
	v, e := verify(i.policy.Component, root, &transport{origin: i.policy.origin(), get: files.read}, i.state)
	if e != nil {
		return "", e
	}
	status, e := i.apply(v, recoverOnly)
	if e != nil {
		return "", e
	}
	return status + expiryWarning(v, time.Now()), nil
}

// Run supports only fixed component and operation names. The command line
// cannot supply a repository, working directory, package or executable.
func Run(op, part string) (result string, runErr error) {
	if names[part] == "" || op != "fetch" && op != "apply" && op != "recover" && op != "status" {
		return "", errPolicy
	}
	if os.Geteuid() == 0 && part == "plesk" && (op == "apply" || op == "recover") && trustedDir(base, 0, 0022) == nil {
		defer func() { runErr = errors.Join(runErr, writeStatus(base+"/plesk-status.json", result, runErr)) }()
	}
	policyPath := filepath.Join(configDir, part+".json")
	data, e := trustedRead(policyPath, 8192)
	if errors.Is(e, fs.ErrNotExist) {
		return "manual", nil
	}
	var p policyFile
	if e != nil || trustedDir(configDir, 0, 0022) != nil || strict(data, &p) != nil || p.validate(part) != nil {
		return "", errPolicy
	}
	if p.Mode != "private" {
		return p.Mode, nil
	}
	rootPath := filepath.Join(configDir, part+".root.json")
	root, e := trustedRead(rootPath, maxMetadata)
	if e != nil || checkRoot(root) != nil {
		return "manual", errTrust
	}
	state := filepath.Join(base, part+"-state")
	if part == "plesk" {
		state = base + "/plesk"
	}
	i := installer{state: state, active: base + "/rules/active.json", policy: p, panel: pleskCLI{}, consent: func() bool {
		fresh, e := trustedRead(policyPath, 8192)
		anchor, err := trustedRead(rootPath, maxMetadata)
		return e == nil && err == nil && bytes.Equal(fresh, data) && bytes.Equal(anchor, root) && synchronized()
	}}
	if op == "status" {
		j, e := i.load()
		if e != nil {
			return "", e
		}
		if j.Stage == "" {
			return "private (awaiting initial check)", nil
		}
		return fmt.Sprintf("private %s %s-%d at %s", j.Stage, j.Highest.Version, j.Highest.Release, j.At.Format(time.RFC3339)), nil
	}
	if !synchronized() {
		return "", errClock
	}
	bundle := filepath.Join(spool, part+".bundle")
	if op == "fetch" {
		if os.Geteuid() == 0 || trustedDir(spool, os.Geteuid(), 0077) != nil {
			return "", errUnsafe
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		v, e := capture(p, root, p.remote(ctx), bundle)
		if e != nil {
			return "", e
		}
		return "staged" + expiryWarning(v, time.Now()), nil
	}
	if os.Geteuid() != 0 || trustedDir(base, 0, 0022) != nil || trustedDir(state, 0, 0077) != nil || part == "rules" && trustedDir(base+"/rules", 0, 0022) != nil {
		return "", errUnsafe
	}
	return i.offline(bundle, root, op == "recover")
}

// Expose no signing information or installation details to the panel.
func writeStatus(path, result string, runErr error) error {
	mode, state := "manual", "error"
	switch {
	case errors.Is(runErr, errHalted):
		mode, state = "private", "paused"
	case runErr != nil:
	case result == "manual" || result == "catalog":
		mode, state = result, "managed"
	case strings.HasPrefix(result, "active"):
		mode, state = "private", "active"
	case strings.HasPrefix(result, "pending") || result == "repair-approved":
		mode, state = "private", "pending"
	}
	raw, e := json.Marshal(map[string]any{"v": 1, "mode": mode, "state": state, "at": time.Now().Unix()})
	if e != nil {
		return e
	}
	return atomicWrite(path, raw, 0644)
}
