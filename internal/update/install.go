package update

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"time"

	"nps/internal/policy"
)

var (
	errHalted = errors.New("installation paused, inspect locally and recover")
	errClock  = errors.New("clock unsynchronized or moving backwards")
)

type journal struct {
	Stage     string    `json:"stage"`
	At        time.Time `json:"at"`
	Highest   Build     `json:"highest"`
	SHA256    string    `json:"sha256"`
	Installed Build     `json:"installed"`
	Previous  Build     `json:"previous"`
	Backup    settings  `json:"settings"`
}

type installer struct {
	state   string
	active  string
	policy  policyFile
	panel   panel
	consent func() bool
}

func (i installer) file(name string) string { return filepath.Join(i.state, name) }

func (i installer) record(j journal, step string) error {
	j.Stage = step
	j.At = time.Now().UTC()
	raw, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return atomicWrite(i.file("journal.json"), raw, 0600)
}
func (i installer) load() (journal, error) {
	var j journal
	raw, err := readRegular(i.file("journal.json"), 4096)
	if errors.Is(err, fs.ErrNotExist) {
		return j, nil
	}
	if err != nil || strict(raw, &j) != nil || !j.Highest.valid() || len(j.SHA256) != 64 || j.At.IsZero() {
		return journal{}, errHalted
	}
	if time.Now().Before(j.At) {
		return journal{}, errClock
	}
	switch j.Stage {
	case "verified", "applying", "failed", "active", "repair":
		return j, nil
	}
	return journal{}, errHalted
}

func (i installer) apply(v verified, recoverOnly bool) (string, error) {
	j, err := i.load()
	if err != nil {
		return "", err
	}
	if i.policy.Mode != "private" || i.policy.Component != v.Component || !v.valid(v.Component) || !i.consent() {
		return "", errPolicy
	}
	if v.digest != fmt.Sprintf("%x", sha256.Sum256(v.data)) {
		return "", errTrust
	}
	if j.Highest.valid() && (v.Build.before(j.Highest) || v.Build == j.Highest && j.SHA256 != v.digest) {
		return "", errCompatibility
	}
	paused := j.Stage == "applying" || j.Stage == "failed"
	if paused && !recoverOnly {
		return "", errHalted
	}
	if recoverOnly && !paused {
		return "", errPolicy
	}
	if !v.expires.After(time.Now()) {
		return "", errTrust
	}

	if v.Component == "rules" {
		if policy.VerifyRules(v.data) != nil {
			return "", errPackage
		}
		raw, e := readRegular(i.active, 1024)
		if e != nil && !errors.Is(e, fs.ErrNotExist) {
			return "", e
		}
		if bytes.Equal(raw, v.data) {
			j.Highest, j.Installed, j.SHA256 = v.Build, v.Build, v.digest
			return "active", i.record(j, "active")
		}
		if recoverOnly {
			// A rules write is an atomic rename. Retry is safe only when the old
			// validated data is still present or the first write never happened.
			if raw != nil && policy.VerifyRules(raw) != nil || raw == nil && j.Installed.valid() {
				return "", errHalted
			}
			return "pending", i.record(j, "verified")
		}
	} else {
		h, e := i.panel.inspect()
		if e != nil || !h.compatible(v.Target, i.policy.TestedOn) {
			return "", errHealth
		}
		expected := i.policy.Initial
		if j.Installed.valid() {
			expected = j.Installed
		}
		if h.Build != expected && !(recoverOnly && h.Build == j.Highest) {
			return "", errCompatibility
		}
		if h.Build == v.Build {
			j.Highest, j.Installed, j.SHA256 = v.Build, v.Build, v.digest
			return "active", i.record(j, "active")
		}
		if !h.Build.before(v.Build) {
			return "", errCompatibility
		}
		if recoverOnly {
			if (h.Build != j.Previous && h.Build != j.Highest) || h.Settings != j.Backup || !j.Highest.before(v.Build) {
				return "", errHalted
			}
			// A failed attempt can only be followed by a higher signed repair.
			j.Highest, j.SHA256, j.Installed = v.Build, v.digest, h.Build
			return "repair-approved", i.record(j, "repair")
		}
		j.Previous, j.Backup = h.Build, h.Settings
	}
	j.Highest, j.SHA256 = v.Build, v.digest
	if err = i.record(j, "verified"); err != nil {
		return "", err
	}
	if !slices.Contains(i.policy.WindowUTC, time.Now().UTC().Hour()) {
		return "pending", nil
	}
	if v.Component == "plesk" {
		if err = atomicWrite(i.file("nps.zip"), v.data, 0600); err != nil {
			return "", err
		}
		local, e := readRegular(i.file("nps.zip"), maxZip)
		if e != nil || !bytes.Equal(local, v.data) || checkZIP(local, v.Target) != nil {
			return "", errPackage
		}
		current, e := i.panel.inspect()
		if e != nil || !current.compatible(v.Target, i.policy.TestedOn) || current.Build != j.Previous || current.Settings != j.Backup {
			return "", errHealth
		}
	}
	if !i.consent() || !v.expires.After(time.Now()) || !slices.Contains(i.policy.WindowUTC, time.Now().UTC().Hour()) {
		return "", errPolicy
	}
	// Write intent before invoking a non-idempotent vendor installer.
	if err = i.record(j, "applying"); err != nil {
		return "", err
	}
	if v.Component == "plesk" {
		err = i.panel.upgrade()
		if err == nil {
			h, e := i.panel.inspect()
			if e != nil || !h.compatible(v.Target, i.policy.TestedOn) || h.Build != v.Build || h.Settings != j.Backup {
				err = errHealth
			}
		}
	} else {
		err = atomicWrite(i.active, v.data, 0644)
	}
	if err != nil {
		return "", errors.Join(errHalted, i.record(j, "failed"))
	}
	j.Installed = v.Build
	return "active", i.record(j, "active")
}
