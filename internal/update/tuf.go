// Package update implements the two independent verification passes used
// by the unprivileged downloader and offline NPS installer.
package update

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"nps/internal/normalize"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

const (
	maxMetadata = 256 << 10
	maxBundle   = 32 << 20
	maxRoots    = 16
)

var (
	errTrust         = errors.New("update metadata rejected")
	errCompatibility = errors.New("target incompatible, changed or older")
	versionPattern   = regexp.MustCompile("^(0|[1-9][0-9]{0,5})[.](0|[1-9][0-9]{0,5})[.](0|[1-9][0-9]{0,5})$")
	repoPath         = regexp.MustCompile("^([1-9][0-9]{0,12}[.](root|snapshot|targets)[.]json|timestamp[.]json|targets/[a-f0-9]{64}[.](nps[.]zip|rules[.]json))$")
	names            = map[string]string{"plesk": "nps.zip", "rules": "rules.json"}
)

type Build struct {
	Version string `json:"version"`
	Release int    `json:"release"`
}

func (b Build) valid() bool {
	return versionPattern.MatchString(b.Version) && b.Release > 0 && b.Release < 1000000000
}

// Compare only canonical X.Y.Z versions and positive releases.
func (b Build) before(other Build) bool {
	a, c := strings.Split(b.Version, "."), strings.Split(other.Version, ".")
	for i, s := range a {
		n, _ := strconv.Atoi(s)
		m, _ := strconv.Atoi(c[i])
		if n != m {
			return n < m
		}
	}
	return b.Release < other.Release
}

type Target struct {
	Build
	Component   string `json:"component"`
	Channel     string `json:"channel"`
	Arch        string `json:"arch"`
	MinPlesk    string `json:"min_plesk"`
	MinPHP      string `json:"min_php"`
	ProtocolMin int    `json:"protocol_min"`
	ProtocolMax int    `json:"protocol_max"`
	Migration   int    `json:"migration"`
	MinSafe     Build  `json:"min_safe"`
}
type verified struct {
	Target
	data    []byte
	digest  string
	expires time.Time
}

func (t Target) valid(part string) bool {
	if t.Component != part || t.Channel != "stable" || t.Arch != runtime.GOARCH || !t.Build.valid() || !t.MinSafe.valid() || t.Build.before(t.MinSafe) ||
		t.Migration != 1 || t.ProtocolMin != 1 || t.ProtocolMax < 1 {
		return false
	}
	if part == "rules" {
		return t.MinPlesk == "" && t.MinPHP == ""
	}
	return part == "plesk" && versionPattern.MatchString(t.MinPlesk) && versionPattern.MatchString(t.MinPHP)
}

func strict(data []byte, v any) error {
	if normalize.Strict(data, v) != nil {
		return errTrust
	}
	return nil
}

// Store only top-level roles. A separate cache for each channel is writable
// by the installer only. Persist rotations even if later steps fail.
type cache string

func (c cache) role(name string) (string, error) {
	switch name {
	case "root", "targets", "snapshot", "timestamp":
		return filepath.Join(string(c), name+".json"), nil
	}
	return "", errTrust
}
func (c cache) Load(_ context.Context, name string) ([]byte, error) {
	path, err := c.role(name)
	if err != nil {
		return nil, err
	}
	return readRegular(path, maxMetadata)
}
func (c cache) Persist(_ context.Context, name string, b []byte) error {
	path, err := c.role(name)
	if err != nil {
		return err
	}
	return atomicWrite(path, b, 0600)
}

// Reject changes to NPS's stricter repository profile, including sharing
// signing material across roles or silently reducing the offline threshold.
func checkRoot(raw []byte) error {
	root, err := metadata.Root().FromBytes(raw)
	if err != nil || !root.Signed.ConsistentSnapshot || len(root.Signed.Roles) != 4 {
		return errTrust
	}
	used := map[string]bool{}
	for _, name := range metadata.TOP_LEVEL_ROLE_NAMES {
		role := root.Signed.Roles[name]
		if role == nil || role.Threshold < 1 || len(role.KeyIDs) < role.Threshold || name == "root" && (len(role.KeyIDs) != 3 || role.Threshold != 2) {
			return errTrust
		}
		for _, id := range role.KeyIDs {
			key := root.Signed.Keys[id]
			if key == nil || key.Type != "ed25519" || key.Scheme != "ed25519" || used[strings.ToLower(key.Value.PublicKey)] {
				return errTrust
			}
			if canonical, err := key.ID(); err != nil || canonical != id {
				return errTrust
			}
			used[strings.ToLower(key.Value.PublicKey)] = true
		}
	}
	return nil
}

type proof map[string][]byte
type getFile func(name string, limit int64) ([]byte, error)

// The captured proof is untrusted. No filename from this map ever becomes
// a filesystem path. Only the TUF client requests files, in protocol order.
func (p proof) read(name string, limit int64) ([]byte, error) {
	data, ok := p[name]
	if !ok {
		return nil, &metadata.ErrDownloadHTTP{StatusCode: http.StatusNotFound}
	}
	if int64(len(data)) > limit {
		return nil, errTrust
	}
	return data, nil
}

type transport struct {
	origin   string
	get      getFile
	captured proof
	roots    int
}

func (t *transport) DownloadFile(raw string, limit int64, _ time.Duration) ([]byte, error) {
	path, ok := strings.CutPrefix(raw, t.origin+"/")
	cap := int64(maxMetadata)
	if strings.HasPrefix(path, "targets/") {
		cap = maxZip
	}
	if !ok || !repoPath.MatchString(path) || limit <= 0 || limit > cap {
		return nil, errTrust
	}
	data, err := t.get(path, limit)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || int64(len(data)) > limit {
		return nil, errTrust
	}
	if strings.HasSuffix(path, ".root.json") {
		t.roots++
		if t.roots > maxRoots || checkRoot(data) != nil {
			return nil, errTrust
		}
	}
	if t.captured != nil {
		t.captured[path] = data
	}
	return data, nil
}

// Verify a complete online TUF exchange. An offline install uses exactly
// the same client with a memory-only transport, never UnsafeLocalMode.
func verify(part string, root []byte, t *transport, state string) (verified, error) {
	var out verified
	name := names[part]
	if name == "" || checkRoot(root) != nil {
		return out, errTrust
	}
	cfg, err := config.New(t.origin, root)
	if err != nil {
		return out, errTrust
	}
	cfg.MaxDelegations = 0
	cfg.MaxRootRotations = maxRoots + 1
	cfg.RootMaxLength = maxMetadata
	cfg.SnapshotMaxLength = maxMetadata
	cfg.TargetsMaxLength = maxMetadata
	cfg.Fetcher = t
	cfg.DisableLocalCache = state == ""
	if state != "" {
		c := cache(state)
		if saved, e := c.Load(context.Background(), "root"); e == nil {
			if checkRoot(saved) != nil {
				return out, errTrust
			}
		} else if !errors.Is(e, fs.ErrNotExist) {
			return out, e
		}
		cfg.MetadataStore = c
	}
	client, err := updater.New(cfg)
	if err != nil || client.Refresh() != nil {
		return out, errTrust
	}
	set := client.GetTrustedMetadataSet()
	targets := set.Targets[metadata.TARGETS]
	// TUF may reuse cached metadata on equal versions. This deployment
	// profile additionally requires the entire staged proof to agree
	// byte-for-byte, even for roles satisfied from trusted local storage.
	if state != "" {
		for role, path := range map[string]string{
			"timestamp": "timestamp.json",
			"snapshot":  fmt.Sprintf("%d.snapshot.json", set.Snapshot.Signed.Version),
			"targets":   fmt.Sprintf("%d.targets.json", targets.Signed.Version),
		} {
			got, e := t.get(path, maxMetadata)
			saved, se := cache(state).Load(context.Background(), role)
			if e != nil || se != nil || !bytes.Equal(got, saved) {
				return out, errTrust
			}
		}
	}
	if targets.Signed.Delegations != nil {
		return out, errTrust
	}
	snapshot := set.Timestamp.Signed.Meta["snapshot.json"]
	listing := set.Snapshot.Signed.Meta["targets.json"]
	for _, f := range []*metadata.MetaFiles{snapshot, listing} {
		if f == nil || f.Length <= 0 || f.Length > maxMetadata || len(f.Hashes["sha256"]) != 32 {
			return out, errTrust
		}
	}
	out.expires = set.Timestamp.Signed.Expires
	for _, d := range []time.Time{set.Root.Signed.Expires, targets.Signed.Expires, set.Snapshot.Signed.Expires} {
		if d.Before(out.expires) {
			out.expires = d
		}
	}
	if !out.expires.After(time.Now()) {
		return out, errTrust
	}
	file, err := client.GetTargetInfo(name)
	if err != nil || file.Path != name || file.Length < 1 || file.Length > maxZip || len(file.Hashes["sha256"]) != 32 || file.Custom == nil {
		return out, errTrust
	}
	if strict(*file.Custom, &out.Target) != nil || !out.Target.valid(part) {
		return out, errCompatibility
	}
	// Keep the bytes in memory in both passes. Metadata stays in the
	// root-only cache. The verified target is staged with fsync + rename.
	cfg.DisableLocalCache = true
	_, data, err := client.DownloadTarget(file, "not-written", "")
	if err != nil {
		return out, errTrust
	}
	out.digest = fmt.Sprintf("%x", []byte(file.Hashes["sha256"]))
	out.data = data
	if part == "plesk" && checkZIP(data, out.Target) != nil {
		return out, errPackage
	}
	return out, nil
}
