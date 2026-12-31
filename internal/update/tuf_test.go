package update

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func plugin() Target {
	return Target{Build: Build{"0.1.0", 1}, Component: "plesk", Channel: "stable", Arch: "amd64", MinPlesk: "18.0.70", MinPHP: "8.1.0", ProtocolMin: 1, ProtocolMax: 1, Migration: 1, MinSafe: Build{"0.0.9", 1}}
}

type repository struct {
	root    *metadata.Metadata[metadata.RootType]
	signers map[string][]signature.Signer
}

func newRepo(t *testing.T, version int64) *repository {
	r := &repository{metadata.Root(time.Now().Add(365 * 24 * time.Hour)), map[string][]signature.Signer{}}
	r.root.Signed.Version = version
	r.root.Signed.ConsistentSnapshot = true
	for _, role := range []string{"root", "root", "root", "timestamp", "snapshot", "targets"} {
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		must(t, e)
		key, e := metadata.KeyFromPublicKey(pub)
		must(t, e)
		signer, e := signature.LoadSigner(priv, 0)
		must(t, e)
		must(t, r.root.Signed.AddKey(key, role))
		r.signers[role] = append(r.signers[role], signer)
	}
	r.root.Signed.Roles["root"].Threshold = 2
	for _, s := range r.signers["root"][:2] {
		_, e := r.root.Sign(s)
		must(t, e)
	}
	return r
}
func (r *repository) anchor(t *testing.T) []byte {
	b, e := r.root.ToBytes(false)
	must(t, e)
	return b
}
func link(raw []byte, version int64) *metadata.MetaFiles {
	h := sha256.Sum256(raw)
	return &metadata.MetaFiles{Version: version, Length: int64(len(raw)), Hashes: metadata.Hashes{"sha256": h[:]}}
}
func sign[T metadata.Roles](t *testing.T, m *metadata.Metadata[T], s signature.Signer) []byte {
	_, e := m.Sign(s)
	must(t, e)
	raw, e := m.ToBytes(false)
	must(t, e)
	return raw
}

func (r *repository) publish(t *testing.T, v Target, data []byte, n int64) proof {
	path := names[v.Component]
	target, e := metadata.TargetFile().FromBytes(path, data, "sha256")
	must(t, e)
	custom, e := json.Marshal(v)
	must(t, e)
	raw := json.RawMessage(custom)
	target.Custom = &raw
	targets := metadata.Targets(time.Now().Add(20 * 24 * time.Hour))
	targets.Signed.Version = n
	targets.Signed.Targets[path] = target
	targetsRaw := sign(t, targets, r.signers["targets"][0])
	snapshot := metadata.Snapshot(time.Now().Add(7 * 24 * time.Hour))
	snapshot.Signed.Version = n
	snapshot.Signed.Meta["targets.json"] = link(targetsRaw, n)
	snapshotRaw := sign(t, snapshot, r.signers["snapshot"][0])
	stamp := metadata.Timestamp(time.Now().Add(48 * time.Hour))
	stamp.Signed.Version = n
	stamp.Signed.Meta["snapshot.json"] = link(snapshotRaw, n)
	return proof{
		fmt.Sprintf("%d.targets.json", n):                       targetsRaw,
		fmt.Sprintf("%d.snapshot.json", n):                      snapshotRaw,
		"timestamp.json":                                        sign(t, stamp, r.signers["timestamp"][0]),
		fmt.Sprintf("targets/%x.%s", sha256.Sum256(data), path): data,
	}
}

// Materialize the complete local repository, including root.json, in the
// disposable test directory. Only the ephemeral signers stay in memory.
func (p proof) local(t *testing.T, anchor []byte) getFile {
	dir := t.TempDir()
	must(t, os.Mkdir(filepath.Join(dir, "targets"), 0700))
	must(t, os.WriteFile(filepath.Join(dir, "root.json"), anchor, 0600))
	for name, b := range p {
		if !repoPath.MatchString(name) {
			t.Fatal(name)
		}
		must(t, os.WriteFile(filepath.Join(dir, name), b, 0600))
	}
	return func(name string, limit int64) ([]byte, error) {
		if _, ok := p[name]; !ok {
			return p.read(name, limit)
		}
		return readRegular(filepath.Join(dir, name), limit)
	}
}

func TestMetadata(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRepo(t, 1)
		root := r.anchor(t)
		bundle := plugin()
		data := makeZip(t, bundle, nil)
		files := r.publish(t, bundle, data, 1)
		client := func(root []byte, src proof, dir string) error {
			_, e := verify("plesk", root, &transport{origin: "https://repo.example", get: src.read}, dir)
			return e
		}
		cache := t.TempDir()
		must(t, client(root, files, cache))
		must(t, client(root, files, cache))
		equivocation := r.publish(t, bundle, append(data, 0), 1)
		if client(root, equivocation, cache) == nil {
			t.Fatal("cache hid modified same-version metadata")
		}
		if e := client(root, newRepo(t, 1).publish(t, bundle, data, 2), ""); e == nil {
			t.Fatal("foreign keys accepted")
		}
		for _, name := range []string{"timestamp.json", "1.targets.json", "1.snapshot.json", "targets/"} {
			bad := r.publish(t, bundle, bytes.Clone(data), 1)
			for k, b := range bad {
				if strings.HasPrefix(k, name) {
					b[len(b)/2] ^= 1
				}
			}
			if client(root, bad, "") == nil {
				t.Fatal("mutated bytes accepted", name)
			}
		}
		other := r.publish(t, bundle, append(data, 0), 1)
		other["1.targets.json"] = files["1.targets.json"]
		if client(root, other, "") == nil {
			t.Fatal("mixed metadata accepted")
		}
		must(t, client(root, r.publish(t, bundle, data, 2), cache))
		if client(root, files, cache) == nil {
			t.Fatal("metadata rollback")
		}
		next := newRepo(t, 2)
		rotated := next.publish(t, bundle, data, 3)
		rotated["2.root.json"] = next.anchor(t)
		if client(root, rotated, cache) == nil {
			t.Fatal("new root lacks old threshold")
		}
		for _, s := range r.signers["root"][:2] {
			_, e := next.root.Sign(s)
			must(t, e)
		}
		rotated["2.root.json"] = next.anchor(t)
		must(t, client(root, rotated, cache))
		if client(root, r.publish(t, bundle, data, 4), cache) == nil {
			t.Fatal("revoked signer accepted")
		}
		r.root.Signatures = r.root.Signatures[:1]
		if client(r.anchor(t), files, "") == nil {
			t.Fatal("insufficient signatures")
		}
		r.root.Signed.Roles["root"].Threshold = 1
		if checkRoot(r.anchor(t)) == nil {
			t.Fatal("weak root policy")
		}
		time.Sleep(49 * time.Hour)
		if client(root, files, "") == nil || client(root, rotated, cache) == nil {
			t.Fatal("expired timestamp accepted")
		}
	})
}

func TestWrongTarget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		repo := newRepo(t, 1)
		valid := plugin()
		data := makeZip(t, valid, nil)
		for _, edit := range []func(*Target){
			func(v *Target) { v.Channel = "preview" },
			func(v *Target) { v.Arch = "unknown" },
			func(v *Target) { v.ProtocolMin = 2 },
			func(v *Target) { v.Migration = 2 },
			func(v *Target) { v.MinSafe = Build{"0.1.0", 2} },
			func(v *Target) { v.Release++ },
			func(v *Target) { v.MinPlesk = "18.0.57" },
			func(v *Target) { v.Component = "rules" },
		} {
			changed := valid
			edit(&changed)
			files := repo.publish(t, changed, data, 1)
			if _, e := verify("plesk", repo.anchor(t), &transport{origin: "https://repo.example", get: files.read}, ""); e == nil {
				t.Fatalf("invalid target accepted %+v", changed)
			}
		}
	})
}
