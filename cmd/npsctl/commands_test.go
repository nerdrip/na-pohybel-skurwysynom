package main

import (
	"nps/internal/normalize"
	"nps/internal/projection"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBundle(t *testing.T) {
	parent := t.TempDir()
	path := filepath.Join(parent, "evidence")
	v := projection.View{Version: "<script>alert(1)</script>"}
	if err := bundle(v, path); err != nil {
		t.Fatal(err)
	}
	if err := bundle(v, path); err == nil {
		t.Fatal("unexpected overwrite")
	}
	manifest, _ := os.ReadFile(filepath.Join(path, "SHA256SUMS"))
	for _, file := range []string{"report.json", "report.html"} {
		b, err := os.ReadFile(filepath.Join(path, file))
		if err != nil || !strings.Contains(string(manifest), normalize.Hash(string(b))+"  "+file) || strings.Contains(string(b), "<script>") {
			t.Fatal(file, err)
		}
	}
	if err := os.Symlink(parent, filepath.Join(parent, "link")); err != nil {
		t.Fatal(err)
	}
	if bundle(v, filepath.Join(parent, "link", "data")) == nil {
		t.Fatal("symlink")
	}
}
func TestInvalidArguments(t *testing.T) {
	for _, a := range [][]string{{"replay"}, {"replay", "--contract", "v2"}, {"tools", "invalid"}, {"--state"}} {
		if run(a) == nil {
			t.Fatal(a)
		}
	}
}
