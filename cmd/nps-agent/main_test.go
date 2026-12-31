package main

import (
	"encoding/json"
	"nps/internal/projection"
	"nps/internal/source"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDemo(t *testing.T) {
	d := filepath.Join(t.TempDir(), "demo")
	if err := demo(d); err != nil {
		t.Fatal(err)
	}
	if demo(d) == nil {
		t.Fatal("must not overwrite")
	}
	b, err := os.ReadFile(filepath.Join(d, "summary.json"))
	var v projection.View
	if err != nil || json.Unmarshal(b, &v) != nil || len(v.Cases) != 1 || v.Cases[0].Rule != "CORR-01" || v.Cases[0].State != "acknowledged" {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "192.0.2.") {
		t.Fatal("raw address")
	}
}
func TestOwned(t *testing.T) {
	d := t.TempDir()
	r, err := source.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	p := filepath.Join(d, "test")
	os.WriteFile(p, []byte("fixture"), 0600)
	if _, err = owned(r, "/test", true); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, 0644)
	if _, err = owned(r, "/test", true); err == nil {
		t.Fatal("readable secret")
	}
}
