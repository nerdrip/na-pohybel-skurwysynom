package projection

import (
	"encoding/json"
	"nps/internal/source"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "view")
	v := View{V: 1, At: 100, Hub: "unconfigured", Updates: "manual", Version: "0.1.0", Sources: []source.Health{}, Channels: []Channel{}, Cases: []Incident{}, Tools: []source.Tool{}}
	if err := v.Publish(path); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	v.At = 200
	if err = v.Publish(path); err != nil {
		t.Fatal(err)
	}
	var old View
	if json.NewDecoder(f).Decode(&old) != nil || old.At != 100 {
		t.Fatal("not atomic")
	}
	s, _ := os.Stat(path)
	if s.Mode().Perm() != 0640 {
		t.Fatal(s.Mode())
	}
	v.Version = strings.Repeat("x", 2<<20)
	if v.Publish(path) == nil {
		t.Fatal("oversized")
	}
	b, _ := os.ReadFile(path)
	if json.Unmarshal(b, &old) != nil || old.At != 200 {
		t.Fatal("lost previous")
	}
}
