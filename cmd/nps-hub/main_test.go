package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nps/internal/ai"
	"nps/internal/hub"
)

func TestLocalReportsAndPreview(t *testing.T) {
	dir := t.TempDir()
	const host = "11111111111111111111111111111111"
	r, e := hub.Open(dir, false)
	if e != nil {
		t.Fatal(e)
	}
	if e = r.Close(); e != nil {
		t.Fatal(e)
	}
	db, e := sql.Open("sqlite", filepath.Join(dir, "hub.db"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec("INSERT INTO hosts(host,org,last) VALUES(?, 'lab', 100)", host); e != nil {
		t.Fatal(e)
	}
	for i, id := range []string{"event-one", "reminder"} {
		event := hub.Event{ID: id, Incident: "example-incident", Revision: 1, Rule: "AUTH-01", At: 100, Count: 1, Severity: "high", Evidence: strings.Repeat("a", 64)}
		body, _ := json.Marshal(event)
		if _, e = db.Exec("INSERT INTO events VALUES(?,?,?,'fixture',101,?,?)", host, id, event.Incident, i+1, body); e != nil {
			t.Fatal(e)
		}
	}
	db.Close()
	args := []string{"-state", dir, "-org", "lab", "-host", host, "-incident", "example-incident"}
	invoke := func(cmd string, extra ...string) string {
		t.Helper()
		var out bytes.Buffer
		if e := run(t.Context(), append(append([]string{cmd}, args...), extra...), &out); e != nil {
			t.Fatal(cmd, e)
		}
		return out.String()
	}
	for _, s := range []struct{ lang, want string }{{"pl", "Brak potwierdzonych działań"}, {"en", "No actions confirmed"}} {
		if !strings.Contains(invoke("report", "-lang", s.lang), s.want) {
			t.Fatal("unconfirmed action")
		}
	}
	invoke("confirm", "-action", "package_verified")
	if !strings.Contains(invoke("report", "-lang", "en"), "Package verified") {
		t.Fatal("missing confirmation")
	}
	policy := ai.Policy{Org: "lab", Host: host, Locale: "en"}
	data, _ := json.Marshal(policy)
	path := filepath.Join(dir, "policy")
	if e = os.WriteFile(path, data, 0600); e != nil {
		t.Fatal(e)
	}
	var preview struct {
		Projection ai.Projection
		Approval   string
	}
	if e = json.Unmarshal([]byte(invoke("preview", "-policy", path)), &preview); e != nil {
		t.Fatal(e)
	}
	if len(preview.Projection.Events) != 1 || preview.Approval != policy.Digest() {
		t.Fatal("projection mismatch")
	}
	if _, e = os.Stat(filepath.Join(dir, "quota.db")); !os.IsNotExist(e) {
		t.Fatal("preview touched ledger")
	}
}
