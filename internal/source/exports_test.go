package source

import (
	"encoding/json"
	"fmt"
	"nps/internal/normalize"
	"strings"
	"testing"
	"time"
)

func TestConflictAndRedaction(t *testing.T) {
	r, put := fixtures(t)
	for id := range adapters {
		t.Run(id, func(t *testing.T) {
			c := Collector{Root: r, Host: "node.example", Boot: "a", Settings: Settings{Exports: []string{id}}}
			cur := Cursor{Sources: map[string]Health{}, Files: map[string]*fileCursor{}}
			p := sample{&c, &cur, 1700000000, nil}
			path := "/var/lib/nps-input/" + id + ".jsonl"
			put(path, `{"v":99,"extra":"TRAP"}`+"\n")
			p.exports()
			if cur.Sources[id].Dropped == 0 || cur.Sources[id].Status != "gap" {
				t.Fatal(id, cur.Sources[id])
			}
			raw, _ := json.Marshal(p.events)
			if strings.Contains(string(raw), "TRAP") {
				t.Fatal("secret in error event")
			}
		})
	}
	rec := `{"v":1,"id":"e","scope":"site-a","result":"detected","count":1,"payload":"TRAP"}`
	a, err := ParseExport("modsecurity", []byte(rec))
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseExport("imunify360", []byte(rec))
	if err != nil || a.Key != b.Key {
		t.Fatal("WAF conflict", a, b)
	}
}
func TestWAFObservationCannotSuppressAlert(t *testing.T) {
	for _, order := range [][]string{{"modsecurity", "imunify360"}, {"imunify360", "modsecurity"}} {
		r, put := fixtures(t)
		put("/var/lib/nps-input/modsecurity.jsonl", wafFixture+"\n")
		put("/var/lib/nps-input/imunify360.jsonl", `{"v":1,"id":"A1","scope":"TRAP","result":"detected","count":1}`+"\n")
		c := Collector{Root: r, Host: "node.example", Boot: "a", Settings: Settings{Exports: order}}
		cur := Cursor{Sources: map[string]Health{}, Files: map[string]*fileCursor{}}
		p := sample{&c, &cur, 1700000000, nil}
		p.exports()
		if len(p.events) != 2 || p.events[0].Kind == p.events[1].Kind || p.events[0].ID == p.events[1].ID {
			t.Fatal("observation and detection must survive in either order", order)
		}
		cur.Files = map[string]*fileCursor{}
		p.now++
		p.exports()
		if len(p.events) != 4 || p.events[0].ID != p.events[2].ID || p.events[1].ID != p.events[3].ID {
			t.Fatal("replayed exports must retain both identities")
		}
	}
}

func TestFileAndJournalFailover(t *testing.T) {
	r, put := fixtures(t)
	now := time.Unix(1700000000, 0).UTC()
	boot := strings.Repeat("a", 32)
	line := "Accepted password for root from 192.0.2.9 port 1111 ssh2"
	c := Collector{Root: r, Host: "node.example", Boot: boot, Settings: Settings{SSH: "auto"}}
	c.Journal = func(cur, host string, at int64) (string, []normalize.Event, error) {
		e, _ := SSH(line, "43", boot, host, "journald", at)
		return "cursor", []normalize.Event{e}, nil
	}
	p := sample{&c, &Cursor{Sources: map[string]Health{}, Files: map[string]*fileCursor{}}, now.Unix(), nil}
	p.ssh(now)
	if len(p.events) != 1 {
		t.Fatal("journal")
	}
	c.Journal = func(string, string, int64) (string, []normalize.Event, error) { return "", nil, ErrInvalid }
	put("/var/log/auth.log", fmt.Sprintf("%s node.example sshd[43]: %s\n", now.Format(time.RFC3339), line))
	p.ssh(now)
	if len(p.events) != 3 || p.events[1].Kind != "source.gap" || p.events[2].ID != p.events[0].ID {
		t.Fatal(p.events)
	}
}
