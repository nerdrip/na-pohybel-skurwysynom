package hub

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nps/internal/hub/private"
)

func TestWithdrawRelayConsent(t *testing.T) {
	dir := t.TempDir()
	must(t, ApplyRelayConsent(dir, false, false))
	if _, e := os.Lstat(filepath.Join(dir, "remote.db")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("disabled route created a database")
	}
	// Start with the original on-disk schema and a previously queued event.
	db, e := private.DB(dir, "remote.db", false, `
 CREATE TABLE identity(host TEXT PRIMARY KEY, cert TEXT NOT NULL, beat INTEGER DEFAULT 0);
 CREATE TABLE pending(seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, body BLOB NOT NULL);`)
	must(t, e)
	_, e = db.Exec("INSERT INTO identity VALUES(?,?,72)", testHost, "fixture")
	must(t, e)
	event := fact()
	event.Source = strings.Repeat("a", 64)
	event.Package = strings.Repeat("b", 64)
	raw, e := json.Marshal(event)
	must(t, e)
	_, e = db.Exec("INSERT INTO pending(id,body) VALUES(?,?)", event.ID, raw)
	must(t, e)
	must(t, db.Close())
	must(t, ApplyRelayConsent(dir, true, true))
	must(t, ApplyRelayConsent(dir, true, false))
	must(t, ApplyRelayConsent(dir, true, true))
	db, e = private.DB(dir, "remote.db", false, senderDDL)
	must(t, e)
	var body []byte
	must(t, db.QueryRow("SELECT body FROM pending WHERE seq=1").Scan(&body))
	event.Source, event.Package = "", ""
	var got Event
	must(t, private.Decode(body, &got))
	if got != event {
		t.Fatal("alias withdrawal lost the event or retained aliases")
	}
	must(t, db.Close())
	must(t, ApplyRelayConsent(dir, false, false))
	must(t, ApplyRelayConsent(dir, false, false))
	must(t, ApplyRelayConsent(dir, true, true))
	db, e = private.DB(dir, "remote.db", false, senderDDL)
	must(t, e)
	defer db.Close()
	var pending, revoked, beat int
	must(t, db.QueryRow("SELECT (SELECT count(*) FROM pending),(SELECT count(*) FROM cancelled),beat FROM identity").Scan(&pending, &revoked, &beat))
	if pending != 0 || revoked != 1 || beat != 72 {
		t.Fatal("revocation replayed old records or reset identity")
	}
	c := Client{db: db}
	event.ID = "new"
	must(t, c.Enqueue(event))
	var seq int
	must(t, db.QueryRow("SELECT seq FROM pending").Scan(&seq))
	if seq != 2 {
		t.Fatal("sequence reset")
	}
}

func TestRedactedReplayAfterLostAcknowledgement(t *testing.T) {
	_, client, _ := fixturePKI(t)
	h, e := Open(t.TempDir(), false)
	must(t, e)
	defer h.Close()
	h.now = func() time.Time { return time.Unix(epoch, 0) }
	must(t, h.Pair(tenant, client.Cert, client.CA))
	config, e := client.load(false)
	must(t, e)
	leaf, e := x509.ParseCertificate(config.Certificates[0].Certificate[0])
	must(t, e)
	at := epoch
	ok := true
	must(t, h.accept(t.Context(), leaf, envelope{Seq: 1, Healthy: &ok, Sent: &at}, at))
	ev := fact()
	ev.Source = strings.Repeat("a", 64)
	send := func() error { return h.accept(t.Context(), leaf, envelope{Seq: 1, Event: &ev}, at) }
	must(t, send())
	ev.Source = strings.Repeat("b", 64)
	if send() == nil {
		t.Fatal("changed alias accepted")
	}
	ev.Source = ""
	must(t, send())
	ev.Count++
	if send() == nil {
		t.Fatal("changed observation accepted")
	}
	alerts, e := h.AlertHistory(tenant)
	must(t, e)
	if len(alerts) != 1 {
		t.Fatal("redacted replay generated a duplicate alert")
	}
}

func TestNtfyWithdrawalAndTemporaryFailure(t *testing.T) {
	for _, mode := range []string{"disabled", "changed_topic", "transient"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			h, e := Open(dir, false)
			must(t, e)
			now := epoch
			h.now = func() time.Time { return time.Unix(now, 0) }
			route := &Route{Org: tenant, Destination: Destination{Address: "127.0.0.1:443", URLFile: write(t, filepath.Join(dir, "topic"), []byte("https://ntfy.invalid/lab"))}, TokenFile: write(t, filepath.Join(dir, "token"), []byte("fixture-only"))}
			_, e = h.db.Exec("INSERT INTO hosts(host,org,last) VALUES(?,?,?)", testHost, tenant, now-180)
			must(t, e)
			must(t, h.Tick())
			calls := 0
			transport := sender(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Path != "/lab" {
					t.Fatal("sent to changed topic")
				}
				status := 503
				if calls > 1 {
					status = 204
				}
				return &http.Response{StatusCode: status, Body: http.NoBody}, nil
			})
			flush := func(r *Route) error { return h.Flush(t.Context(), io.Discard, r, transport) }
			if flush(route) == nil || calls != 1 {
				t.Fatal("expected queued retry")
			}
			must(t, h.Close())
			h, e = Open(dir, false)
			must(t, e)
			defer h.Close()
			now += 60
			h.now = func() time.Time { return time.Unix(now, 0) }
			switch mode {
			case "disabled":
				must(t, flush(nil))
			case "changed_topic":
				write(t, route.URLFile, []byte("https://ntfy.invalid/changed"))
			case "transient":
				original := route.URLFile
				route.URLFile = filepath.Join(dir, "missing")
				if flush(route) == nil {
					t.Fatal("missing destination")
				}
				route.URLFile = original
			}
			must(t, flush(route))
			var result int
			must(t, h.db.QueryRow("SELECT delivered FROM alerts").Scan(&result))
			if mode == "transient" {
				if calls != 2 || result != 1 {
					t.Fatal("temporary outage discarded retry")
				}
			} else if calls != 1 || result != -1 {
				t.Fatal("withdrawn alert was resent")
			}
			alerts, e := h.AlertHistory(tenant)
			must(t, e)
			if len(alerts) != 1 {
				t.Fatal("lost local alert")
			}
		})
	}
}
