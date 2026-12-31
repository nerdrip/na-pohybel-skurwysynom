// Package hub implements a one-way, certificate-bound event and heartbeat protocol.
package hub

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sync/atomic"
	"time"

	"nps/internal/hub/private"
)

// Event contains rule facts only. IDs are locally generated, never log strings.
type Event struct {
	ID       string `json:"id"`
	Incident string `json:"incident"`
	Revision int64  `json:"revision"`
	At       int64  `json:"at"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Source   string `json:"source,omitempty"`
	Package  string `json:"package,omitempty"`
	Evidence string `json:"evidence,omitempty"`
	Count    int64  `json:"count"`
}

var (
	identifier = regexp.MustCompile("^[A-Za-z0-9_-]{1,96}$")
	digest     = regexp.MustCompile("^[a-f0-9]{64}$")
	hostID     = regexp.MustCompile("^[a-f0-9]{32}$")
	ruleID     = regexp.MustCompile("^[A-Z]{2,16}-[0-9]{2}$")
	invalid    = private.Invalid
)

func (e Event) valid() bool {
	return identifier.MatchString(e.ID) && identifier.MatchString(e.Incident) && ruleID.MatchString(e.Rule) &&
		e.Revision > 0 && e.At >= 0 && e.At < 253402300800 && e.Count > 0 && e.Count <= 1_000_000_000 &&
		(e.Source == "" || digest.MatchString(e.Source)) && (e.Package == "" || digest.MatchString(e.Package)) &&
		(e.Evidence == "" || digest.MatchString(e.Evidence)) &&
		(e.Severity == "low" || e.Severity == "medium" || e.Severity == "high" || e.Severity == "critical")
}

type envelope struct {
	Version int    `json:"version"`
	Seq     int64  `json:"seq"`
	Event   *Event `json:"event,omitempty"`
	Sent    *int64 `json:"sent,omitempty"`
	Healthy *bool  `json:"healthy,omitempty"`
}
type TLSFiles struct {
	CA   string `json:"ca"`
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

func roots(path string) (*x509.CertPool, error) {
	d, e := private.Read(path, false)
	p := x509.NewCertPool()
	if e != nil || !p.AppendCertsFromPEM(d) {
		return nil, invalid
	}
	return p, nil
}
func (c TLSFiles) load(server bool) (*tls.Config, error) {
	p, e := roots(c.CA)
	if e != nil {
		return nil, e
	}
	pub, e := private.Read(c.Cert, false)
	if e != nil {
		return nil, e
	}
	key, e := private.Read(c.Key, true)
	if e != nil {
		return nil, e
	}
	pair, e := tls.X509KeyPair(pub, key)
	if e != nil {
		return nil, invalid
	}
	t := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
	if server {
		t.ClientCAs = p
		t.ClientAuth = tls.RequireAndVerifyClientCert
		t.SessionTicketsDisabled = true
	} else {
		t.RootCAs = p
	}
	return t, nil
}

type ClientConfig struct {
	Version int    `json:"version"`
	Address string `json:"address"` // IP:port, also checked against server IP SAN.
	TLSFiles
}
type Client struct {
	db          *sql.DB
	http        *http.Client
	endpoint    string
	wake        chan struct{}
	firstSample chan struct{}
	sampled     atomic.Int64
	healthy     atomic.Bool
	now         func() time.Time
}

const senderDDL = `
 CREATE TABLE IF NOT EXISTS identity(host TEXT PRIMARY KEY, cert TEXT NOT NULL, beat INTEGER DEFAULT 0);
 CREATE TABLE IF NOT EXISTS pending(seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, body BLOB NOT NULL);
 CREATE TABLE IF NOT EXISTS cancelled(seq INTEGER PRIMARY KEY, id TEXT NOT NULL);
`

// ApplyRelayConsent runs before the sender starts. Explicit withdrawal is
// distinct from a transport failure: retain the sequence and audit IDs, but
// never revive withdrawn deliveries or aliases on a subsequent restart.
func ApplyRelayConsent(dir string, enabled, aliases bool) error {
	if enabled && aliases {
		return nil
	}
	if _, err := os.Lstat(filepath.Join(dir, "remote.db")); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	db, err := private.DB(dir, "remote.db", false, senderDDL)
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if enabled {
		_, err = tx.Exec(`UPDATE pending SET body=CAST(json_remove(CAST(body AS TEXT),'$.source','$.package') AS BLOB)
		 WHERE json_type(CAST(body AS TEXT),'$.source') IS NOT NULL OR json_type(CAST(body AS TEXT),'$.package') IS NOT NULL`)
	} else {
		_, err = tx.Exec(`INSERT INTO cancelled(seq,id) SELECT seq,id FROM pending; DELETE FROM pending`)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func fingerprint(cert *x509.Certificate) string {
	return fmt.Sprintf("%x", sha256.Sum256(cert.Raw))
}
func checkAddress(s string) bool {
	a, e := netip.ParseAddrPort(s)
	if e != nil {
		return false
	}
	ip := a.Addr().Unmap()
	return a.Port() != 0 && ip.Zone() == "" && (ip.IsGlobalUnicast() || ip.IsLoopback()) && !ip.IsLinkLocalUnicast() && s == a.String()
}

func OpenClient(configFile, stateDir string) (*Client, error) {
	var c ClientConfig
	if private.Config(configFile, &c) != nil || c.Version != 1 || !checkAddress(c.Address) {
		return nil, invalid
	}
	t, e := c.load(false)
	if e != nil {
		return nil, e
	}
	cert, e := x509.ParseCertificate(t.Certificates[0].Certificate[0])
	if e != nil || !hostID.MatchString(cert.Subject.CommonName) {
		return nil, invalid
	}
	if e = os.Mkdir(stateDir, 0700); e != nil && !errors.Is(e, os.ErrExist) {
		return nil, e
	}
	db, e := private.DB(stateDir, "remote.db", false, senderDDL)
	if e != nil {
		return nil, e
	}
	// Never replay another host's pending queue to a newly configured host.
	var id string
	if e = db.QueryRow("SELECT host FROM identity").Scan(&id); errors.Is(e, sql.ErrNoRows) {
		_, e = db.Exec("INSERT INTO identity(host,cert) VALUES(?,?)", cert.Subject.CommonName, fingerprint(cert))
	} else if e == nil && id != cert.Subject.CommonName {
		e = invalid
	}
	if e != nil {
		db.Close()
		return nil, e
	}
	return &Client{db: db, endpoint: "https://" + c.Address + "/v1/append", wake: make(chan struct{}, 1), firstSample: make(chan struct{}, 1), now: time.Now,
		http: &http.Client{Timeout: 10 * time.Second, CheckRedirect: noRedirect, Transport: &http.Transport{TLSClientConfig: t, MaxResponseHeaderBytes: 4096, DisableKeepAlives: true}}}, nil
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
func (c *Client) Close() error                        { c.http.CloseIdleConnections(); return c.db.Close() }
func (c *Client) SetHealthy(ok bool) {
	c.healthy.Store(ok)
	c.sampled.Store(c.now().Unix())
	select {
	case c.firstSample <- struct{}{}:
	default:
	}
}

func (c *Client) Enqueue(ev Event) error {
	if ev.Count == 0 {
		ev.Count = 1
	}
	if !ev.valid() {
		return invalid
	}
	b, e := json.Marshal(ev)
	if e != nil {
		return e
	}
	// A full queue is backpressure. The agent must retain the source outbox item.
	res, e := c.db.Exec(`INSERT OR IGNORE INTO pending(id,body) SELECT ?,? WHERE (SELECT COUNT(*) FROM pending)<100000`, ev.ID, b)
	if e != nil {
		return e
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var prior []byte
		if c.db.QueryRow("SELECT body FROM pending WHERE id=?", ev.ID).Scan(&prior) != nil || !bytes.Equal(prior, b) {
			return errors.New("remote delivery queue full or conflicting event")
		}
	}
	select {
	case c.wake <- struct{}{}:
	default:
	}
	return nil
}
func (c *Client) post(ctx context.Context, p envelope) error {
	p.Version = 1
	body, e := json.Marshal(p)
	if e != nil {
		return e
	}
	req, e := http.NewRequestWithContext(ctx, "POST", c.endpoint, bytes.NewReader(body))
	if e != nil {
		return invalid
	}
	req.Header.Set("Content-Type", "application/json")
	r, e := c.http.Do(req)
	if e != nil {
		return errors.New("hub unavailable")
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusNoContent {
		return errors.New("hub did not acknowledge")
	}
	return nil
}

func (c *Client) beat(ctx context.Context) error {
	var seq int64
	if e := c.db.QueryRow("UPDATE identity SET beat=beat+1 RETURNING beat").Scan(&seq); e != nil {
		return e
	}
	ts, ok := c.now().Unix(), c.healthy.Load()
	if age := ts - c.sampled.Load(); age > 90 || age < 0 {
		ok = false
	}
	return c.post(ctx, envelope{Seq: seq, Sent: &ts, Healthy: &ok})
}
func (c *Client) sendNext(ctx context.Context) error {
	var seq int64
	var b []byte
	if e := c.db.QueryRow("SELECT seq,body FROM pending ORDER BY seq LIMIT 1").Scan(&seq, &b); e != nil {
		return e
	}
	var ev Event
	if private.Decode(b, &ev) != nil || !ev.valid() {
		return invalid
	}
	if e := c.post(ctx, envelope{Seq: seq, Event: &ev}); e != nil {
		return e
	}
	_, e := c.db.Exec("DELETE FROM pending WHERE seq=?", seq)
	return e
}
func backoff(attempt int) time.Duration {
	ceiling := min(1800, 10<<min(attempt, 8))
	return time.Duration(5+rand.IntN(ceiling-4)) * time.Second
}

// Run keeps heartbeats independent from the persistent FIFO. Stale heartbeats
// are never queued or replayed after reconnection.
func (c *Client) Run(ctx context.Context) {
	// Avoid a spurious loss alert before the first poll. A completely stalled
	// source still produces a degraded heartbeat after ten seconds.
	select {
	case <-ctx.Done():
		return
	case <-c.firstSample:
	case <-time.After(10 * time.Second):
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for ctx.Err() == nil {
			if c.beat(ctx) != nil && ctx.Err() == nil {
				log.Print("hub: heartbeat failed")
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	defer func() { <-done }()
	attempts := 0
	for ctx.Err() == nil {
		e := c.sendNext(ctx)
		if e == nil {
			attempts = 0
			continue
		}
		if errors.Is(e, sql.ErrNoRows) {
			select {
			case <-ctx.Done():
				return
			case <-c.wake:
			}
			continue
		}
		if ctx.Err() != nil {
			return
		}
		log.Print("hub: event remains queued")
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff(attempts)):
		}
		attempts++
	}
}
