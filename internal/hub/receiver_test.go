package hub

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"nps/internal/hub/private"
)

const testHost = "11111111111111111111111111111111"
const hostB = "22222222222222222222222222222222"
const tenant = "lab"
const epoch int64 = 1767225600

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func write(t *testing.T, p string, b []byte) string {
	t.Helper()
	must(t, os.WriteFile(p, b, 0600))
	return p
}
func fixturePKI(t *testing.T) (TLSFiles, TLSFiles, TLSFiles) {
	t.Helper()
	dir := t.TempDir()
	now := time.Unix(epoch, 0)
	caPub, caKey, e := ed25519.GenerateKey(rand.Reader)
	must(t, e)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture.invalid"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, root, root, caPub, caKey)
	must(t, e)
	caPath := write(t, filepath.Join(dir, "ca"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	makeLeaf := func(cn string, serial int64, usage x509.ExtKeyUsage) TLSFiles {
		pub, key, e := ed25519.GenerateKey(rand.Reader)
		must(t, e)
		cert := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		if usage == x509.ExtKeyUsageServerAuth {
			cert.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		der, e := x509.CreateCertificate(rand.Reader, cert, root, pub, caKey)
		must(t, e)
		pk, e := x509.MarshalPKCS8PrivateKey(key)
		must(t, e)
		dir := t.TempDir()
		return TLSFiles{caPath, write(t, filepath.Join(dir, cn), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), write(t, filepath.Join(dir, cn+".key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))}
	}
	return makeLeaf("hub.example", 2, x509.ExtKeyUsageServerAuth), makeLeaf(testHost, 3, x509.ExtKeyUsageClientAuth), makeLeaf(testHost, 4, x509.ExtKeyUsageClientAuth)
}

type fixture struct {
	*Receiver
	client             TLSFiles
	next               TLSFiles
	state, config, dir string
	ts                 atomic.Int64
}

func setup(t *testing.T) *fixture {
	t.Helper()
	server, client, next := fixturePKI(t)
	f := &fixture{client: client, next: next, state: t.TempDir(), dir: t.TempDir()}
	f.ts.Store(epoch)
	var e error
	f.Receiver, e = Open(f.state, false)
	must(t, e)
	f.Receiver.now = func() time.Time { return time.Unix(f.ts.Load(), 0) }
	t.Cleanup(func() { f.Close() })
	s := httptest.NewUnstartedServer(f.Receiver)
	s.TLS, e = server.load(true)
	must(t, e)
	s.TLS.Time = f.Receiver.now
	s.StartTLS()
	t.Cleanup(s.Close)
	config, e := json.Marshal(ClientConfig{1, s.Listener.Addr().String(), client})
	must(t, e)
	f.config = write(t, filepath.Join(f.dir, "config"), config)
	return f
}
func (f *fixture) open(t *testing.T) *Client {
	t.Helper()
	c, e := OpenClient(f.config, f.dir)
	must(t, e)
	c.http.Transport.(*http.Transport).TLSClientConfig.Time = f.now
	c.now = f.now
	c.SetHealthy(true)
	t.Cleanup(func() { c.Close() })
	return c
}
func (f *fixture) pair(t *testing.T) { t.Helper(); must(t, f.Pair(tenant, f.client.Cert, f.client.CA)) }
func fact() Event {
	return Event{ID: "first", Incident: "incident", Revision: 1, At: epoch, Rule: "AUTH-01", Severity: "high", Count: 1}
}

func TestMTLSHeartbeatAndRevocation(t *testing.T) {
	f := setup(t)
	c := f.open(t)
	ctx := t.Context()
	if c.beat(ctx) == nil {
		t.Fatal("unpaired peer")
	}
	f.pair(t)
	if f.Pair(tenant, f.client.Cert, f.client.CA) == nil {
		t.Fatal("pairing reused")
	}
	must(t, c.beat(ctx))
	stale := epoch
	ok := true
	if c.post(ctx, envelope{Seq: 2, Sent: &stale, Healthy: &ok}) == nil {
		t.Fatal("replayed sequence")
	}
	f.ts.Store(epoch + 179)
	must(t, f.Tick())
	if c.post(ctx, envelope{Seq: 3, Sent: &stale, Healthy: &ok}) == nil {
		t.Fatal("stale heartbeat")
	}
	alerts, e := f.AlertHistory(tenant)
	must(t, e)
	if len(alerts) != 0 {
		t.Fatal(alerts)
	}
	f.ts.Store(epoch + 180)
	must(t, f.Tick())
	must(t, f.Tick())
	alerts, e = f.AlertHistory(tenant)
	must(t, e)
	if len(alerts) != 1 || alerts[0].Kind != "HEALTH-02" || alerts[0].Since != epoch {
		t.Fatal(alerts)
	}
	var metrics bytes.Buffer
	must(t, f.Metrics(&metrics, tenant))
	if !strings.Contains(metrics.String(), "nps_hosts_missing 1") || strings.Contains(metrics.String(), testHost) {
		t.Fatal(metrics.String())
	}
	f.ts.Add(1)
	c.SetHealthy(false)
	must(t, c.beat(ctx))
	f.ts.Add(60)
	must(t, c.beat(ctx))
	f.ts.Add(60)
	c.SetHealthy(true)
	must(t, c.beat(ctx))
	alerts, e = f.AlertHistory(tenant)
	must(t, e)
	if len(alerts) != 4 || alerts[0].Kind != "sources_restored" || alerts[1].Kind != "sources_unavailable" || alerts[2].Kind != "contact_restored" {
		t.Fatal(alerts)
	}
	must(t, f.Revoke(testHost))
	f.ts.Add(60)
	if c.beat(ctx) == nil {
		t.Fatal("revoked client accepted")
	}
	if f.Pair(tenant, f.client.Cert, f.client.CA) == nil {
		t.Fatal("revoked leaf enrolled again")
	}
	if f.Pair("other", f.client.Cert, f.client.CA) == nil {
		t.Fatal("host reassigned")
	}
	f.ts.Add(120)
	must(t, f.Tick())
	alerts, e = f.AlertHistory(tenant)
	must(t, e)
	if len(alerts) != 5 || alerts[0].Kind != "HEALTH-02" {
		t.Fatal(alerts)
	}
}

func TestExpiredPairAndCert(t *testing.T) {
	f := setup(t)
	c := f.open(t)
	f.pair(t)
	f.ts.Add(601)
	if c.beat(t.Context()) == nil {
		t.Fatal("expired grant")
	}
	f.ts.Add(7200)
	if c.beat(t.Context()) == nil {
		t.Fatal("expired certificate")
	}
}
func TestRotationPreservesQueueAndHistory(t *testing.T) {
	f := setup(t)
	original := f.open(t)
	f.pair(t)
	ctx := t.Context()
	must(t, original.beat(ctx))
	first := fact()
	must(t, original.Enqueue(first))
	must(t, original.sendNext(ctx))
	must(t, f.Revoke(testHost))
	f.ts.Add(60)
	next := fact()
	next.ID = "second"
	next.Revision = 2
	next.Rule = "FIM-01"
	must(t, original.Enqueue(next))
	if original.sendNext(ctx) == nil {
		t.Fatal("revoked client delivered")
	}
	var config ClientConfig
	must(t, private.Config(f.config, &config))
	config.TLSFiles = f.next
	b, e := json.Marshal(config)
	must(t, e)
	write(t, f.config, b)
	rotated := f.open(t)
	if rotated.beat(ctx) == nil {
		t.Fatal("new leaf is not preauthorized")
	}
	must(t, f.Pair(tenant, f.next.Cert, f.next.CA))
	must(t, rotated.beat(ctx))
	must(t, rotated.sendNext(ctx))
	if original.beat(ctx) == nil {
		t.Fatal("old certificate valid after rotation")
	}
	must(t, rotated.Enqueue(first))
	must(t, rotated.sendNext(ctx))
	history, e := f.History(tenant, testHost, "incident", 32)
	must(t, e)
	if len(history.Records) != 2 || history.Records[0].Issuer == history.Records[1].Issuer {
		t.Fatal("rotation attribution")
	}
	f.ts.Add(91)
	must(t, rotated.beat(ctx))
	alerts, e := f.AlertHistory(tenant)
	must(t, e)
	if len(alerts) == 0 || alerts[0].Kind != "sources_unavailable" {
		t.Fatal("stale poll not flagged")
	}
}
func TestQueueRestartAndLostAck(t *testing.T) {
	f := setup(t)
	c := f.open(t)
	ctx := t.Context()
	ev := fact()
	must(t, c.Enqueue(ev))
	if c.sendNext(ctx) == nil {
		t.Fatal("unpaired delivery")
	}
	must(t, c.Close())
	f.pair(t)
	c = f.open(t)
	must(t, c.beat(ctx))
	// Deliver but intentionally leave the sender's pending record intact.
	must(t, c.post(ctx, envelope{Seq: 1, Event: &ev}))
	must(t, c.sendNext(ctx))
	if !errors.Is(c.sendNext(ctx), sql.ErrNoRows) {
		t.Fatal("queue not drained")
	}
	ev.Severity = "critical"
	if c.post(ctx, envelope{Seq: 1, Event: &ev}) == nil {
		t.Fatal("same ID, different data")
	}
	ev.ID = "other"
	if c.post(ctx, envelope{Seq: 1, Event: &ev}) == nil {
		t.Fatal("old sequence")
	}
	ro, e := Open(f.state, true)
	must(t, e)
	defer ro.Close()
	hist, e := ro.History(tenant, testHost, "incident", 32)
	must(t, e)
	if len(hist.Records) != 1 || hist.Records[0].Received != epoch {
		t.Fatal(hist)
	}
	other, e := ro.History("other", testHost, "incident", 32)
	must(t, e)
	if len(other.Records) != 0 {
		t.Fatal("tenant leak")
	}
	a, e := ro.AlertHistory(tenant)
	must(t, e)
	if len(a) != 1 {
		t.Fatal("duplicate alert")
	}
	if f.Confirm(tenant, testHost, "incident", "arbitrary") == nil {
		t.Fatal("accepted arbitrary action")
	}
	must(t, f.Confirm(tenant, testHost, "incident", "access_reviewed"))
	for _, lang := range []string{"pl", "en"} {
		var buf bytes.Buffer
		must(t, ro.Report(&buf, tenant, testHost, "incident", lang))
		if !strings.Contains(buf.String(), "Abuse") || !strings.Contains(buf.String(), "AUTH-01") || strings.Contains(buf.String(), "Keys rotated") {
			t.Fatal(buf.String())
		}
	}
}

func TestFleet(t *testing.T) {
	a := fact()
	a.At = 0
	a.Source = strings.Repeat("a", 64)
	a.Package = strings.Repeat("f", 64)
	rows := []Record{}
	for i := range 10 {
		a.At = int64(i) * 86400
		rows = append(rows, Record{Host: testHost, Event: a})
	}
	a.At += 3600
	rows = append(rows, Record{Host: testHost, Event: a}, Record{Host: hostB, Event: a})
	signals := compare(rows)
	if len(signals) != 3 || signals[0].Type != "new_login_hour_utc" || signals[1].Type != "shared_source" || signals[2].Type != "same_package_change" {
		t.Fatal(signals)
	}
}

type sender func(*http.Request) (*http.Response, error)

func (s sender) RoundTrip(r *http.Request) (*http.Response, error) { return s(r) }

func TestNtfyAndExternalPulse(t *testing.T) {
	f := setup(t)
	f.pair(t)
	f.ts.Add(180)
	must(t, f.Tick())
	dir := t.TempDir()
	dest := Destination{Address: "127.0.0.1:443", URLFile: write(t, filepath.Join(dir, "url"), []byte("https://ntfy.invalid/nps"))}
	route := Route{Destination: dest, Org: tenant, TokenFile: write(t, filepath.Join(dir, "token"), []byte("fixture-only"))}
	n := 0
	stub := sender(func(r *http.Request) (*http.Response, error) {
		n++
		var body []byte
		if r.Body != nil {
			body, _ = io.ReadAll(r.Body)
		}
		if n < 3 {
			if strings.Contains(string(body), testHost) || !strings.Contains(string(body), "HEALTH-02") || r.Header.Get("Authorization") != "Bearer fixture-only" || r.Header.Get("Priority") != "5" {
				t.Fatal("privacy or priority")
			}
		} else if len(body) > 0 || r.Header.Get("Authorization") != "" {
			t.Fatal("pulse leaked data")
		}
		status := 200
		if n == 1 {
			status = 429
		}
		return &http.Response{StatusCode: status, Body: http.NoBody}, nil
	})
	var out bytes.Buffer
	if f.Flush(t.Context(), &out, &route, stub) == nil {
		t.Fatal("ignored 429")
	}
	f.ts.Add(60)
	must(t, f.Flush(t.Context(), &out, &route, stub))
	must(t, dest.send(t.Context(), "", nil, stub))
	if n != 3 || strings.Count(out.String(), "HEALTH-02") != 1 {
		t.Fatal(n, out.String())
	}
	write(t, route.TokenFile, []byte("bad\r\nInjected: value"))
	if dest.send(t.Context(), route.TokenFile, &Alert{ID: 1}, stub) == nil || n != 3 {
		t.Fatal("header injection")
	}
	for _, s := range []string{"host.invalid:1", "169.254.169.254:443", "0.0.0.0:443", "127.0.0.1:0"} {
		if checkAddress(s) {
			t.Fatal(s)
		}
	}
}

func TestStrictEnvelope(t *testing.T) {
	for _, s := range []string{`{"seq":1,"seq":2}`, `{"seq":1,"Seq":2}`, `{"cmd":"noop"}`, `{}{}`} {
		var p envelope
		if private.Decode([]byte(s), &p) == nil {
			t.Fatal(s)
		}
	}
}
func FuzzEnvelope(f *testing.F) {
	f.Add([]byte(`{"version":1,"sent":100,"seq":1,"healthy":true}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 4096 {
			return
		}
		var p envelope
		_ = private.Decode(b, &p)
	})
}
