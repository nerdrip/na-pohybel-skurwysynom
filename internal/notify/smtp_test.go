package notify

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/textproto"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// All certificate keys, webhook signing material and transports live only in
// memory. A fixed certificate clock keeps tests independent of the host date.
func fixtureTime() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }
func localCertificate(t *testing.T, ip string, expires time.Time) (*tls.Config, *x509.CertPool) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: fixtureTime().Add(-time.Hour), NotAfter: expires,
		IPAddresses: []net.IP{net.ParseIP(ip)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	leaf, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}, MinVersion: tls.VersionTLS12, Time: fixtureTime}, roots
}

func testMessage() Message {
	return Message{V: 1, Delivery: "delivery-1", Incident: "incident-1", Revision: 1, Reason: "first", At: fixtureTime(), Host: "node.example", Severity: "high", Rule: "AUTH-01", Observed: "Logowanie przez SSH", Limitation: "Tylko obserwowany zakres.", Check: "Sprawdź przebieg.", Source: "sshd", Count: 1}
}

type receipt struct {
	secure        bool
	authenticated bool
	data          []byte
	err           error
}

// serveMail is a single-connection test double for implicit TLS submission.
// It never connects to another server, relays messages or writes the body.
func serveMail(ln net.Listener, config *tls.Config, rcptCode int) (result receipt) {
	raw, e := ln.Accept()
	if e != nil {
		result.err = e
		return
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
	c := tls.Server(raw, config)
	if e = c.Handshake(); e != nil {
		result.err = e
		return
	}
	result.secure = true
	reader := textproto.NewReader(bufio.NewReader(c))
	reply := func(s string) bool { _, result.err = fmt.Fprint(c, s+"\r\n"); return result.err == nil }
	if !reply("220 fixture.invalid ESMTP") {
		return
	}
	for i := 0; i < 10; i++ {
		line, e := reader.ReadLine()
		if e != nil {
			result.err = e
			return
		}
		switch {
		case line == "EHLO nps.invalid":
			if !reply("250-fixture.invalid\r\n250 AUTH PLAIN") {
				return
			}
		case strings.HasPrefix(line, "AUTH PLAIN "):
			token, e := base64.StdEncoding.DecodeString(strings.TrimPrefix(line, "AUTH PLAIN "))
			if e != nil || !bytes.Equal(token, []byte("\x00fixture\x00offline-only")) {
				result.err = errors.New("invalid test identity")
				return
			}
			result.authenticated = true
			if !reply("235 authenticated") {
				return
			}
		case line == "MAIL FROM:<sender@example.org>":
			if !reply("250 sender accepted") {
				return
			}
		case line == "RCPT TO:<admin@example.org>":
			if !reply(fmt.Sprintf("%d recipient", rcptCode)) || rcptCode != 250 {
				return
			}
		case line == "DATA":
			if !reply("354 ready") {
				return
			}
			result.data, result.err = reader.ReadDotBytes()
			if result.err != nil || !reply("250 accepted") {
				return
			}
		case line == "QUIT":
			reply("221 closing")
			return
		default:
			result.err = errors.New("unexpected SMTP command")
			return
		}
	}
	result.err = errors.New("too many commands")
	return
}

func TestImplicitTLSSubmission(t *testing.T) {
	for _, tc := range []struct {
		name, ip             string
		validFor             time.Duration
		status               int
		handshake, permanent bool
	}{
		{"success", "127.0.0.1", time.Hour, 250, true, false},
		{"wrong_identity", "192.0.2.1", time.Hour, 250, false, false},
		{"expired", "127.0.0.1", -time.Minute, 250, false, false},
		{"permanent_rejection", "127.0.0.1", time.Hour, 550, true, true},
		{"temporary_rejection", "127.0.0.1", time.Hour, 451, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, roots := localCertificate(t, tc.ip, fixtureTime().Add(tc.validFor))
			ln, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer ln.Close()
			received := make(chan receipt, 1)
			go func() { received <- serveMail(ln, server, tc.status) }()
			r := Route{Target: ln.Addr().String(), Pin: "127.0.0.1", From: "sender@example.org", To: "admin@example.org", User: "fixture", Password: "offline-only"}
			m := testMessage()
			e = r.smtpTLS(m, roots, fixtureTime)
			var got receipt
			select {
			case got = <-received:
			case <-time.After(5 * time.Second):
				t.Fatal("SMTP fixture timed out")
			}
			if got.secure != tc.handshake || got.authenticated != tc.handshake {
				t.Fatal("unexpected TLS or authentication outcome")
			}
			if tc.handshake && got.err != nil {
				t.Fatal(got.err)
			}
			if !tc.handshake || tc.status != 250 {
				var failure Failure
				if !errors.As(e, &failure) || failure.Permanent != tc.permanent || len(got.data) != 0 {
					t.Fatal("invalid transport status or unexpected data")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			msg, e := mail.ReadMessage(bytes.NewReader(got.data))
			if e != nil {
				t.Fatal(e)
			}
			body, e := io.ReadAll(msg.Body)
			if e != nil {
				t.Fatal(e)
			}
			if msg.Header.Get("Subject") != "NPS high AUTH-01" || msg.Header.Get("Message-ID") != "<delivery-1@nps.invalid>" ||
				msg.Header.Get("From") != r.From || msg.Header.Get("To") != r.To || msg.Header.Get("Bcc") != "" ||
				!bytes.Contains(body, []byte(m.Check)) || !bytes.Contains(body, []byte("2026-01-01 12:00:00 UTC")) || bytes.Contains(got.data, []byte(r.Password)) {
				t.Fatal("missing or unsafe email fields")
			}
		})
	}
}

func TestHeaderInjectionFailsBeforeDelivery(t *testing.T) {
	const suffix = "\r\nBcc: other@example.org"
	for _, mutate := range []func(*Route, *Message){
		func(r *Route, m *Message) { r.From += suffix }, func(r *Route, m *Message) { r.To += suffix },
		func(r *Route, m *Message) { m.Delivery += suffix }, func(r *Route, m *Message) { m.Severity += suffix },
		func(r *Route, m *Message) { m.Rule += suffix },
	} {
		r := Route{Target: "127.0.0.1:0", Pin: "127.0.0.1", From: "sender@example.org", To: "admin@example.org"}
		m := testMessage()
		mutate(&r, &m)
		var failure Failure
		if e := r.SMTP(m); !errors.As(e, &failure) || !failure.Permanent {
			t.Fatal("header injection passed SMTP validation")
		}
	}
	r := Route{Target: "https://hook.invalid", Secret: make([]byte, 32), KeyID: "fixture" + suffix}
	tr := mock(func(*http.Request) (*http.Response, error) {
		t.Fatal("unsafe request reached transport")
		return nil, nil
	})
	if r.post(testMessage(), tr, fixtureTime()) == nil {
		t.Fatal("header injection accepted")
	}
}

func TestSignedWebhookTLSLoopback(t *testing.T) {
	server, roots := localCertificate(t, "127.0.0.1", fixtureTime().Add(time.Hour))
	m := testMessage()
	secret := make([]byte, 32)
	if _, e := rand.Read(secret); e != nil {
		t.Fatal(e)
	}
	var calls atomic.Int32
	endpoint := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		calls.Add(1)
		if q.TLS == nil || q.Method != "POST" || q.URL.Path != "/receive" || q.Header.Get("Content-Type") != "application/json" || q.Header.Get("X-NPS-Key-Id") != "fixture" || q.Header.Get("Idempotency-Key") != m.Delivery {
			t.Error("unexpected request metadata")
			w.WriteHeader(400)
			return
		}
		b, e := io.ReadAll(io.LimitReader(q.Body, 65537))
		if e != nil {
			t.Error(e)
			return
		}
		want, _ := json.Marshal(m)
		timestamp := q.Header.Get("X-NPS-Timestamp")
		mac := hmac.New(sha256.New, secret)
		fmt.Fprintf(mac, "%d.%s.", fixtureTime().Unix(), m.Delivery)
		mac.Write(b)
		signature := q.Header.Get("X-NPS-Signature")
		got, e := hex.DecodeString(strings.TrimPrefix(signature, "v1="))
		if e != nil || !strings.HasPrefix(signature, "v1=") || !hmac.Equal(got, mac.Sum(nil)) || timestamp != fmt.Sprint(fixtureTime().Unix()) || !bytes.Equal(b, want) {
			t.Error("invalid signed envelope")
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	endpoint.TLS = server
	endpoint.Config.ErrorLog = log.New(io.Discard, "", 0)
	endpoint.StartTLS()
	defer endpoint.Close()
	r := Route{Target: endpoint.URL + "/receive", Pin: "127.0.0.1", Secret: secret, KeyID: "fixture"}
	tr := &http.Transport{DialContext: r.Dial, DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Time: fixtureTime}}
	if e := r.post(m, tr, fixtureTime()); e != nil {
		t.Fatal(e)
	}
	wrong := tr.Clone()
	wrong.TLSClientConfig.RootCAs = x509.NewCertPool()
	if r.post(m, wrong, fixtureTime()) == nil || calls.Load() != 1 {
		t.Fatal("untrusted webhook accepted")
	}
}
