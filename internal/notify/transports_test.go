package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type mock func(*http.Request) (*http.Response, error)

func (m mock) RoundTrip(r *http.Request) (*http.Response, error) { return m(r) }
func TestWebhook(t *testing.T) {
	r := Route{Target: "https://hook.example/receive", Secret: make([]byte, 32), KeyID: "key1"}
	for _, code := range []int{200, 301, 429, 500, 403} {
		calls := 0
		err := r.post(Message{Delivery: "ID"}, mock(func(q *http.Request) (*http.Response, error) {
			calls++
			b, _ := io.ReadAll(q.Body)
			mac := hmac.New(sha256.New, r.Secret)
			mac.Write([]byte("120.ID."))
			mac.Write(b)
			if q.Header.Get("X-NPS-Signature") != "v1="+hex.EncodeToString(mac.Sum(nil)) || q.Header.Get("Idempotency-Key") != "ID" {
				t.Fatal("signature")
			}
			return &http.Response{StatusCode: code, Header: http.Header{"Location": {"https://else.example"}, "Retry-After": {"120"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
		}), time.Unix(120, 0))
		if calls != 1 || (err == nil) != (code == 200) {
			t.Fatal(calls, err)
		}
		if code == 429 && err.(Failure).After != 120 {
			t.Fatal("retry")
		}
	}
}
func TestTargets(t *testing.T) {
	if mailbox("a@example.org\r\nBcc: b@example.org") {
		t.Fatal("injection")
	}
	for _, a := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "::"} {
		if allowed(netip.MustParseAddr(a), "") {
			t.Fatal(a)
		}
	}
	if !allowed(netip.MustParseAddr("127.0.0.1"), "127.0.0.1") || allowed(netip.MustParseAddr("127.0.0.2"), "127.0.0.1") {
		t.Fatal("pin")
	}
}
