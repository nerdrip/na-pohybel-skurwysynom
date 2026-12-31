package update

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestOwnershipAndNetwork(t *testing.T) {
	i, _ := setup(t, "plesk")
	p := i.policy
	for _, mode := range []string{"manual", "catalog"} {
		q := policyFile{V: 1, Component: "plesk", Mode: mode}
		must(t, q.validate("plesk"))
		i.policy = q
		if _, e := i.apply(verified{}, false); e != errPolicy {
			t.Fatal(mode, e)
		}
	}
	for _, change := range []func(*policyFile){
		func(p *policyFile) { p.Mode = "catalog" },
		func(p *policyFile) { p.PrivateOnly = false },
		func(p *policyFile) { p.Host = "a.example:8080" },
		func(p *policyFile) { p.Host = "a.example/other" },
		func(p *policyFile) { p.IP = "127.0.0.1" },
		func(p *policyFile) { p.IP = "::ffff:127.0.0.1" },
		func(p *policyFile) { p.Initial = Build{} },
		func(p *policyFile) { p.WindowUTC = nil },
	} {
		q := p
		change(&q)
		if q.validate("plesk") == nil {
			t.Fatal("unconfirmed private ownership or destination")
		}
	}
	calls := 0
	get := p.download(context.Background(), roundTrip(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.String() != "https://repo.example/nps/plesk/stable/timestamp.json" {
			t.Fatal(req.URL)
		}
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"https://other.invalid"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
	}))
	tr := &transport{get: get, origin: p.origin()}
	for _, raw := range []string{"https://other.invalid", p.origin() + "/../timestamp.json", p.origin() + "/timestamp.json?tracking", p.origin() + "/timestamp.json"} {
		if _, e := tr.DownloadFile(raw, 1024, 0); e == nil {
			t.Fatal(raw)
		}
	}
	if calls != 1 {
		t.Fatal("unexpected requests or redirect", calls)
	}
}
func TestSafeStatus(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status")
	for _, test := range []struct {
		result string
		err    error
		state  string
	}{
		{"active (recheck metadata by 2027)", nil, "active"}, {"pending", nil, "pending"}, {"", errHalted, "paused"}, {"", errTrust, "error"}, {"catalog", nil, "managed"},
	} {
		must(t, writeStatus(path, test.result, test.err))
		data, e := readRegular(path, 256)
		must(t, e)
		var view struct {
			V           int
			Mode, State string
			At          int64
		}
		must(t, strict(data, &view))
		if view.V != 1 || view.State != test.state || view.At == 0 {
			t.Fatal("bad status")
		}
	}
}
