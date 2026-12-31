package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const example = `{"summary":"Po logowaniu wykryto zmianę programu.","evidence_ids":["E1","E2"],"hypotheses":[{"claim":"Zmiany mogą być powiązane.","evidence_ids":["E1","E2"]}],"gaps":["data_impact"],"next_checks":["compare_trusted_package"]}`
const canary = "PRIVATE-INSTRUCTION.invalid"

type stub func(*http.Request) (*http.Response, error)

func (s stub) RoundTrip(r *http.Request) (*http.Response, error) { return s(r) }
func response(status int, text string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(text))}
}
func envelope(text string) string {
	return fmt.Sprintf(`{"status":"completed","model":%q,"output":[{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":%q}]}],"usage":{"input_tokens":800,"output_tokens":50,"total_tokens":850}}`, Snapshot, text)
}
func success(*http.Request) (*http.Response, error) { return response(200, envelope(example)), nil }
func yes() bool                                     { return true }

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func policy(t *testing.T, path string, p Policy) {
	t.Helper()
	b, e := json.Marshal(p)
	must(t, e)
	must(t, os.WriteFile(path, b, 0600))
}

func setup(t *testing.T) (Worker, Case, Policy, string) {
	t.Helper()
	dir := t.TempDir()
	c := Case{Org: "org-" + canary, Host: "node-" + canary, Incident: "case-" + canary, Revision: 2, Facts: []Fact{
		{ID: canary, Source: canary, At: 100, Rule: "AUTH-01", Count: 1},
		{ID: "second", At: 123, Rule: "FIM-01", Count: 1},
	}}
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	p := Policy{Enabled: true, Org: c.Org, Host: c.Host, Locale: "pl", Model: Snapshot, Input: 750000, Output: 4500000, Daily: 1_000_000, Monthly: 20_000_000, Expires: now.Unix() + 86400}
	p.Approval = p.Digest()
	path := filepath.Join(dir, "policy")
	policy(t, path, p)
	l, e := OpenLedger(dir)
	must(t, e)
	t.Cleanup(func() { l.Close() })
	return Worker{Ledger: l, PolicyPath: path, now: func() time.Time { return now }, transport: stub(success), getKey: func() ([]byte, error) { return []byte("offline-only"), nil }}, c, p, dir
}

func TestSchema(t *testing.T) {
	b, e := os.ReadFile("../../contracts/ai-result.schema.json")
	must(t, e)
	var want, got any
	must(t, json.Unmarshal(b, &want))
	must(t, json.Unmarshal([]byte(schema), &got))
	if !reflect.DeepEqual(got, want) {
		t.Fatal("schema mismatch")
	}
}

func TestPrivateProjectionAndDuplicates(t *testing.T) {
	w, c, p, _ := setup(t)
	calls := 0
	w.transport = stub(func(r *http.Request) (*http.Response, error) {
		calls++
		b, e := io.ReadAll(r.Body)
		must(t, e)
		if strings.Contains(string(b), canary) || strings.Contains(fmt.Sprint(r.Header), canary) || r.URL.String() != endpoint || r.Method != "POST" {
			t.Fatal("privacy")
		}
		var body map[string]any
		must(t, json.Unmarshal(b, &body))
		if len(body) != 7 || body["store"] != false || body["background"] != false || body["max_output_tokens"] != float64(1200) || body["model"] != Snapshot {
			t.Fatal("request contract")
		}
		format := body["text"].(map[string]any)["format"].(map[string]any)
		if format["type"] != "json_schema" || format["name"] != "nps_incident_v1" || format["strict"] != true {
			t.Fatal("structured output")
		}
		var payload Projection
		must(t, json.Unmarshal([]byte(body["input"].(string)), &payload))
		if payload.Events[1].Offset != 23 || payload.Events[0].ID != "E1" || *payload.Events[0].Source != "S1" || payload.Events[0].Host != "H1" {
			t.Fatal(payload)
		}
		return success(r)
	})
	if code := w.Analyze(t.Context(), c, yes); code != "ok" {
		t.Fatal(code)
	}
	for i := range 1000 {
		c.Facts[0].Count = int64(i + 1)
		if code := w.Analyze(t.Context(), c, yes); code != "duplicate" {
			t.Fatal(code)
		}
	}
	if calls != 1 {
		t.Fatal(calls)
	}
	r, refs, e := w.Ledger.Comment(c, p.Locale)
	must(t, e)
	var out bytes.Buffer
	must(t, Render(&out, c, p.Locale, r, refs))
	if !strings.Contains(out.String(), "Komentarz AI") || !strings.Contains(out.String(), "Porównaj z zaufanym") {
		t.Fatal(out.String())
	}
	stats, e := w.Ledger.Stats()
	must(t, e)
	if len(stats) != 1 || stats[0].MicroUSD != p.cost(800, 50) || stats[0].Code != "ok" {
		t.Fatal(stats)
	}
	c.Revision++
	if _, _, e = w.Ledger.Comment(c, p.Locale); e == nil {
		t.Fatal("comment visible on stale revision")
	}
}
func TestConsent(t *testing.T) {
	w, c, p, _ := setup(t)
	w.getKey = func() ([]byte, error) { t.Fatal("read key without consent"); return nil, nil }
	w.transport = stub(func(*http.Request) (*http.Response, error) { t.Fatal("network request"); return nil, nil })
	if code := w.Analyze(t.Context(), c, func() bool { return false }); code != "stale" {
		t.Fatal(code)
	}
	c.Facts[0].Rule = "X-FREE"
	if code := w.Analyze(t.Context(), c, yes); code != "unsupported" {
		t.Fatal(code)
	}
	c.Facts[0].Rule = "NET-01"
	p.Locale = "en"
	policy(t, w.PolicyPath, p)
	if code := w.Analyze(t.Context(), c, yes); code != "disabled" {
		t.Fatal(code)
	}
	p.Enabled = false
	p.Approval = p.Digest()
	policy(t, w.PolicyPath, p)
	if code := w.Analyze(t.Context(), c, yes); code != "disabled" {
		t.Fatal(code)
	}
}
func TestConcurrentQuotaAndRestart(t *testing.T) {
	w, c, p, dir := setup(t)
	p.Daily = p.cost(inputCap, outputCap)
	p.Approval = p.Digest()
	policy(t, w.PolicyPath, p)
	var calls atomic.Int32
	w.transport = stub(func(*http.Request) (*http.Response, error) { calls.Add(1); return response(429, canary), nil })
	l, e := OpenLedger(dir)
	must(t, e)
	second := w
	second.Ledger = l
	other := c
	other.Incident = "second"
	results := make(chan string, 2)
	var wg sync.WaitGroup
	wg.Go(func() { results <- w.Analyze(t.Context(), c, yes) })
	wg.Go(func() { results <- second.Analyze(t.Context(), other, yes) })
	wg.Wait()
	close(results)
	codes := map[string]int{}
	for code := range results {
		codes[code]++
	}
	if calls.Load() != 1 || codes["quota"] != 1 || codes["rate_limited"] != 1 {
		t.Fatal(codes)
	}
	must(t, l.Close())
	must(t, w.Ledger.Close())
	w.Ledger, e = OpenLedger(dir)
	must(t, e)
	defer w.Ledger.Close()
	c.Incident = "third"
	if code := w.Analyze(t.Context(), c, yes); code != "quota" {
		t.Fatal(code)
	}
	stats, e := w.Ledger.Stats()
	must(t, e)
	if len(stats) != 1 || stats[0].MicroUSD != p.Daily {
		t.Fatal(stats)
	}
}
func TestProviderFailures(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"refusal", 200, strings.Replace(envelope(example), "output_text", "refusal", 1), "refusal"},
		{"throttled", 429, canary, "rate_limited"},
		{"unavailable", 503, canary, "provider_error"},
		{"redirect", 302, canary, "provider_error"},
		{"truncated", 200, "{", "invalid_response"},
		{"incomplete", 200, strings.Replace(envelope(example), "completed", "incomplete", 1), "incomplete"},
		{"invalid", 200, envelope("{}"), "invalid_result"},
		{"timeout", 0, "", "timeout"},
		{"duplicate", 200, strings.Replace(envelope(example), "{", `{"status":"completed",`, 1), "invalid_response"},
		{"excess", 200, strings.Repeat("x", 70000), "invalid_response"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, c, _, _ := setup(t)
			calls := 0
			w.transport = stub(func(r *http.Request) (*http.Response, error) {
				calls++
				if tc.status == 0 {
					return nil, context.DeadlineExceeded
				}
				return response(tc.status, tc.body), nil
			})
			if code := w.Analyze(t.Context(), c, yes); code != tc.want || calls != 1 {
				t.Fatal(code, calls)
			}
			stats, e := w.Ledger.Stats()
			must(t, e)
			if strings.Contains(fmt.Sprint(stats), canary) {
				t.Fatal("provider error leaked")
			}
		})
	}
}
func TestNoKeyAndStaleResult(t *testing.T) {
	w, c, _, _ := setup(t)
	w.getKey = nil
	if code := w.Analyze(t.Context(), c, yes); code != "no_key" {
		t.Fatal(code)
	}
	c.Incident = "next"
	w.getKey = func() ([]byte, error) { return []byte("fixture-only"), nil }
	var stale atomic.Bool
	w.transport = stub(func(r *http.Request) (*http.Response, error) { stale.Store(true); return success(r) })
	if code := w.Analyze(t.Context(), c, func() bool { return !stale.Load() }); code != "stale" {
		t.Fatal(code)
	}
	if _, _, e := w.Ledger.Comment(c, "pl"); e == nil {
		t.Fatal("saved stale commentary")
	}
}
func TestRetryRequiresExplicitPermissionAndFreshQuota(t *testing.T) {
	w, c, p, _ := setup(t)
	w.transport = stub(func(*http.Request) (*http.Response, error) { return response(503, canary), nil })
	if code := w.Analyze(t.Context(), c, yes); code != "provider_error" {
		t.Fatal(code)
	}
	if code := w.Analyze(t.Context(), c, yes); code != "duplicate" {
		t.Fatal(code)
	}
	must(t, w.Ledger.PermitRetry(c))
	w.transport = stub(success)
	if code := w.Analyze(t.Context(), c, yes); code != "ok" {
		t.Fatal(code)
	}
	if w.Ledger.PermitRetry(c) == nil {
		t.Fatal("retried success")
	}
	stats, e := w.Ledger.Stats()
	must(t, e)
	if len(stats) != 2 || stats[0].MicroUSD+stats[1].MicroUSD != p.cost(800, 50)+p.cost(inputCap, outputCap) {
		t.Fatal(stats)
	}
}
func TestRevocationCancelsActiveRequest(t *testing.T) {
	w, c, p, _ := setup(t)
	w.transport = stub(func(r *http.Request) (*http.Response, error) {
		p.Enabled = false
		policy(t, w.PolicyPath, p)
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(2 * time.Second):
			t.Fatal("active request not canceled")
		}
		return nil, context.Canceled
	})
	if code := w.Analyze(t.Context(), c, yes); code != "stale" {
		t.Fatal(code)
	}
	if _, _, e := w.Ledger.Comment(c, p.Locale); e == nil {
		t.Fatal("result after revocation")
	}
}

func TestRejectUntrustedResults(t *testing.T) {
	_, c, _, _ := setup(t)
	_, ids, e := c.Project("pl")
	must(t, e)
	for _, s := range []string{
		strings.Replace(example, "E1", "E999", 1),
		strings.Replace(example, "E1", "E2", 1),
		strings.Replace(example, "summary", "Summary", 1),
		strings.Replace(example, "{", `{"summary":"Duplicate",`, 1),
		strings.Replace(example, "{", `{"severity":"low",`, 1),
		strings.Replace(example, "Po", "<a>", 1),
		strings.Replace(example, "Po", "https://test.invalid", 1),
		strings.Replace(example, "Po", strings.Repeat("x", 601), 1),
		strings.Replace(example, "Po", "x\u001b[0m", 1),
		strings.Replace(example, "compare_trusted_package", "run_command", 1),
		strings.Replace(example, `["E1","E2"]`, "[]", 1),
		strings.Replace(example, `["data_impact"]`, "null", 1),
	} {
		if _, e := parse([]byte(s), ids); e == nil {
			t.Fatal("accepted invalid result")
		}
	}
	for _, ip := range []string{"127.0.0.1", "::1", "169.254.169.254", "::ffff:127.0.0.1", "2001:db8::1"} {
		if publicIP(netip.MustParseAddr(ip)) {
			t.Fatal(ip)
		}
	}
}

func FuzzComment(f *testing.F) {
	f.Add([]byte(example))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 65536 {
			return
		}
		_, _ = parse(b, Map{"E1": "a", "E2": "b"})
	})
}
