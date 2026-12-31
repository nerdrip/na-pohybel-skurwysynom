package connector

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"nps/internal/projection"
	"strings"
	"testing"
)

func sample() projection.View {
	return projection.View{V: 1, At: 1700000068, Cases: []projection.Incident{{
		ID: "private-id", Rule: "AUTH-01", State: "acknowledged", Severity: "high", Count: 1,
		First: 1700000000, Last: 1700000068, Revision: 2, Events: []projection.Evidence{{
			ID: "secret-id", Source: "raw", Kind: "auth.success", Detail: "trap @everyone https://example.invalid 192.0.2.1",
		}},
	}}}
}

func TestReviewOnly(t *testing.T) {
	expected := map[string]string{
		"telegram": "link_preview_options", "matrix": "m.notice", "slack": "plain_text", "teams-workflows": "AdaptiveCard",
		"discord": `"parse":[]`, "mattermost": "text", "gotify": "message", "apprise": "body", "pushover": "priority",
		"pagerduty": "dedup_key", "github": "title", "gitlab": `"confidential":true`, "jira": "paragraph",
		"graylog": "short_message", "opensearch": "@timestamp", "elastic": "@timestamp", "splunk": "event",
		"grafana": "1700000068000", "influx": "severity=high open=1i", "alertmanager": "startsAt",
	}
	for _, format := range Formats() {
		t.Run(format, func(t *testing.T) {
			sentinel, ok := expected[format]
			if !ok {
				t.Fatal("unknown format")
			}
			delete(expected, format)
			var one, two bytes.Buffer
			if err := Export(&one, sample(), format); err != nil {
				t.Fatal(err)
			}
			if err := Export(&two, sample(), format); err != nil || !bytes.Equal(one.Bytes(), two.Bytes()) {
				t.Fatal("non-deterministic export")
			}
			s := one.String()
			if !strings.Contains(s, sentinel) || !strings.HasSuffix(s, "\n") {
				t.Fatal("document fields")
			}
			for _, bad := range []string{"private-id", "secret-id", "trap", "@everyone", "http", "192.0.2.1", "auth.success", "routing_key", "chat_id", "token", "project", "assignee", "actions", "parse_mode"} {
				if strings.Contains(s, bad) {
					t.Fatal("leak or routing field", bad)
				}
			}
			if format == "influx" {
				if strings.Count(s, "\n") != 5 || strings.Contains(s, "AUTH-01") {
					t.Fatal("unbounded labels")
				}
			} else {
				for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
					if !json.Valid([]byte(line)) {
						t.Fatal("invalid JSON")
					}
				}
				if (format == "elastic" || format == "opensearch") && (!strings.HasPrefix(s, `{"create":`) || strings.Count(s, "\n") != 2) {
					t.Fatal("bulk framing")
				}
			}
		})
	}
	if len(expected) != 0 {
		t.Fatal("missing formats", expected)
	}
}

func TestLifecycle(t *testing.T) {
	v := sample()
	read := func() object {
		t.Helper()
		var b bytes.Buffer
		var x object
		if Export(&b, v, "pagerduty") != nil || json.Unmarshal(b.Bytes(), &x) != nil {
			t.Fatal("pagerduty body")
		}
		return x
	}
	open := read()
	v.Cases[0].Revision++
	v.Cases[0].Severity = "critical"
	v.Cases[0].Rule = "CORR-01"
	escalated := read()
	v.Cases[0].State = "resolved"
	v.Cases[0].Revision++
	closed := read()
	if open["dedup_key"] != escalated["dedup_key"] || open["dedup_key"] != closed["dedup_key"] || open["event_action"] != "trigger" || closed["event_action"] != "resolve" {
		t.Fatal("case continuity")
	}
	var b bytes.Buffer
	if Export(&b, v, "alertmanager") != nil || !strings.Contains(b.String(), "endsAt") {
		t.Fatal("missing resolution time")
	}
	b.Reset()
	v.Cases = nil
	if Export(&b, v, "alertmanager") != nil || b.String() != "[]\n" {
		t.Fatal("empty alerts")
	}
}

type short struct{}

func (short) Write([]byte) (int, error) { return 0, nil }

func TestRejectBeforeOutput(t *testing.T) {
	v := sample()
	if !errors.Is(Export(short{}, v, "slack"), io.ErrShortWrite) {
		t.Fatal("ignored writer failure")
	}
	if !errors.Is(Export(io.Discard, v, "../x"), ErrFormat) {
		t.Fatal("unknown channel")
	}
	for _, change := range []func(*projection.Incident){
		func(c *projection.Incident) { c.Rule = "AUTH-01\n@everyone" },
		func(c *projection.Incident) { c.Severity = "high=trap" },
		func(c *projection.Incident) { c.State = "invalid" },
		func(c *projection.Incident) { c.ID = "private-id" },
		func(c *projection.Incident) { c.Last = c.First - 1 },
		func(c *projection.Incident) { c.Count = -1 },
		func(c *projection.Incident) { c.Revision = 0 },
	} {
		c := v.Cases[0]
		c.ID = "second"
		change(&c)
		malformed := v
		malformed.Cases = append(malformed.Cases, c)
		var b bytes.Buffer
		if !errors.Is(Export(&b, malformed, "matrix"), ErrRecord) || b.Len() != 0 {
			t.Fatal("partial output")
		}
	}
}
