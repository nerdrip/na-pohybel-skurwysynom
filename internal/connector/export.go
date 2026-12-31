// Package connector builds reviewable offline exports. It deliberately has no
// destinations, credentials, clients, file access or notification side effects.
package connector

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"nps/internal/normalize"
	"nps/internal/projection"
	"slices"
	"time"
)

// Formats returns independent names; callers cannot mutate the allowlist.
func Formats() []string {
	return []string{
		"alertmanager", "apprise", "discord", "elastic", "github", "gitlab", "gotify",
		"grafana", "graylog", "influx", "jira", "matrix", "mattermost", "opensearch",
		"pagerduty", "pushover", "slack", "splunk", "teams-workflows", "telegram",
	}
}

var ErrFormat = errors.New("unknown offline export format")
var ErrRecord = errors.New("invalid or unsupported projection for offline export")

type object = map[string]any

// Deliberately omit host, accounts, identifiers, event text, IP addresses,
// source names and free-form model output. Use a separate alias per format.
type record struct {
	Alias    string `json:"case"`
	State    string `json:"state"`
	Severity string `json:"severity"`
	Rule     string `json:"rule"`
	Revision int64  `json:"revision"`
	Count    int64  `json:"count"`
	First    int64  `json:"first"`
	Last     int64  `json:"last"`
}

var levels = []string{"critical", "high", "medium", "low", "info"}
var states = []string{"open", "acknowledged", "investigating", "resolved"}
var allowedRules = []string{
	"AUTH-01", "AUTH-02", "FIM-01", "PERSIST-01", "NET-01", "NET-02", "CPU-01",
	"CORR-01", "CORR-02", "HEALTH-01", "HEALTH-02", "HEALTH-03", "HEALTH-04",
	"ADAPTER-01", "ADAPTER-02",
}

func current(c projection.Incident, format string) (record, error) {
	if !normalize.ValidID(c.ID) || !slices.Contains(allowedRules, c.Rule) ||
		!slices.Contains(levels, c.Severity) || !slices.Contains(states, c.State) ||
		c.Revision < 1 || c.Count < 1 || c.First < 0 || c.Last < c.First || c.Last > 9223372036 {
		return record{}, ErrRecord
	}
	alias := "NPS-" + normalize.Hash("nps-export-v1|" + format + "|" + c.ID)[:32]
	return record{alias, c.State, c.Severity, c.Rule, c.Revision, c.Count, c.First, c.Last}, nil
}

// Export validates the entire snapshot before emitting bytes. JSON line formats
// have one body per case. See docs/EXPORTS.md for bulk, alerts and metrics.
func Export(w io.Writer, v projection.View, format string) error {
	if !slices.Contains(Formats(), format) {
		return ErrFormat
	}
	if w == nil || v.V != 1 || v.At < 0 || v.At > 9223372036 || len(v.Cases) > 100 {
		return ErrRecord
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	seen := map[string]bool{}
	alerts := []object{}
	counters := map[string]int{}
	for _, c := range v.Cases {
		r, err := current(c, format)
		if err != nil || seen[r.Alias] {
			return ErrRecord
		}
		seen[r.Alias] = true
		switch format {
		case "influx":
			if r.State != "resolved" {
				counters[r.Severity]++
			}
		case "alertmanager":
			alert := object{
				"labels":      object{"alertname": "NPSIncident", "nps_case": r.Alias},
				"annotations": object{"summary": r.message(), "severity": r.Severity, "state": r.State},
				"startsAt":    iso(r.First),
			}
			if r.State == "resolved" {
				alert["endsAt"] = iso(r.Last)
			}
			alerts = append(alerts, alert)
		case "elastic", "opensearch":
			// Require the reviewer to supply the index in the destination configuration.
			key := fmt.Sprintf("%s-%d", r.Alias, r.Revision)
			if err := enc.Encode(object{"create": object{"_id": key}}); err != nil {
				return err
			}
			if err := enc.Encode(object{"@timestamp": iso(r.Last), "event": object{"module": "nps", "code": r.Rule}, "nps": r}); err != nil {
				return err
			}
		default:
			payload := r.body(format)
			if payload == nil {
				return ErrFormat
			}
			if err := enc.Encode(payload); err != nil {
				return err
			}
		}
	}
	if format == "alertmanager" {
		if err := enc.Encode(alerts); err != nil {
			return err
		}
	}
	// No host or case labels. Distinguish a missing series from zero in a fresh snapshot.
	if format == "influx" {
		for _, level := range levels {
			fmt.Fprintf(&buf, "nps_snapshot,severity=%s open=%di %d\n", level, counters[level], v.At*1_000_000_000)
		}
	}
	_, err := buf.WriteTo(w)
	return err
}

func iso(t int64) string { return time.Unix(t, 0).UTC().Format(time.RFC3339) }

func (r record) message() string {
	return fmt.Sprintf("%s | %s %s | %s | rev %d | %s", r.Alias, r.Severity, r.Rule, r.State, r.Revision, iso(r.Last))
}

func (r record) body(format string) object {
	text := r.message()
	title := "NPS " + r.Rule + " " + r.Severity
	switch format {
	case "gotify":
		return object{"title": title, "message": text, "priority": 5}
	case "apprise":
		return object{"title": title, "body": text}
	case "pushover":
		return object{"title": title, "message": text, "priority": 0}
	case "mattermost":
		return object{"text": text}
	case "telegram":
		return object{"text": text, "link_preview_options": object{"is_disabled": true}}
	case "discord":
		return object{"content": text, "allowed_mentions": object{"parse": []string{}}}
	case "slack":
		return object{"text": text, "blocks": []object{{"type": "section", "text": object{"type": "plain_text", "text": text}}}}
	case "teams-workflows":
		card := object{"type": "AdaptiveCard", "version": "1.0", "body": []object{{"type": "TextBlock", "text": text, "wrap": true}}}
		return object{"type": "message", "attachments": []object{{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}}}
	case "matrix":
		return object{"msgtype": "m.notice", "body": text}
	case "pagerduty":
		if r.State == "resolved" {
			return object{"dedup_key": r.Alias, "event_action": "resolve"}
		}
		priority := map[string]string{"critical": "critical", "high": "error", "medium": "warning", "low": "info", "info": "info"}
		return object{"dedup_key": r.Alias, "event_action": "trigger", "payload": object{
			"summary": text, "source": "nps", "timestamp": iso(r.Last), "severity": priority[r.Severity],
		}}
	case "jira":
		paragraph := object{"type": "paragraph", "content": []object{{"type": "text", "text": text}}}
		doc := object{"type": "doc", "version": 1, "content": []object{paragraph}}
		return object{"fields": object{"summary": title, "description": doc}}
	case "github":
		return object{"title": title, "body": text}
	case "gitlab":
		return object{"title": title, "description": text, "confidential": true}
	case "splunk":
		return object{"source": "nps", "time": r.Last, "event": r}
	case "graylog":
		level := map[string]int{"critical": 2, "high": 3, "medium": 4, "low": 5, "info": 6}
		return object{"version": "1.1", "host": "nps", "short_message": text, "timestamp": r.Last, "level": level[r.Severity]}
	case "grafana":
		return object{"time": r.Last * 1000, "text": text, "tags": []string{"nps", r.Severity, r.Rule}}
	}
	return nil
}
