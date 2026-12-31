package source

import (
	"encoding/json"
	"fmt"
	"nps/internal/normalize"
	"regexp"
	"strconv"
	"strings"
)

// Static decoders. No field from an export is used as a path or a command.
var adapters = map[string]bool{
	"fail2ban": true, "falco": true, "wazuh": true, "clamav": true, "syft": true, "trivy": true, "grype": true, "gitleaks": true, "suricata": true, "docker": true, "podman": true, "imunify360": true, "modsecurity": true, "nginx": true, "apache": true, "php-fpm": true, "plesk": true, "plesk-backup": true, "postfix": true, "qmail": true, "dovecot": true, "restic": true, "osquery": true, "yara": true,
}

func HasAdapter(id string) bool { return adapters[id] }

var ban = regexp.MustCompile(`\[[-A-Za-z0-9._]+\]\s+(Ban|Unban)\s+([^ ]+)$`)
var yara = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z_0-9]*\s+[^\r\n]+$`)

type Finding struct {
	Key, Result, Scope string
	Count              int
	Alert              bool
}

func ParseExport(id string, b []byte) (Finding, error) {
	var f Finding
	if !HasAdapter(id) || len(b) == 0 || len(b) > 65536 {
		return f, ErrInvalid
	}
	if id == "postfix" || id == "imunify360" {
		if !strings.HasPrefix(strings.TrimSpace(string(b)), "{") {
			return hostingLine(id, b)
		}
	}
	f.Count = 1
	fail := func() (Finding, error) { return Finding{}, ErrInvalid }
	var x struct {
		Rule      json.RawMessage
		Priority  string
		ID        string
		Action    string
		Type      string
		Status    string
		Scope     string
		Result    string
		Count     int
		V         int
		TimeNano  int64
		EventType string `json:"event_type"`
		Alert     struct {
			Signature int `json:"signature_id"`
		}
		Components    []json.RawMessage
		BomFormat     string
		SpecVersion   string
		Matches       []json.RawMessage
		Results       []json.RawMessage
		SchemaVersion int
		MessageType   string `json:"message_type"`
		Snapshot      string `json:"snapshot_id"`
		Name          string
	}
	switch id {
	case "fail2ban":
		m := ban.FindStringSubmatch(strings.TrimSpace(string(b)))
		if m == nil || normalize.Address(m[2]) == "" {
			return fail()
		}
		f.Result = strings.ToLower(m[1])
	case "clamav":
		s := strings.TrimSpace(string(b))
		if !strings.Contains(s, ": ") || !strings.HasSuffix(s, " FOUND") {
			return fail()
		}
		f.Result = "match"
		f.Alert = true
	case "yara":
		if !yara.Match(b) {
			return fail()
		}
		f.Result = "match"
		f.Alert = true
	case "gitleaks":
		var items []struct{ RuleID string }
		if json.Unmarshal(b, &items) != nil || items == nil {
			return fail()
		}
		for _, i := range items {
			if i.RuleID == "" {
				return fail()
			}
		}
		f.Count = len(items)
		f.Alert = f.Count > 0
		f.Result = "findings"
	default:
		var checked map[string]json.RawMessage
		if normalize.Strict(b, &checked) != nil {
			return fail()
		}
		if id == "modsecurity" || id == "nginx" || id == "php-fpm" {
			if _, operator := checked["v"]; !operator {
				return hostingJSON(id, b)
			}
			// A partial native record must not fall through to the v1 adapter.
			for field := range checked {
				switch strings.ToLower(field) {
				case "transaction", "pool", "request_id":
					return fail()
				}
			}
		}
		if json.Unmarshal(b, &x) != nil || x.V > 1 || x.V < 0 {
			return fail()
		}
		switch id {
		case "docker", "podman":
			if x.Type != "container" || !normalize.ValidDigest(x.ID) {
				return fail()
			}
			switch x.Action {
			case "start", "stop", "die", "destroy", "restart", "create", "oom":
				f.Result = x.Action
				f.Alert = x.Action == "oom"
			default:
				return fail()
			}
			f.Scope = x.ID
		case "wazuh":
			var rule struct {
				ID    string
				Level int
			}
			if x.ID == "" || json.Unmarshal(x.Rule, &rule) != nil || rule.ID == "" || rule.Level < 1 || rule.Level > 15 {
				return fail()
			}
			f.Result = "level-" + strconv.Itoa(rule.Level)
			f.Alert = rule.Level >= 10
		case "falco":
			var rule string
			if json.Unmarshal(x.Rule, &rule) != nil || rule == "" {
				return fail()
			}
			switch strings.ToLower(x.Priority) {
			case "emergency", "alert", "critical", "error":
				f.Alert = true
			case "warning", "notice", "informational", "debug":
			default:
				return fail()
			}
			f.Result = strings.ToLower(x.Priority)
		case "suricata":
			if x.EventType != "alert" || x.Alert.Signature <= 0 {
				return fail()
			}
			f.Result = "signature"
			f.Alert = true
		case "syft":
			if x.BomFormat != "CycloneDX" || x.Components == nil || !(x.SpecVersion == "1.5" || x.SpecVersion == "1.6") {
				return fail()
			}
			f.Count = len(x.Components)
			f.Result = "components"
		case "trivy":
			if x.SchemaVersion != 2 || x.Results == nil {
				return fail()
			}
			f.Count = len(x.Results)
			f.Result = "targets"
		case "grype":
			if x.Matches == nil {
				return fail()
			}
			f.Count = len(x.Matches)
			f.Result = "matches"
			f.Alert = f.Count > 0
		case "restic":
			if x.MessageType != "summary" || !normalize.ValidDigest(x.Snapshot) {
				return fail()
			}
			f.Result = "snapshot"
		case "osquery":
			if x.Name != "nps_services" || (x.Action != "added" && x.Action != "removed") {
				return fail()
			}
			f.Result = x.Action
		default:
			// Explicit operator-produced metadata v1, not a vendor API.
			if x.V != 1 || !normalize.ValidID(x.Scope) || !normalize.ValidID(x.ID) || x.Count < 0 || x.Count > 100000000 {
				return fail()
			}
			switch x.Result {
			case "failed", "disabled", "detected", "overloaded", "overdue":
				f.Alert = true
			case "blocked", "quarantined", "deferred", "success", "changed", "restored", "restart", "updated", "observe":
			default:
				return fail()
			}
			f.Result = x.Result
			f.Scope = x.Scope
			f.Count = x.Count
		}
	}
	if f.Scope != "" {
		f.Scope = normalize.Hash(f.Scope)[:12]
	}
	key := normalize.Hash(string(b))
	if x.ID != "" && id != "docker" && id != "podman" {
		key = normalize.Hash(x.ID)
	}
	family := id
	if id == "imunify360" || id == "modsecurity" {
		family = "waf"
	}
	f.Key = normalize.Hash(family + "|" + f.Scope + "|" + key)
	return f, nil
}
func (f Finding) Detail() string {
	return fmt.Sprintf("scope=%s result=%s count=%d", f.Scope, f.Result, f.Count)
}
