// Package ai implements an optional, one-shot, read-only incident commentator.
// No model output is ever sent to agents or used for policy decisions.
package ai

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"nps/internal/hub/private"
)

// Contract parity is checked in TestSchema. Only a build-time schema is trusted.
const schema = `{"type":"object","additionalProperties":false,"required":["summary","evidence_ids","hypotheses","gaps","next_checks"],"properties":{"summary":{"type":"string"},"evidence_ids":{"type":"array","items":{"type":"string"}},"hypotheses":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["claim","evidence_ids"],"properties":{"claim":{"type":"string"},"evidence_ids":{"type":"array","items":{"type":"string"}}}}},"gaps":{"type":"array","items":{"type":"string","enum":["session_attribution","initial_access","telemetry_coverage","file_provenance","network_attribution","authorization_context","data_impact"]}},"next_checks":{"type":"array","items":{"type":"string","enum":["review_auth_timeline","compare_trusted_package","review_persistence","review_egress","verify_telemetry","review_approved_changes"]}}}}`

type Fact struct {
	ID     string
	Rule   string
	Source string
	At     int64
	Count  int64
}
type Case struct {
	Org, Host, Incident string
	Revision            int64
	Facts               []Fact
}
type Observation struct {
	ID     string  `json:"id"`
	Host   string  `json:"host"`
	Source *string `json:"source"`
	Rule   string  `json:"rule"`
	Offset int64   `json:"offset_s"`
	Count  int64   `json:"count"`
}
type Projection struct {
	Version int           `json:"version"`
	Locale  string        `json:"locale"`
	Events  []Observation `json:"events"`
}
type Map map[string]string

var rules = map[string]bool{"AUTH-01": true, "FIM-01": true, "PERSIST-01": true, "CORR-01": true, "NET-01": true}

func (c Case) Project(locale string) (Projection, Map, error) {
	p := Projection{Version: 1, Locale: locale}
	if len(c.Facts) == 0 || len(c.Facts) > 32 || (locale != "pl" && locale != "en") || c.Revision < 1 || c.Org == "" || c.Host == "" || c.Incident == "" {
		return p, nil, private.Invalid
	}
	ids := Map{}
	sources := Map{}
	seen := map[string]bool{}
	base := c.Facts[0].At
	for i, f := range c.Facts {
		if f.At < 0 || f.At < base || f.At >= 253402300800 || f.Count < 1 || f.Count > 1_000_000_000 || !rules[f.Rule] || f.ID == "" || seen[f.ID] {
			return Projection{}, nil, private.Invalid
		}
		seen[f.ID] = true
		o := Observation{ID: "E" + strconv.Itoa(i+1), Host: "H1", Rule: f.Rule, Count: f.Count, Offset: f.At - base}
		if f.Source != "" {
			if sources[f.Source] == "" {
				sources[f.Source] = "S" + strconv.Itoa(len(sources)+1)
			}
			alias := sources[f.Source]
			o.Source = &alias
		}
		ids[o.ID] = f.ID
		p.Events = append(p.Events, o)
	}
	b, e := json.Marshal(p)
	if e != nil || len(b) > 8192 {
		return Projection{}, nil, private.Invalid
	}
	return p, ids, nil
}

// Revision and counters are deliberately excluded to avoid charging for
// refreshes. The origin and immutable evidence IDs drive deduplication.
func (c Case) fingerprint() string {
	keys := []string{c.Org, c.Host, c.Incident}
	for _, f := range c.Facts {
		keys = append(keys, f.ID, f.Rule)
	}
	b, _ := json.Marshal(keys)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

type Hypothesis struct {
	Claim    string   `json:"claim"`
	Evidence []string `json:"evidence_ids"`
}
type Result struct {
	Summary    string       `json:"summary"`
	Evidence   []string     `json:"evidence_ids"`
	Hypotheses []Hypothesis `json:"hypotheses"`
	Gaps       []string     `json:"gaps"`
	Checks     []string     `json:"next_checks"`
}

var checks = map[string][2]string{
	"review_auth_timeline":    {"Sprawdź przebieg logowania", "Review authentication history"},
	"compare_trusted_package": {"Porównaj z zaufanym pakietem", "Compare to a trusted package"},
	"review_persistence":      {"Sprawdź autostart", "Review persistence"},
	"review_egress":           {"Zweryfikuj ruch wychodzący", "Review outbound traffic"},
	"verify_telemetry":        {"Sprawdź dostępność źródeł", "Verify telemetry"},
	"review_approved_changes": {"Porównaj z zatwierdzonymi zmianami", "Review approved changes"},
}
var gaps = map[string][2]string{
	"session_attribution":   {"Powiązanie sesji", "Session attribution"},
	"initial_access":        {"Początkowy dostęp", "Initial access"},
	"telemetry_coverage":    {"Pokrycie źródeł", "Telemetry coverage"},
	"file_provenance":       {"Pochodzenie pliku", "File origin"},
	"network_attribution":   {"Powiązanie ruchu", "Network attribution"},
	"authorization_context": {"Kontekst uprawnień", "Authorization context"},
	"data_impact":           {"Wpływ na dane", "Data impact"},
}

func unique(items []string, valid func(string) bool) bool {
	if items == nil {
		return false
	}
	nonempty := map[string]bool{}
	for _, id := range items {
		if id == "" || nonempty[id] || !valid(id) {
			return false
		}
		nonempty[id] = true
	}
	return true
}

var plain = regexp.MustCompile("^[\\p{L}\\p{M}\\p{N} ,.!?()–—-]+$")
var address = regexp.MustCompile(`[\p{L}\p{N}]\.[\p{L}\p{N}]`)

func safeText(s string, n int) bool {
	if strings.TrimSpace(s) == "" || utf8.RuneCountInString(s) > n || !plain.MatchString(s) || address.MatchString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func parse(b []byte, ids Map) (*Result, error) {
	var r Result
	if private.Decode(b, &r) != nil {
		return nil, private.Invalid
	}
	// The typed decoder is case-insensitive. Compare to the exact contract keys.
	var raw map[string]json.RawMessage
	if json.Unmarshal(b, &raw) != nil || len(raw) != 5 {
		return nil, private.Invalid
	}
	for _, k := range []string{"summary", "evidence_ids", "hypotheses", "gaps", "next_checks"} {
		if raw[k] == nil {
			return nil, private.Invalid
		}
	}
	var hypotheses []map[string]json.RawMessage
	if json.Unmarshal(raw["hypotheses"], &hypotheses) != nil {
		return nil, private.Invalid
	}
	validRefs := func(v []string) bool { return len(v) > 0 && unique(v, func(k string) bool { return ids[k] != "" }) }
	if !safeText(r.Summary, 600) || !validRefs(r.Evidence) || r.Hypotheses == nil || len(r.Hypotheses) > 3 || len(r.Checks) > 3 ||
		!unique(r.Gaps, func(k string) bool { return gaps[k][0] != "" }) || !unique(r.Checks, func(k string) bool { return checks[k][0] != "" }) {
		return nil, private.Invalid
	}
	seen := map[string]bool{}
	for i, h := range r.Hypotheses {
		raw := hypotheses[i]
		if len(raw) != 2 || raw["claim"] == nil || raw["evidence_ids"] == nil || seen[h.Claim] || !safeText(h.Claim, 300) || !validRefs(h.Evidence) {
			return nil, private.Invalid
		}
		seen[h.Claim] = true
	}
	return &r, nil
}
