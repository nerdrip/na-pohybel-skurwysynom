package hub

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

type Record struct {
	Host     string `json:"host"`
	Issuer   string `json:"client_cert_sha256"`
	Received int64  `json:"received"`
	Event
}
type Finding struct {
	Type      string `json:"type"`
	Host      string `json:"host"`
	At        int64  `json:"at"`
	OtherHost string `json:"other_host,omitempty"`
}
type History struct {
	Records   []Record  `json:"records"`
	Signals   []Finding `json:"signals"`
	Truncated bool      `json:"truncated"`
}

// History enforces organization membership by JOIN before any matching.
func (h *Receiver) History(org, host, incident string, limit int) (History, error) {
	var hist History
	if !identifier.MatchString(org) || (host != "" && !hostID.MatchString(host)) || (incident != "" && !identifier.MatchString(incident)) || limit < 1 || limit > 10000 {
		return hist, invalid
	}
	rows, e := h.db.Query(`SELECT host,cert,received,body FROM events JOIN hosts USING(host)
 WHERE org=? AND (?='' OR host=?) AND (?='' OR incident=?)
 ORDER BY received DESC,seq DESC LIMIT ?`, org, host, host, incident, incident, limit+1)
	if e != nil {
		return hist, e
	}
	defer rows.Close()
	hist.Records = []Record{}
	for rows.Next() {
		if len(hist.Records) >= limit {
			hist.Truncated = true
			break
		}
		var r Record
		var body []byte
		if e = rows.Scan(&r.Host, &r.Issuer, &r.Received, &body); e != nil {
			return History{}, e
		}
		if json.Unmarshal(body, &r.Event) != nil || !r.Event.valid() {
			return History{}, invalid
		}
		hist.Records = append(hist.Records, r)
	}
	if e = rows.Err(); e != nil {
		return History{}, e
	}
	sort.Slice(hist.Records, func(i, j int) bool {
		a, b := hist.Records[i], hist.Records[j]
		if a.At != b.At {
			return a.At < b.At
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Revision != b.Revision {
			return a.Revision < b.Revision
		}
		return a.ID < b.ID
	})
	hist.Signals = compare(hist.Records)
	return hist, nil
}
func compare(records []Record) []Finding {
	type baseline struct {
		first int64
		total int
		hours [24]int
	}
	hours := map[string]baseline{}
	recent := map[string]Record{}
	signals := []Finding{}
	for _, r := range records {
		if r.Rule == "AUTH-01" {
			b := hours[r.Host]
			if b.total == 0 {
				b.first = r.At
			}
			hour := time.Unix(r.At, 0).UTC().Hour()
			if b.total >= 10 && r.At-b.first >= 7*86400 && b.hours[hour] == 0 {
				signals = append(signals, Finding{"new_login_hour_utc", r.Host, r.At, ""})
			}
			b.hours[hour]++
			b.total++
			hours[r.Host] = b
		}
		for _, item := range []struct{ kind, alias string }{{"shared_source", r.Source}, {"same_package_change", r.Package}} {
			if item.alias == "" {
				continue
			}
			k := item.kind + item.alias
			if prev, ok := recent[k]; ok && prev.Host != r.Host && r.At-prev.At <= 600 {
				signals = append(signals, Finding{item.kind, r.Host, r.At, prev.Host})
			}
			recent[k] = r
		}
	}
	return signals
}

var actions = map[string][2]string{
	"access_reviewed":  {"Sprawdzono historię dostępu", "Access history reviewed"},
	"keys_rotated":     {"Wymieniono klucze", "Keys rotated"},
	"host_isolated":    {"Odizolowano host", "Host isolated"},
	"package_verified": {"Zweryfikowano pakiet", "Package verified"},
	"egress_reviewed":  {"Sprawdzono ruch wychodzący", "Outbound traffic reviewed"},
}

func (h *Receiver) Confirm(org, host, incident, action string) error {
	if _, ok := actions[action]; !ok {
		return invalid
	}
	r, e := h.db.Exec(`INSERT INTO confirmations(org,host,incident,action,at)
 SELECT ?,?,?,?,? WHERE EXISTS(SELECT 1 FROM events JOIN hosts USING(host) WHERE org=? AND host=? AND incident=?)`,
		org, host, incident, action, h.now().Unix(), org, host, incident)
	if e != nil {
		return e
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return invalid
	}
	return nil
}
func (h *Receiver) Report(w io.Writer, org, host, incident, locale string) error {
	if host == "" || incident == "" || locale != "pl" && locale != "en" {
		return invalid
	}
	hist, e := h.History(org, host, incident, 1000)
	if e != nil || len(hist.Records) == 0 {
		return invalid
	}
	idx := 0
	if locale == "en" {
		idx = 1
	}
	tr := func(pl, en string) string { return [2]string{pl, en}[idx] }
	stamp := func(at int64) string { return time.Unix(at, 0).UTC().Format(time.RFC3339) }
	var s strings.Builder
	fmt.Fprintln(&s, tr("Zaobserwowane sygnały", "Observed signals"))
	for _, r := range hist.Records {
		fmt.Fprintf(&s, "%s %s %s ×%d · %s %s · %s %s\n", stamp(r.At), r.Rule, r.Severity, r.Count, tr("odbiór", "received"), stamp(r.Received), tr("certyfikat", "certificate"), r.Issuer)
	}
	if hist.Truncated {
		fmt.Fprintln(&s, tr("Zakres ograniczony do ostatnich 1000 wpisów.", "Limited to the latest 1000 records."))
	}
	fmt.Fprintln(&s, tr("Nie ustalono tożsamości sprawcy ani wpływu na dane.", "Identity and data impact have not been established."))
	rows, e := h.db.Query("SELECT action,at FROM confirmations WHERE host=? AND org=? AND incident=? ORDER BY at,action", host, org, incident)
	if e != nil {
		return e
	}
	defer rows.Close()
	lines := []string{}
	for rows.Next() {
		var a string
		var at int64
		if e = rows.Scan(&a, &at); e != nil {
			return e
		}
		if _, ok := actions[a]; !ok {
			return invalid
		}
		lines = append(lines, stamp(at)+" "+actions[a][idx])
	}
	if e = rows.Err(); e != nil {
		return e
	}
	if len(lines) == 0 {
		lines = append(lines, tr("Brak potwierdzonych działań.", "No actions confirmed."))
	}
	fmt.Fprintln(&s, tr("\nPotwierdzenia operatora (czas potwierdzenia)", "\nOperator confirmations (time of confirmation)"))
	fmt.Fprintln(&s, strings.Join(lines, "\n"))
	fmt.Fprintln(&s, tr("\nSzkic do Abuse · wymaga ręcznej weryfikacji i wysyłki", "\nAbuse draft · review and send manually"))
	fmt.Fprintln(&s, tr("Dziękujemy za zgłoszenie. Stan potwierdzony przez administratora", "Thank you for the report. Status confirmed by the administrator"))
	fmt.Fprintln(&s, strings.Join(lines, "\n"))
	fmt.Fprintln(&s, tr("Wpływ na dane pozostaje nieustalony.", "The data impact remains undetermined."))
	_, e = io.WriteString(w, s.String())
	return e
}

func (h *Receiver) AlertHistory(org string) ([]Alert, error) {
	if !identifier.MatchString(org) {
		return nil, invalid
	}
	rows, e := h.db.Query(`SELECT id,host,at,since,kind,severity,incident FROM alerts JOIN hosts USING(host)
 WHERE org=? ORDER BY id DESC LIMIT 1000`, org)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	list := []Alert{}
	for rows.Next() {
		var a Alert
		if e = rows.Scan(&a.ID, &a.Host, &a.At, &a.Since, &a.Kind, &a.Severity, &a.Incident); e != nil {
			return nil, e
		}
		list = append(list, a)
	}
	return list, rows.Err()
}
