package ai

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"nps/internal/hub/private"
)

// A model change needs a contract and price review. Values are ceilings, in
// micro-USD per million tokens. No default billing plan is activated.
const (
	Snapshot  = "gpt-5.4-mini-2026-03-17"
	inputCap  = 272000
	outputCap = 1200
)

type Policy struct {
	Enabled  bool   `json:"enabled"`
	Org      string `json:"org"`
	Host     string `json:"host"`
	Locale   string `json:"locale"`
	Model    string `json:"model"`
	Input    int64  `json:"input_micro_per_million"`
	Output   int64  `json:"output_micro_per_million"`
	Daily    int64  `json:"daily_micro"`
	Monthly  int64  `json:"monthly_micro"`
	Expires  int64  `json:"expires_utc"`
	Approval string `json:"approval"`
}

func (p Policy) Digest() string {
	p.Approval = ""
	b, _ := json.Marshal(p)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}
func (p Policy) valid(c Case, t time.Time) bool {
	return p.Enabled && p.Approval == p.Digest() && p.Host == c.Host && p.Org == c.Org &&
		(p.Locale == "pl" || p.Locale == "en") && p.Model == Snapshot && p.Input >= 750000 && p.Output >= 4500000 &&
		p.Input <= 1_000_000_000 && p.Output <= 1_000_000_000 && p.Daily > 0 && p.Daily <= p.Monthly &&
		p.Monthly <= 1_000_000_000 && t.Unix()+16 < p.Expires && p.Expires <= t.Unix()+31*86400
}
func (p Policy) cost(in, out int64) int64 {
	return (p.Input*in+999999)/1_000_000 + (p.Output*out+999999)/1_000_000
}

const ddl = `
 CREATE TABLE IF NOT EXISTS ledger(
 fingerprint TEXT PRIMARY KEY, created INTEGER NOT NULL, day TEXT NOT NULL, month TEXT NOT NULL,
 amount INTEGER NOT NULL, code TEXT NOT NULL, host TEXT NOT NULL, org TEXT NOT NULL,
 incident TEXT NOT NULL, revision INTEGER NOT NULL, locale TEXT NOT NULL,
 result BLOB, refs BLOB);
 CREATE INDEX IF NOT EXISTS by_month ON ledger(month);
`

type Ledger struct{ db *sql.DB }

// PermitRetry preserves all previous charges. Only a terminal failure may
// be retried, and the next explicit analysis must make a fresh reservation.
func (l *Ledger) PermitRetry(c Case) error {
	r, e := l.db.Exec(`UPDATE ledger SET fingerprint=fingerprint||':attempt:'||rowid
	 WHERE fingerprint=? AND code NOT IN ('ok','reserved')`, c.fingerprint())
	if e != nil {
		return e
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return private.Invalid
	}
	return nil
}

func OpenLedger(dir string) (*Ledger, error) {
	db, e := private.DB(dir, "quota.db", false, ddl)
	if e != nil {
		return nil, e
	}
	return &Ledger{db}, nil
}
func (l *Ledger) Close() error { return l.db.Close() }

var errBudget = errors.New("quota")
var errDuplicate = errors.New("duplicate")

// BEGIN IMMEDIATE serializes both the calendar sums and unique reservation,
// even when multiple worker processes have separate SQLite connections.
func (l *Ledger) reserve(t time.Time, p Policy, c Case) error {
	t = t.UTC()
	if t.Hour() == 23 && t.Minute() == 59 && t.Second() >= 40 {
		return errBudget
	}
	day, month := t.Format("2006-01-02"), t.Format("2006-01")
	tx, e := l.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var exists bool
	var last int64
	if e = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM ledger WHERE fingerprint=?),coalesce(max(created),0) FROM ledger", c.fingerprint()).Scan(&exists, &last); e != nil {
		return e
	}
	if exists {
		return errDuplicate
	}
	if t.Unix() < last {
		return errBudget
	}
	var d, m int64
	if e = tx.QueryRow("SELECT coalesce(sum(CASE WHEN day=? THEN amount ELSE 0 END),0),coalesce(sum(amount),0) FROM ledger WHERE month=?", day, month).Scan(&d, &m); e != nil {
		return e
	}
	amount := p.cost(inputCap, outputCap)
	if d+amount > p.Daily || m+amount > p.Monthly {
		return errBudget
	}
	_, e = tx.Exec("INSERT INTO ledger(fingerprint,created,day,month,amount,code,host,org,incident,revision,locale) VALUES(?,?,?,?,?,'reserved',?,?,?,?,?)",
		c.fingerprint(), t.Unix(), day, month, amount, c.Host, c.Org, c.Incident, c.Revision, p.Locale)
	if e != nil {
		return e
	}
	return tx.Commit()
}
func (l *Ledger) finish(c Case, code string, cost int64, r *Result, ids Map) error {
	var result, refs []byte
	if r != nil {
		result, _ = json.Marshal(r)
		refs, _ = json.Marshal(ids)
	}
	res, e := l.db.Exec("UPDATE ledger SET amount=?,code=?,result=?,refs=? WHERE fingerprint=? AND code='reserved'", cost, code, result, refs, c.fingerprint())
	if e != nil {
		return e
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return private.Invalid
	}
	return nil
}
func (l *Ledger) Comment(c Case, locale string) (*Result, Map, error) {
	var b, ref []byte
	e := l.db.QueryRow("SELECT result,refs FROM ledger WHERE fingerprint=? AND host=? AND org=? AND incident=? AND revision=? AND locale=? AND code='ok'",
		c.fingerprint(), c.Host, c.Org, c.Incident, c.Revision, locale).Scan(&b, &ref)
	if e != nil {
		return nil, nil, e
	}
	ids := Map{}
	if private.Decode(ref, &ids) != nil {
		return nil, nil, private.Invalid
	}
	_, valid, e := c.Project(locale)
	if e != nil || len(ids) != len(valid) {
		return nil, nil, private.Invalid
	}
	for k, v := range ids {
		if valid[k] != v {
			return nil, nil, private.Invalid
		}
	}
	r, e := parse(b, ids)
	return r, ids, e
}

type Stat struct {
	Month    string `json:"month"`
	Code     string `json:"code"`
	Requests int64  `json:"requests"`
	MicroUSD int64  `json:"micro_usd"`
}

func (l *Ledger) Stats() ([]Stat, error) {
	rows, e := l.db.Query("SELECT month,code,count(*),sum(amount) FROM ledger GROUP BY month,code ORDER BY month,code")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	list := []Stat{}
	for rows.Next() {
		var s Stat
		if e = rows.Scan(&s.Month, &s.Code, &s.Requests, &s.MicroUSD); e != nil {
			return nil, e
		}
		list = append(list, s)
	}
	return list, rows.Err()
}
