// Package store commits evidence, source offsets, rule state, incidents and immutable
// notifications together. A failed transaction may be replayed without side effects.
package store

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	_ "modernc.org/sqlite"
	"net/url"
	"nps/internal/correlate"
	"nps/internal/normalize"
	"nps/internal/notify"
	"nps/internal/policy"
	"nps/internal/projection"
	"nps/internal/source"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const schema1 = `
 CREATE TABLE kv(k TEXT PRIMARY KEY, v BLOB NOT NULL);
 CREATE TABLE events(host TEXT,id TEXT,at INTEGER,body BLOB,PRIMARY KEY(host,id));
 CREATE INDEX horizon ON events(host,at);
 CREATE TABLE cases(id TEXT PRIMARY KEY, host TEXT, family TEXT, last INTEGER, severity TEXT, state TEXT, body BLOB);
 CREATE INDEX groups ON cases(host,family,last);
 CREATE TABLE outbox(id TEXT PRIMARY KEY, destination TEXT, incident TEXT, revision INTEGER, reason TEXT, severity TEXT, body BLOB, due INTEGER, attempts INTEGER DEFAULT 0, sent INTEGER, UNIQUE(destination,incident,revision,reason));
 CREATE INDEX pending ON outbox(destination,sent,due);
 PRAGMA user_version=1;`
const schema2 = `
 CREATE TABLE decisions(incident TEXT,at INTEGER,actor TEXT,action TEXT,reason TEXT);
 CREATE TABLE provenance(host TEXT,id TEXT,source TEXT,PRIMARY KEY(host,id,source));
 CREATE TABLE counters(name TEXT PRIMARY KEY,n INTEGER);
 PRAGMA user_version=2;`

type DB struct {
	*sql.DB
	FleetKey []byte
	Routes   []string
	Language string
	Rules    policy.Rules
	Limit    int64
}

func Open(dir string, create bool, limit int64) (*DB, error) {
	if create {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	if limit == 0 {
		limit = 1024
	}
	if limit < 8 || limit > 65536 {
		return nil, normalize.Invalid
	}
	path, err := filepath.Abs(filepath.Join(dir, "nps.db"))
	if err != nil {
		return nil, err
	}
	if st, e := os.Lstat(path); e == nil && !st.Mode().IsRegular() {
		return nil, normalize.Invalid
	}
	mode := "rw"
	if create {
		mode = "rwc"
	}
	u := url.URL{Scheme: "file", Path: path}
	db, err := sql.Open("sqlite", u.String()+"?mode="+mode+"&_pragma=busy_timeout(3000)&_pragma=foreign_keys(1)&_pragma=synchronous(FULL)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	d := &DB{DB: db, Rules: policy.Default(), Limit: limit << 20, Language: "pl", Routes: []string{"syslog"}}
	if err = d.init(create); err != nil {
		db.Close()
		return nil, err
	}
	return d, nil
}
func (d *DB) init(create bool) error {
	if _, err := d.Exec(fmt.Sprintf("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=256; PRAGMA journal_size_limit=8388608; PRAGMA max_page_count=%d", d.Limit/4096)); err != nil {
		return err
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var v int
	if err = tx.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v > 2 || (!create && v != 2) {
		return errors.New("unsupported schema")
	}
	for _, q := range []string{schema1, schema2}[v:] {
		if _, err = tx.Exec(q); err != nil {
			return err
		}
	}
	if create {
		if _, err = tx.Exec("INSERT OR IGNORE INTO kv VALUES('host',?)", notify.Token()); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func (d *DB) Host() string {
	var host string
	d.QueryRow("SELECT v FROM kv WHERE k='host'").Scan(&host)
	return host
}
func (d *DB) Get(key string, out any) error {
	var b []byte
	err := d.QueryRow("SELECT v FROM kv WHERE k=?", key).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}
func put(tx *sql.Tx, k string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT OR REPLACE INTO kv VALUES(?,?)", k, b)
	return err
}

type Batch struct {
	Events  []normalize.Event
	Health  []source.Health
	Cursors any
	At      int64
}
type state struct {
	Engine *correlate.Engine
	Latest int64
}

func (d *DB) Commit(b Batch) error {
	if len(b.Events) > 8192 {
		return normalize.Invalid
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = pressure(tx, &b, d.Limit); err != nil {
		return err
	}
	sort.SliceStable(b.Events, func(i, j int) bool { return b.Events[i].At < b.Events[j].At })
	states := map[string]*state{}
	duplicates := 0
	stmt, err := tx.Prepare("INSERT OR IGNORE INTO events VALUES(?,?,?,?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, e := range b.Events {
		if e.ID == "" || e.Host == "" || e.At < 0 {
			return normalize.Invalid
		}
		raw, err := json.Marshal(e)
		if err != nil {
			return err
		}
		res, err := stmt.Exec(e.Host, e.ID, e.At, raw)
		if err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT OR IGNORE INTO provenance VALUES(?,?,?)", e.Host, e.ID, e.Source); err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			duplicates++
			continue
		}
		s := states[e.Host]
		if s == nil {
			s = &state{Engine: correlate.New()}
			var raw []byte
			err = tx.QueryRow("SELECT v FROM kv WHERE k=?", "rules:"+e.Host).Scan(&raw)
			if err == nil {
				if err = json.Unmarshal(raw, s); err != nil {
					return err
				}
			} else if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			states[e.Host] = s
		}
		if e.At < s.Latest {
			if err = d.revisit(tx, s, e, b.At); err != nil {
				return err
			}
		} else {
			s.Latest = e.At
			if hits := s.Engine.Apply(e, d.Rules); len(hits) > 0 {
				if err = d.signal(tx, e, hits, b.At); err != nil {
					return err
				}
			}
		}
	}
	for k, s := range states {
		s.Engine.Prune(s.Latest)
		if err = put(tx, "rules:"+k, s); err != nil {
			return err
		}
	}
	if duplicates > 0 {
		if _, err = tx.Exec("INSERT INTO counters VALUES('duplicates',?) ON CONFLICT(name) DO UPDATE SET n=n+excluded.n", duplicates); err != nil {
			return err
		}
	}
	if err = put(tx, "last_sample", b.At); err != nil {
		return err
	}
	if b.Health != nil {
		if err = put(tx, "health", b.Health); err != nil {
			return err
		}
	}
	if b.Cursors != nil {
		if err = put(tx, "cursors", b.Cursors); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Re-evaluate the affected time window and emit only new evidence or new correlations.
func (d *DB) revisit(tx *sql.Tx, s *state, e normalize.Event, now int64) error {
	rows, err := tx.Query("SELECT body FROM events WHERE host=? AND at BETWEEN ? AND ? ORDER BY at,rowid LIMIT 50001", e.Host, e.At-7440, e.At+7440)
	if err != nil {
		return err
	}
	defer rows.Close()
	before, after := correlate.New(), correlate.New()
	var records []normalize.Event
	for rows.Next() {
		var raw []byte
		var v normalize.Event
		if err = rows.Scan(&raw); err != nil {
			return err
		}
		if err = json.Unmarshal(raw, &v); err != nil {
			return err
		}
		records = append(records, v)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if len(records) > 50000 {
		return errors.New("late window overflow")
	}
	for _, v := range records {
		var old []correlate.Hit
		if e.ID != v.ID {
			old = before.Apply(v, d.Rules)
		}
		hits := after.Apply(v, d.Rules)
		if len(hits) > len(old) {
			// Existing evidence is already linked. Append only the new inference.
			if len(old) > 0 {
				hits = hits[len(old):]
			}
			v.Detail = "late window"
			if err = d.signal(tx, v, hits, now); err != nil {
				return err
			}
		}
	}
	if s.Latest <= e.At+7440 {
		for k, t := range after.Last {
			if t > s.Engine.Last[k] {
				s.Engine.Last[k] = t
			}
		}
		for k, t := range after.Logins {
			s.Engine.Logins[k] = t
		}
		for k, t := range after.Targets {
			s.Engine.Targets[k] = t
		}
		for _, r := range records {
			if r.Kind == "binary.changed" {
				delete(s.Engine.Images, r.Object)
			}
		}
		for k, v := range after.Images {
			s.Engine.Images[k] = v
		}
	}
	return nil
}
func score(sev string) int { return map[string]int{"medium": 1, "high": 2, "critical": 3}[sev] }
func (d *DB) signal(tx *sql.Tx, e normalize.Event, hits []correlate.Hit, now int64) error {
	top := hits[0]
	for _, h := range hits {
		if score(h.Severity) > score(top.Severity) {
			top = h
		}
	}
	family := "security"
	window := int64(600)
	switch {
	case strings.HasPrefix(top.Rule, "HEALTH"):
		family = top.Rule + "-" + e.Source
		window = 86400
	case strings.HasPrefix(top.Rule, "ADAPTER"):
		family = e.Source + ":" + e.Object
	case strings.HasPrefix(top.Rule, "CPU") || top.Rule == "NET-02":
		family = top.Rule + "-" + e.Object
	case strings.HasPrefix(top.Rule, "AUTH"):
		window = 7440
	}
	var c projection.Incident
	var raw []byte
	err := tx.QueryRow("SELECT body FROM cases WHERE host=? AND family=? AND last BETWEEN ? AND ? AND state!='resolved' ORDER BY last DESC LIMIT 1", e.Host, family, e.At-window, e.At+window).Scan(&raw)
	reason := ""
	if errors.Is(err, sql.ErrNoRows) {
		c = projection.Incident{ID: notify.Token(), Severity: top.Severity, Rule: top.Rule, State: "open", First: e.At, Last: e.At}
		reason = "opened"
	} else if err != nil {
		return err
	} else {
		if err = json.Unmarshal(raw, &c); err != nil {
			return err
		}
		if score(top.Severity) > score(c.Severity) {
			c.Severity = top.Severity
			c.Rule = top.Rule
			reason = "escalated"
		}
	}
	c.First = min(c.First, e.At)
	c.Last = max(c.Last, e.At)
	c.Revision++
	newEvidence := true
	for _, old := range c.Events {
		if old.ID == e.ID {
			newEvidence = false
			break
		}
	}
	if newEvidence {
		c.Count++
	}
	for _, h := range hits {
		if !newEvidence {
			duplicate := false
			for _, prior := range c.Events {
				if prior.ID == e.ID && prior.Rule == h.Rule {
					duplicate = true
					break
				}
			}
			if duplicate {
				continue
			}
		}
		detail := e.Detail
		if h.Rule == "CORR-01" {
			detail = "temporal correlation only"
		}
		ev := projection.Evidence{ID: e.ID, At: e.At, Rule: h.Rule, Source: e.Source, Kind: e.Kind, Detail: detail}
		c.Events = append(c.Events, ev)
	}
	sort.SliceStable(c.Events, func(i, j int) bool { return c.Events[i].At < c.Events[j].At })
	if len(c.Events) > 32 {
		c.Events = append(c.Events[:1], c.Events[len(c.Events)-31:]...)
	}
	raw, err = json.Marshal(c)
	if err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT OR REPLACE INTO cases VALUES(?,?,?,?,?,?,?)", c.ID, e.Host, family, c.Last, c.Severity, c.State, raw); err != nil {
		return err
	}
	for _, route := range d.Routes {
		if route == "hub" {
			for _, hit := range hits {
				fact := c
				fact.Rule = hit.Rule
				fact.Severity = hit.Severity
				fact.Last = e.At
				fact.Count = 1
				fact.Events = []projection.Evidence{{ID: e.ID, At: e.At, Rule: hit.Rule, Source: e.Source, Kind: e.Kind}}
				if err = d.queue(tx, fact, e.Host, route, "evidence-"+hit.Rule, now, e); err != nil {
					return err
				}
			}
		} else if reason != "" {
			if err = d.queue(tx, c, e.Host, route, reason, now); err != nil {
				return err
			}
		}
	}
	return nil
}
func (d *DB) alias(kind, value string) string {
	if len(d.FleetKey) != 32 || value == "" {
		return ""
	}
	mac := hmac.New(sha256.New, d.FleetKey)
	mac.Write([]byte(kind + "|" + value))
	return hex.EncodeToString(mac.Sum(nil))
}
func (d *DB) queue(tx *sql.Tx, c projection.Incident, host, route, reason string, now int64, observation ...normalize.Event) error {
	m := notify.Build(c, host, reason, d.Language, c.Last)
	if route == "hub" && len(observation) > 0 {
		e := observation[0]
		if c.Rule == "AUTH-01" || c.Rule == "AUTH-02" {
			m.FleetSource = d.alias("auth", e.Src)
		}
		if c.Rule == "FIM-01" {
			m.FleetImage = d.alias("image", e.Image)
		}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if c.Severity == "medium" && route != "hub" {
		now += 900
	}
	_, err = tx.Exec("INSERT OR IGNORE INTO outbox(id,destination,incident,revision,reason,severity,body,due) VALUES(?,?,?,?,?,?,?,?)", m.Delivery, route, c.ID, c.Revision, reason, c.Severity, raw, now)
	return err
}
