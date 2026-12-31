package hub

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"time"

	"nps/internal/hub/private"
)

const schema = `
 CREATE TABLE IF NOT EXISTS hosts(
 host TEXT PRIMARY KEY, org TEXT NOT NULL, last INTEGER NOT NULL,
 missing INTEGER NOT NULL DEFAULT 0, blind INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS peers(
 cert TEXT PRIMARY KEY, host TEXT NOT NULL, deadline INTEGER NOT NULL, enrolled INTEGER DEFAULT 0,
 revoked INTEGER DEFAULT 0, beat INTEGER DEFAULT 0, sent INTEGER, seq INTEGER DEFAULT 0,
 minute INTEGER DEFAULT -1, requests INTEGER DEFAULT 0);
 CREATE UNIQUE INDEX IF NOT EXISTS active_peer ON peers(host) WHERE revoked=0;
 CREATE TABLE IF NOT EXISTS events(
 host TEXT NOT NULL, id TEXT NOT NULL, incident TEXT NOT NULL, cert TEXT NOT NULL,
 received INTEGER NOT NULL, seq INTEGER NOT NULL, body BLOB NOT NULL,
 PRIMARY KEY(host,id),UNIQUE(cert,seq));
 CREATE INDEX IF NOT EXISTS by_incident ON events(host,incident,received);
 CREATE TABLE IF NOT EXISTS alerts(
 id INTEGER PRIMARY KEY, host TEXT NOT NULL, at INTEGER NOT NULL, since INTEGER NOT NULL,
 kind TEXT NOT NULL, severity TEXT NOT NULL, incident TEXT NOT NULL,
 printed INTEGER DEFAULT 0, delivered INTEGER DEFAULT 0, attempts INTEGER DEFAULT 0, due INTEGER DEFAULT 0);
 CREATE INDEX IF NOT EXISTS delivery ON alerts(delivered,due);
 CREATE TABLE IF NOT EXISTS ntfy_scope(slot INTEGER PRIMARY KEY, digest TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS audit(at INTEGER, action TEXT, cert TEXT);
 CREATE TABLE IF NOT EXISTS progress(slot INTEGER PRIMARY KEY, at INTEGER);
 CREATE TABLE IF NOT EXISTS confirmations(org TEXT,host TEXT,incident TEXT,action TEXT,at INTEGER,PRIMARY KEY(org,host,incident,action));
`

type Receiver struct {
	db  *sql.DB
	now func() time.Time
}

func Open(dir string, readOnly bool) (*Receiver, error) {
	db, e := private.DB(dir, "hub.db", readOnly, schema)
	if e != nil {
		return nil, e
	}
	return &Receiver{db, time.Now}, nil
}
func (h *Receiver) Close() error { return h.db.Close() }

// Pair pre-authorizes exactly one client leaf for ten minutes. The first
// fresh heartbeat must prove possession of its key via mutually verified TLS.
func (h *Receiver) Pair(org, leafFile, caFile string) error {
	p, e := roots(caFile)
	if e != nil {
		return e
	}
	raw, e := private.Read(leafFile, false)
	if e != nil {
		return e
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return invalid
	}
	leaf, e := x509.ParseCertificate(block.Bytes)
	if e != nil || leaf.IsCA {
		return invalid
	}
	if _, e = leaf.Verify(x509.VerifyOptions{Roots: p, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, CurrentTime: h.now()}); e != nil {
		return invalid
	}
	host := leaf.Subject.CommonName
	if !hostID.MatchString(host) || !identifier.MatchString(org) {
		return invalid
	}
	now, fp := h.now().Unix(), fingerprint(leaf)
	tx, e := h.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.Exec("INSERT OR IGNORE INTO hosts(host,org,last) VALUES(?,?,?)", host, org, now); e != nil {
		return e
	}
	var owner string
	if tx.QueryRow("SELECT org FROM hosts WHERE host=?", host).Scan(&owner) != nil || owner != org {
		return invalid
	}
	if _, e = tx.Exec("INSERT INTO peers(cert,host,deadline) VALUES(?,?,?)", fp, host, now+600); e != nil {
		return e
	}
	if _, e = tx.Exec("INSERT INTO audit VALUES(?, 'pair', ?)", now, fp); e != nil {
		return e
	}
	return tx.Commit()
}

// Revoke disables writes immediately even on open connections. It deliberately
// leaves independent outage monitoring active.
func (h *Receiver) Revoke(host string) error {
	tx, e := h.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var cert string
	if e = tx.QueryRow("UPDATE peers SET revoked=1 WHERE host=? AND revoked=0 RETURNING cert", host).Scan(&cert); e != nil {
		return e
	}
	if _, e = tx.Exec("INSERT INTO audit VALUES(?, 'revoke', ?)", h.now().Unix(), cert); e != nil {
		return e
	}
	return tx.Commit()
}

func (h *Receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.URL.Path != "/v1/append" || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	cert := r.TLS.VerifiedChains[0][0]
	now := h.now()
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var p envelope
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if e != nil || private.Decode(b, &p) != nil || p.Version != 1 || p.Seq <= 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch e = h.accept(r.Context(), cert, p, now.Unix()); {
	case e == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(e, invalid):
		w.WriteHeader(http.StatusForbidden)
	case errors.Is(e, errLimit):
		w.WriteHeader(http.StatusTooManyRequests)
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

var errLimit = errors.New("rate limited")

func (h *Receiver) accept(ctx context.Context, cert *x509.Certificate, p envelope, now int64) error {
	host, fp := cert.Subject.CommonName, fingerprint(cert)
	tx, e := h.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var deadline, beat, seq, minute, requests int64
	var sent sql.NullInt64
	var enrolled bool
	e = tx.QueryRow(`SELECT deadline,enrolled,beat,sent,seq,minute,requests FROM peers
 WHERE cert=? AND host=? AND revoked=0`, fp, host).Scan(&deadline, &enrolled, &beat, &sent, &seq, &minute, &requests)
	if errors.Is(e, sql.ErrNoRows) || !enrolled && now >= deadline {
		return invalid
	}
	if e != nil {
		return e
	}
	if p.Event == nil {
		if p.Sent == nil || p.Healthy == nil || p.Seq <= beat || *p.Sent < now-30 || *p.Sent > now+30 || sent.Valid && *p.Sent <= sent.Int64 {
			return invalid
		}
		if e = heartbeat(tx, host, now, *p.Healthy); e != nil {
			return e
		}
		if _, e = tx.Exec("UPDATE peers SET enrolled=1,beat=?,sent=? WHERE cert=?", p.Seq, *p.Sent, fp); e != nil {
			return e
		}
	} else {
		ev := p.Event
		if !enrolled || p.Sent != nil || p.Healthy != nil || !ev.valid() || ev.At > now+30 {
			return invalid
		}
		if minute != now/60 {
			minute = now / 60
			requests = 0
		}
		if requests >= 6000 {
			return errLimit
		}
		body, e := json.Marshal(ev)
		if e != nil {
			return e
		}
		var prior []byte
		e = tx.QueryRow("SELECT body FROM events WHERE host=? AND id=?", host, ev.ID).Scan(&prior)
		switch {
		case e == nil:
			if string(prior) != string(body) {
				// An ACK might have been lost before fleet aliases were
				// withdrawn. Accept only their removal, never a new value,
				// and leave the historical record unchanged.
				var old Event
				if ev.Source != "" || ev.Package != "" || private.Decode(prior, &old) != nil {
					return invalid
				}
				old.Source, old.Package = "", ""
				if old != *ev {
					return invalid
				}
			}
		case errors.Is(e, sql.ErrNoRows):
			if p.Seq <= seq {
				return invalid
			}
			_, e = tx.Exec("INSERT INTO events(host,id,incident,cert,received,seq,body) VALUES(?,?,?,?,?,?,?)", host, ev.ID, ev.Incident, fp, now, p.Seq, body)
			if e != nil {
				return e
			}
			if ev.Severity == "high" || ev.Severity == "critical" {
				// Separate evidence rows may belong to one revision. Notify once per
				// incident and level, including when a critical message overtakes a high one.
				_, e = tx.Exec(`INSERT INTO alerts(host,at,since,kind,severity,incident)
 SELECT ?,?,?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM alerts WHERE host=? AND incident=? AND at>=? AND (severity='critical' OR severity=?))`,
					host, now, ev.At, ev.Rule, ev.Severity, ev.Incident, host, ev.Incident, now-900, ev.Severity)
				if e != nil {
					return e
				}
			}
		default:
			return e
		}
		if _, e = tx.Exec("UPDATE peers SET seq=max(seq,?),minute=?,requests=? WHERE cert=?", p.Seq, minute, requests+1, fp); e != nil {
			return e
		}
	}
	return tx.Commit()
}

func queue(tx *sql.Tx, host string, now, since int64, kind, severity, incident string) error {
	_, e := tx.Exec("INSERT INTO alerts(host,at,since,kind,severity,incident) VALUES(?,?,?,?,?,?)", host, now, since, kind, severity, incident)
	return e
}
func heartbeat(tx *sql.Tx, host string, now int64, healthy bool) error {
	var missing, blind bool
	var last int64
	if e := tx.QueryRow("SELECT missing,blind,last FROM hosts WHERE host=?", host).Scan(&missing, &blind, &last); e != nil {
		return e
	}
	if now < last {
		return invalid
	}
	// A signal exactly on the deadline cannot silently skip an outage between ticks.
	if !missing && now-last >= 180 {
		if e := queue(tx, host, now, last, "HEALTH-02", "critical", ""); e != nil {
			return e
		}
		missing = true
	}
	if missing {
		if e := queue(tx, host, now, last, "contact_restored", "info", ""); e != nil {
			return e
		}
	}
	if healthy == blind {
		kind, severity := "sources_unavailable", "high"
		if healthy {
			kind, severity = "sources_restored", "info"
		}
		if e := queue(tx, host, now, now, kind, severity, ""); e != nil {
			return e
		}
	}
	_, e := tx.Exec("UPDATE hosts SET last=?,missing=0,blind=? WHERE host=?", now, !healthy, host)
	return e
}

// Tick uses the receiver clock, never sender timestamps.
func (h *Receiver) Tick() error {
	now := h.now().Unix()
	tx, e := h.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.Exec(`INSERT INTO alerts(host,at,since,kind,severity,incident)
 SELECT host,?,last,'HEALTH-02','critical','' FROM hosts WHERE missing=0 AND last<=?`, now, now-180); e != nil {
		return e
	}
	if _, e = tx.Exec("UPDATE hosts SET missing=1 WHERE missing=0 AND last<=?", now-180); e != nil {
		return e
	}
	if _, e = tx.Exec("INSERT OR REPLACE INTO progress VALUES(1,?)", now); e != nil {
		return e
	}
	return tx.Commit()
}
