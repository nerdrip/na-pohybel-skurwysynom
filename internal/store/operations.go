package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"nps/internal/normalize"
	"nps/internal/notify"
	"nps/internal/projection"
	"nps/internal/source"
	"os"
	"strconv"
)

func (d *DB) Case(id string) (projection.Incident, error) {
	var c projection.Incident
	var raw []byte
	if err := d.QueryRow("SELECT body FROM cases WHERE id=?", id).Scan(&raw); err != nil {
		return c, err
	}
	return c, json.Unmarshal(raw, &c)
}
func (d *DB) Decide(id, state, reason string, at int64) error {
	if state != "acknowledged" && state != "investigating" && state != "resolved" || len(reason) > 256 || state == "resolved" && reason == "" {
		return normalize.Invalid
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var raw []byte
	var c projection.Incident
	var host string
	if err = tx.QueryRow("SELECT body,host FROM cases WHERE id=?", id).Scan(&raw, &host); err != nil {
		return err
	}
	if err = json.Unmarshal(raw, &c); err != nil {
		return err
	}
	if c.State == state {
		return nil
	}
	if c.State == "resolved" || c.State == "investigating" && state == "acknowledged" {
		return normalize.Invalid
	}
	c.State = state
	c.Revision++
	raw, err = json.Marshal(c)
	if err != nil {
		return err
	}
	if _, err = tx.Exec("UPDATE cases SET state=?,body=? WHERE id=?", state, raw, id); err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO decisions VALUES(?,?,?,?,?)", id, at, strconv.Itoa(os.Getuid()), state, reason); err != nil {
		return err
	}
	if state == "resolved" {
		for _, route := range d.Routes {
			if err = d.queue(tx, c, host, route, "resolved", at); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}
func (d *DB) View(at int64, rows []source.Tool) (projection.View, error) {
	v := projection.View{V: 1, Version: "0.1.0", At: at, Hub: "unconfigured", Updates: "manual", Sources: []source.Health{}, Channels: []projection.Channel{}, Cases: []projection.Incident{}}
	if err := d.Get("health", &v.Sources); err != nil {
		return v, err
	}
	if rows == nil {
		if err := d.Get("catalog", &rows); err != nil {
			return v, err
		}
	}
	if err := d.Get("updates", &v.Updates); err != nil {
		return v, err
	}
	for _, r := range d.Routes {
		if r == "hub" {
			v.Hub = "configured"
		}
		ch := projection.Channel{ID: r, Status: "ready"}
		var failed int
		if err := d.QueryRow("SELECT coalesce(max(sent),0),count(*) FILTER(WHERE sent IS NULL),count(*) FILTER(WHERE sent IS NULL AND attempts>0) FROM outbox WHERE destination=?", r).Scan(&ch.LastSuccess, &ch.Pending, &failed); err != nil {
			return v, err
		}
		if ch.Pending > 0 {
			ch.Status = "pending"
		}
		if failed > 0 {
			ch.Status = "error"
		}
		v.Channels = append(v.Channels, ch)
	}
	hs := append([]source.Health{}, v.Sources...)
	for _, c := range v.Channels {
		if c.LastSuccess > 0 && c.Status != "error" {
			hs = append(hs, source.Health{ID: c.ID, LastSuccess: c.LastSuccess, Status: "ok"})
		}
	}
	v.Tools = source.Coverage(rows, hs)
	var total int
	if err := d.QueryRow("SELECT count(*) FROM cases").Scan(&total); err != nil {
		return v, err
	}
	if total > 100 {
		v.Sources = append(v.Sources, source.Health{ID: "history", Status: "partial", LastSuccess: at, Detail: fmt.Sprintf("100 of %d cases in projection; use CLI pagination", total)})
	}
	entries, err := d.List(0, 100)
	v.Cases = entries
	return v, err
}
func (d *DB) List(offset, limit int) ([]projection.Incident, error) {
	var v projection.View
	v.Cases = []projection.Incident{}
	if offset < 0 || limit < 1 || limit > 100 {
		return nil, normalize.Invalid
	}
	rs, err := d.Query("SELECT body FROM cases ORDER BY state='resolved',CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END,last DESC,id LIMIT ? OFFSET ?", limit, offset)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	for rs.Next() {
		var raw []byte
		var c projection.Incident
		if err = rs.Scan(&raw); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(raw, &c); err != nil {
			return nil, err
		}
		v.Cases = append(v.Cases, c)
	}
	return v.Cases, rs.Err()
}
func (d *DB) Configure(rows []source.Tool, updates string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for k, v := range map[string]any{"catalog": rows, "routes": d.Routes, "updates": updates} {
		if err = put(tx, k, v); err != nil {
			return err
		}
	}
	// Retain cancelled rows for audit but do not revive on later reconfiguration.
	if _, err = tx.Exec("UPDATE outbox SET sent=-1 WHERE sent IS NULL AND destination NOT IN (SELECT value FROM json_each(?))", mustRoutes(d.Routes)); err != nil {
		return err
	}
	// This queue and the separate Hub relay both survive restarts. Withdraw
	// aliases here too, before a later key restoration could resume delivery.
	if len(d.FleetKey) != 32 {
		if _, err = tx.Exec(`UPDATE outbox SET body=CAST(json_remove(CAST(body AS TEXT),'$.fleet_source','$.fleet_image') AS BLOB)
		 WHERE destination='hub' AND sent IS NULL AND (json_type(CAST(body AS TEXT),'$.fleet_source') IS NOT NULL
		 OR json_type(CAST(body AS TEXT),'$.fleet_image') IS NOT NULL)`); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func mustRoutes(s []string) string { b, _ := json.Marshal(s); return string(b) }

// Drain uses a lease so a crash after acceptance replays the same delivery ID.
func (d *DB) Drain(route string, send notify.Sender, now int64, limit int) error {
	for i := 0; i < limit; i++ {
		var raw []byte
		var tries int
		err := d.QueryRow(`UPDATE outbox SET due=? WHERE id=(SELECT id FROM outbox WHERE destination=? AND sent IS NULL AND due<=? AND attempts<8 ORDER BY severity='critical' DESC,due,rowid LIMIT 1) RETURNING body,attempts`, now+30, route, now).Scan(&raw, &tries)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var m notify.Message
		if err = json.Unmarshal(raw, &m); err != nil {
			return err
		}
		if cause := send(m); cause != nil {
			var f notify.Failure
			errors.As(cause, &f)
			tries++
			if f.Permanent {
				tries = 8
			}
			delay := min(int64(1800), 5+rand.Int64N(5<<tries))
			_, err = d.Exec("UPDATE outbox SET attempts=?,due=? WHERE id=?", tries, now+max(delay, f.After), m.Delivery)
		} else {
			_, err = d.Exec("UPDATE outbox SET sent=? WHERE id=?", now, m.Delivery)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
func (d *DB) Maintain(now int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		"DELETE FROM provenance WHERE (host,id) IN (SELECT host,id FROM events WHERE at<? LIMIT 4096)",
		"DELETE FROM events WHERE rowid IN (SELECT rowid FROM events WHERE at<? LIMIT 4096)",
	} {
		if _, err = tx.Exec(q, now-14*86400); err != nil {
			return err
		}
	}
	if _, err = tx.Exec("DELETE FROM outbox WHERE sent>0 AND sent<?", now-90*86400); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM cases WHERE state='resolved' AND last<? AND NOT EXISTS (SELECT 1 FROM outbox WHERE incident=cases.id AND sent IS NULL)", now-90*86400); err != nil {
		return err
	}
	rows, err := tx.Query("SELECT body,host FROM cases c WHERE state='open' AND severity!='medium' AND last<=? AND NOT EXISTS (SELECT 1 FROM outbox o WHERE o.incident=c.id AND o.reason='reminder') LIMIT 100", now-900)
	if err != nil {
		return err
	}
	type item struct {
		c    projection.Incident
		host string
	}
	var list []item
	for rows.Next() {
		var x item
		var b []byte
		if err = rows.Scan(&b, &x.host); err != nil {
			rows.Close()
			return err
		}
		if err = json.Unmarshal(b, &x.c); err != nil {
			rows.Close()
			return err
		}
		list = append(list, x)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	rows.Close()
	for _, x := range list {
		for _, r := range d.Routes {
			if r != "hub" {
				if err = d.queue(tx, x.c, x.host, r, "reminder", now); err != nil {
					return err
				}
			}
		}
	}
	return tx.Commit()
}
