package hub

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"nps/internal/hub/private"
)

// Destinations are read only from the operator configuration. The actual
// address is pinned; there is no DNS lookup, proxy or redirect.
type Destination struct {
	Address string `json:"address"`
	CA      string `json:"ca"`
	URLFile string `json:"url_file"`
	target  string // local snapshot, never set from JSON
}
type Route struct {
	Destination
	TokenFile string `json:"token_file"`
	Org       string `json:"org"`
}
type ServerConfig struct {
	Version int    `json:"version"`
	Listen  string `json:"listen"`
	TLSFiles
	Ntfy *Route       `json:"ntfy,omitempty"`
	Ping *Destination `json:"ping,omitempty"`
}

type Alert struct {
	ID       int64  `json:"id"`
	Host     string `json:"host"`
	At       int64  `json:"at"`
	Since    int64  `json:"since"`
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Incident string `json:"incident,omitempty"`
}

var validPath = regexp.MustCompile("^/[A-Za-z0-9_/-]{1,200}$")

func (d Destination) validatedTarget() (*url.URL, error) {
	if !checkAddress(d.Address) {
		return nil, invalid
	}
	if d.target == "" {
		b, e := private.Read(d.URLFile, true)
		if e != nil {
			return nil, invalid
		}
		d.target = strings.TrimSpace(string(b))
	}
	u, e := url.Parse(d.target)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || !validPath.MatchString(u.Path) {
		return nil, invalid
	}
	_, port, _ := net.SplitHostPort(d.Address)
	if (u.Port() == "" && port != "443") || (u.Port() != "" && u.Port() != port) {
		return nil, invalid
	}
	return u, nil
}

func (d Destination) send(ctx context.Context, tokenFile string, a *Alert, transport http.RoundTripper) error {
	u, e := d.validatedTarget()
	if e != nil {
		return e
	}
	var body io.Reader
	if a != nil {
		if strings.Count(u.Path, "/") != 1 || tokenFile == "" {
			return invalid
		}
		// Only a bounded alert type and severity reach the private topic.
		body = strings.NewReader(fmt.Sprintf("NPS %s %s #%d", a.Severity, a.Kind, a.ID))
	}
	req, e := http.NewRequestWithContext(ctx, "POST", u.String(), body)
	if e != nil {
		return invalid
	}
	if a != nil {
		token, e := private.Read(tokenFile, true)
		if e != nil {
			return invalid
		}
		t := strings.TrimSpace(string(token))
		if t == "" || strings.ContainsAny(t, " \t\r\n") {
			return invalid
		}
		req.Header.Set("Authorization", "Bearer "+t)
		req.Header.Set("Priority", map[string]string{"critical": "5", "high": "4", "info": "3"}[a.Severity])
		req.Header.Set("Idempotency-Key", strconv.FormatInt(a.ID, 10))
		req.Header.Set("Firebase", "no")
		req.Header.Set("Cache", "no")
	}
	if transport == nil {
		t := &tls.Config{MinVersion: tls.VersionTLS12}
		if d.CA != "" {
			p, e := roots(d.CA)
			if e != nil {
				return e
			}
			t.RootCAs = p
		}
		transport = &http.Transport{TLSClientConfig: t, DisableKeepAlives: true, MaxResponseHeaderBytes: 8192, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", d.Address)
		}}
	}
	c := http.Client{Timeout: 5 * time.Second, CheckRedirect: noRedirect, Transport: transport}
	res, e := c.Do(req)
	if e != nil {
		return errors.New("channel unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return errors.New("channel rejected alert")
	}
	return nil
}

// Bind retries to the approved organization, pinned address and exact topic.
// Rotating the bearer token leaves the route unchanged. A temporary failure
// to read credentials must never cancel a queue.
func (h *Receiver) bindRoute(route *Route) (*Route, error) {
	scope := "disabled"
	if route != nil {
		u, e := route.validatedTarget()
		if e != nil || strings.Count(u.Path, "/") != 1 || route.TokenFile == "" || !identifier.MatchString(route.Org) {
			return nil, invalid
		}
		snapshot := *route
		snapshot.target = u.String()
		scope = fmt.Sprintf("%x", sha256.Sum256([]byte(snapshot.Org+"\x00"+snapshot.Address+"\x00"+snapshot.target)))
		route = &snapshot
	}
	tx, e := h.db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	var old string
	e = tx.QueryRow("SELECT digest FROM ntfy_scope WHERE slot=1").Scan(&old)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return nil, e
	}
	if old != scope {
		// Pre-migration retries have no verified destination. Preserve the
		// alert and local journal, but do not forward them to a new topic.
		if _, e = tx.Exec("UPDATE alerts SET delivered=-1 WHERE delivered=0 AND (printed=1 OR ?)", old != "" || route == nil); e != nil {
			return nil, e
		}
		if _, e = tx.Exec("INSERT OR REPLACE INTO ntfy_scope VALUES(1,?)", scope); e != nil {
			return nil, e
		}
	}
	return route, tx.Commit()
}

// Flush prints each alert to the service journal before attempting ntfy.
// Lost ACKs may duplicate delivery. The receiver's alert ID is stable.
func (h *Receiver) Flush(ctx context.Context, out io.Writer, route *Route, transport http.RoundTripper) error {
	now := h.now().Unix()
	destination := ""
	if route != nil {
		destination = route.Org
	}
	approved, scopeErr := h.bindRoute(route)
	for i := 0; i < 100; i++ {
		var a Alert
		e := h.db.QueryRow(`SELECT id,host,at,since,kind,severity,incident FROM alerts
   WHERE printed=0 ORDER BY severity='critical' DESC,id LIMIT 1`).Scan(&a.ID, &a.Host, &a.At, &a.Since, &a.Kind, &a.Severity, &a.Incident)
		if errors.Is(e, sql.ErrNoRows) {
			break
		}
		if e != nil {
			return e
		}
		if e = json.NewEncoder(out).Encode(a); e != nil {
			return e
		}
		if _, e = h.db.Exec("UPDATE alerts SET printed=1,delivered=CASE WHEN delivered<0 THEN -1 WHEN host IN (SELECT host FROM hosts WHERE org=?) THEN 0 ELSE -1 END WHERE id=?", destination, a.ID); e != nil {
			return e
		}
	}
	if scopeErr != nil {
		return scopeErr
	}
	if approved == nil {
		return nil
	}
	var a Alert
	var attempts int
	e := h.db.QueryRow(`SELECT id,kind,severity,attempts FROM alerts JOIN hosts USING(host)
 WHERE org=? AND printed=1 AND delivered=0 AND attempts<12 AND due<=?
 ORDER BY severity='critical' DESC,id LIMIT 1`, route.Org, now).Scan(&a.ID, &a.Kind, &a.Severity, &attempts)
	if errors.Is(e, sql.ErrNoRows) {
		return nil
	}
	if e != nil {
		return e
	}
	result := approved.Destination.send(ctx, approved.TokenFile, &a, transport)
	_, e = h.db.Exec("UPDATE alerts SET delivered=?,attempts=attempts+1,due=? WHERE id=?", result == nil, now+int64(backoff(attempts)/time.Second), a.ID)
	if e != nil {
		return e
	}
	return result
}
func (h *Receiver) Retry(id int64) error {
	r, e := h.db.Exec("UPDATE alerts SET attempts=0,due=0 WHERE id=? AND delivered=0 AND attempts>=12", id)
	if e != nil {
		return e
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return invalid
	}
	return nil
}

// Metrics is a local textfile projection; no public metrics socket is opened.
func (h *Receiver) Metrics(w io.Writer, org string) error {
	if !identifier.MatchString(org) {
		return invalid
	}
	var age, lost, blind, pending, oldest, dead int64
	now := h.now().Unix()
	if e := h.db.QueryRow(`SELECT max(0,coalesce(max(?-last),0)),coalesce(sum(missing),0),coalesce(sum(blind),0)
 FROM hosts WHERE org=?`, now, org).Scan(&age, &lost, &blind); e != nil {
		return e
	}
	if e := h.db.QueryRow(`SELECT count(*),max(0,coalesce(max(?-at),0)),coalesce(sum(attempts>=12),0)
 FROM alerts JOIN hosts USING(host) WHERE org=? AND delivered=0`, now, org).Scan(&pending, &oldest, &dead); e != nil {
		return e
	}
	_, e := fmt.Fprintf(w, `nps_heartbeat_max_age_seconds %d
nps_hosts_missing %d
nps_hosts_sources_unavailable %d
nps_ntfy_pending %d
nps_ntfy_oldest_seconds %d
nps_ntfy_dead %d
`, age, lost, blind, pending, oldest, dead)
	return e
}

func (h *Receiver) Serve(ctx context.Context, c ServerConfig, out io.Writer) error {
	if c.Version != 1 || !checkAddress(c.Listen) || (c.Ntfy != nil && !identifier.MatchString(c.Ntfy.Org)) {
		return invalid
	}
	t, e := c.load(true)
	if e != nil {
		return e
	}
	ln, e := net.Listen("tcp", c.Listen)
	if e != nil {
		return e
	}
	if _, e = h.bindRoute(c.Ntfy); e != nil {
		log.Print("hub: ntfy scope unavailable, retries paused")
	}
	srv := &http.Server{Handler: h, TLSConfig: t, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second,
		IdleTimeout: 10 * time.Second, MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0)}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	wg.Go(func() { <-ctx.Done(); srv.Close() })
	var health struct {
		sync.Mutex
		tick, delivery time.Time
	}
	run := func(interval time.Duration, operation func() error, progress *time.Time) {
		wg.Go(func() {
			t := time.NewTicker(interval)
			defer t.Stop()
			for ctx.Err() == nil {
				if operation() != nil {
					log.Print("hub: background operation failed")
				} else if progress != nil {
					health.Lock()
					*progress = h.now()
					health.Unlock()
				}
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		})
	}
	run(time.Second, h.Tick, &health.tick)
	run(time.Second, func() error { return h.Flush(ctx, out, c.Ntfy, nil) }, &health.delivery)
	if c.Ping != nil {
		wg.Go(func() {
			ticks := time.NewTicker(time.Minute)
			defer ticks.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticks.C:
				}
				health.Lock()
				now := h.now()
				ready := now.Sub(health.tick) < 10*time.Second && now.Sub(health.delivery) < 10*time.Second
				health.Unlock()
				var dead int
				// An advancing timer alone is insufficient. Verify a recent
				// accepted mTLS heartbeat and a recent durable write as well.
				var seen, committed int64
				if e := h.db.QueryRow(`SELECT coalesce(max(last),0),(SELECT at FROM progress WHERE slot=1)
				 FROM hosts JOIN peers USING(host) WHERE enrolled=1 AND revoked=0`).Scan(&seen, &committed); e != nil ||
					seen > now.Unix() || seen < now.Unix()-125 || committed > now.Unix() || committed < now.Unix()-10 {
					ready = false
				}
				if c.Ntfy != nil && h.db.QueryRow("SELECT count(*) FROM alerts JOIN hosts USING(host) WHERE org=? AND delivered=0 AND attempts>0", c.Ntfy.Org).Scan(&dead) != nil {
					ready = false
				}
				if ready && dead == 0 && ctx.Err() == nil {
					if c.Ping.send(ctx, "", nil, nil) != nil {
						log.Print("hub: external monitoring unavailable")
					}
				}
			}
		})
	}
	e = srv.ServeTLS(ln, "", "")
	cancel()
	wg.Wait()
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}
