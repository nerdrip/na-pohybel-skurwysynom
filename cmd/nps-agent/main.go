// The interactive demo never loads the service configuration or live sensors.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"nps/internal/hub"
	"nps/internal/normalize"
	"nps/internal/notify"
	"nps/internal/policy"
	"nps/internal/source"
	"nps/internal/store"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const stateDir = "/var/lib/nps"

type config struct {
	FleetAliases bool            `json:"fleet_aliases"`
	Reviewed     bool            `json:"reviewed_policy"`
	V            int             `json:"v"`
	Sensors      source.Settings `json:"sensors"`
	DBMiB        int64           `json:"db_mib"`
	Language     string          `json:"language"`
	Hub          bool            `json:"hub"`
	Webhook      bool            `json:"webhook"`
	SMTP         bool            `json:"smtp"`
	Rules        bool            `json:"signed_rules"`
}

func owned(root *source.Root, path string, private bool) ([]byte, error) {
	b, st, err := root.Read(path, 65536)
	if err != nil {
		return nil, err
	}
	uid := st.Sys().(*syscall.Stat_t).Uid
	if private {
		if st.Mode().Perm() != 0600 || int(uid) != os.Getuid() {
			return nil, normalize.Invalid
		}
	} else if uid != 0 || st.Mode().Perm()&0022 != 0 {
		return nil, normalize.Invalid
	}
	return b, nil
}
func configure(root *source.Root) (config, error) {
	var c config
	b, err := owned(root, "/etc/nps/agent.json", false)
	if err != nil || normalize.Strict(b, &c) != nil || c.V != 1 || c.Language != "pl" && c.Language != "en" || len(c.Sensors.Exports) > 32 || len(c.Sensors.Exceptions) > 256 {
		return c, normalize.Invalid
	}
	if c.Reviewed {
		raw, e := owned(root, "/etc/nps/reviewed.json", false)
		if e != nil {
			return c, normalize.Invalid
		}
		reviewed, e := policy.Reviewed(raw)
		if e != nil || len(c.Sensors.Exceptions)+len(reviewed.Exceptions) > 256 {
			return c, normalize.Invalid
		}
		c.Sensors.Exceptions = append(c.Sensors.Exceptions, reviewed.Exceptions...)
	}
	switch c.Sensors.SSH {
	case "auto", "journal", "secure", "auth.log":
	default:
		return c, normalize.Invalid
	}
	for _, ex := range c.Sensors.Exceptions {
		if !ex.Valid() {
			return c, normalize.Invalid
		}
	}
	if len(c.Sensors.ContainerAliases) > 256 || len(c.Sensors.CPUKnown) > 256 {
		return c, normalize.Invalid
	}
	for _, digest := range c.Sensors.CPUKnown {
		if !normalize.ValidDigest(digest) {
			return c, normalize.Invalid
		}
	}
	for _, alias := range c.Sensors.ContainerAliases {
		if !normalize.ValidID(alias) {
			return c, normalize.Invalid
		}
	}
	found := map[string]bool{}
	for _, id := range c.Sensors.Exports {
		if !source.HasAdapter(id) || found[id] {
			return c, normalize.Invalid
		}
		found[id] = true
	}
	return c, nil
}
func updater(root *source.Root, t int64) string {
	var s struct {
		V           int
		Mode, State string
		At          int64
	}
	b, err := owned(root, "/var/lib/nps-updater/plesk-status.json", false)
	if err == nil && json.Unmarshal(b, &s) == nil && s.V == 1 && s.At >= t-7*3600 && s.At <= t+30 && (s.Mode == "private" || s.Mode == "catalog") && (s.State == "active" || s.State == "managed") {
		return s.Mode
	}
	return "manual"
}
func readRules(root *source.Root) (policy.Rules, error) {
	b, err := owned(root, "/var/lib/nps-updater/rules/active.json", false)
	if err != nil || policy.VerifyRules(b) != nil {
		return policy.Default(), normalize.Invalid
	}
	var r policy.Rules
	err = json.Unmarshal(b, &r)
	return r, err
}
func serve(ctx context.Context) error {
	if os.Geteuid() == 0 {
		return errors.New("run the service as nps")
	}
	root, err := source.Open("/")
	if err != nil {
		return err
	}
	defer root.Close()
	c, err := configure(root)
	if err != nil {
		return errors.New("invalid agent configuration or permissions")
	}
	db, err := store.Open(stateDir, true, c.DBMiB)
	if err != nil {
		return err
	}
	defer db.Close()
	db.Language = c.Language
	collector, err := source.Live(root, db.Host(), c.Sensors)
	if err != nil {
		return err
	}
	watcher, werr := root.Watch()
	if werr == nil {
		collector.Watcher = watcher
		defer watcher.Close()
	}
	var cur source.Cursor
	if err = db.Get("cursors", &cur); err != nil {
		return err
	}
	cur.Iteration = 0 // Reconcile after restart even without inotify history.
	senders := map[string]notify.Sender{"syslog": notify.Syslog}
	var client *hub.Client
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
		if client != nil {
			client.Close()
		}
	}()
	for _, id := range []string{"webhook", "smtp"} {
		if id == "webhook" && !c.Webhook || id == "smtp" && !c.SMTP {
			continue
		}
		db.Routes = append(db.Routes, id)
		raw, err := owned(root, "/etc/nps/"+id+".json", true)
		var r notify.Route
		if err != nil || normalize.Strict(raw, &r) != nil {
			log.Print(id, " route unavailable")
			senders[id] = func(notify.Message) error { return notify.Failure{Permanent: true} }
			continue
		}
		if id == "smtp" {
			senders[id] = r.SMTP
		} else {
			senders[id] = r.Webhook
		}
	}
	if c.Hub && c.FleetAliases {
		key, e := owned(root, "/etc/nps/fleet.key", true)
		if e == nil && len(key) == 32 {
			db.FleetKey = key
		} else {
			log.Print("fleet aliases unavailable")
		}
	}
	relay := filepath.Join(stateDir, "relay")
	consentErr := hub.ApplyRelayConsent(relay, c.Hub, len(db.FleetKey) == 32)
	if consentErr != nil {
		log.Print("Hub queue consent update failed; remote delivery paused")
	}
	if c.Hub {
		db.Routes = append(db.Routes, "hub")
		err = consentErr
		if err == nil {
			client, err = hub.OpenClient("/etc/nps/hub.json", relay)
		}
		if err != nil {
			log.Print("Hub unavailable")
			senders["hub"] = func(notify.Message) error { return notify.Failure{} }
		} else {
			senders["hub"] = func(m notify.Message) error {
				if len(db.FleetKey) != 32 {
					m.FleetSource = ""
					m.FleetImage = ""
				}
				return client.Enqueue(hub.Event{Source: m.FleetSource, Package: m.FleetImage, ID: m.Delivery, Incident: m.Incident, Revision: m.Revision, Rule: m.Rule, Severity: m.Severity, At: m.At.Unix(), Count: m.Count, Evidence: normalize.Hash(strings.Join(m.Evidence, ":"))})
			}
		}
	}
	now := time.Now()
	catalog := root.Inventory()
	if err = db.Configure(catalog, updater(root, now.Unix())); err != nil {
		return err
	}
	if client != nil {
		workers.Go(func() { client.Run(ctx) })
	}
	for route, send := range senders {
		workers.Go(func() {
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case t := <-ticker.C:
					if db.Drain(route, send, t.Unix(), 16) != nil {
						log.Print("outbox failure: ", route)
					}
				}
			}
		})
	}
	if err = os.MkdirAll("/run/nps/plesk", 0750); err != nil {
		log.Print("projection directory unavailable")
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var missed, firstMissed int64
	firstPoll := true
	for {
		at := now.Unix()
		if cur.Iteration%60 == 0 || firstPoll {
			firstPoll = false
			if err = db.Maintain(at); err != nil {
				log.Print("retention failure")
			}
			catalog = root.Inventory()
			if err = db.Configure(catalog, updater(root, at)); err != nil {
				log.Print("inventory write failure")
			}
			if c.Rules {
				r, e := readRules(root)
				if e == nil {
					db.Rules = r
				} else {
					log.Print("signed rule target unavailable; retaining previous settings")
				}
			}
		}
		events, health := collector.Poll(&cur, now)
		if client != nil {
			ok := false
			for _, h := range health {
				if h.ID == "sshd" || h.ID == "journald" {
					ok = ok || h.Status == "ok"
				}
			}
			client.SetHealthy(ok)
		}
		if missed > 0 {
			events = append(events, normalize.Event{ID: normalize.Hash(fmt.Sprint("overload", firstMissed)), Host: collector.Host, Boot: collector.Boot, At: at, Kind: "source.gap", Source: "storage", Detail: fmt.Sprintf("uncommitted batches=%d since=%d", missed, firstMissed)})
		}
		if werr != nil {
			for i := range health {
				if health[i].ID == "inotify" {
					health[i].Status = "error"
				}
			}
		}
		if err = db.Commit(store.Batch{Events: events, Health: health, Cursors: cur, At: at}); err != nil {
			if missed == 0 {
				firstMissed = at
				log.Print("HEALTH-03 transaction failed; replay pending")
			}
			missed++
			cur = source.Cursor{}
			if e := db.Get("cursors", &cur); e != nil {
				return e
			}
		} else {
			missed = 0
			if len(events) > 0 || cur.Iteration%5 == 1 {
				v, e := db.View(at, catalog)
				if e != nil || v.Publish("/run/nps/plesk/summary.json") != nil {
					log.Print("projection unavailable; agent remains active")
				}
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			now = time.Now()
		}
	}
}
func main() {
	syscall.Umask(0077)
	if len(os.Args) == 3 && os.Args[1] == "demo" && strings.TrimSpace(os.Args[2]) != "" {
		if err := demo(os.Args[2]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) != 2 || os.Args[1] != "serve" {
		fmt.Fprintln(os.Stderr, "usage: nps-agent serve | demo NEW_DIRECTORY")
		os.Exit(2)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	if err := serve(ctx); err != nil {
		log.Fatal(err)
	}
}
