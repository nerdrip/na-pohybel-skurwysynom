package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"nps/internal/connector"
	"nps/internal/normalize"
	"nps/internal/policy"
	"nps/internal/projection"
	"nps/internal/source"
	"nps/internal/store"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func output(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
func operate(a []string) error {
	usage := errors.New("policy check < FILE | identity | status | doctor | incidents list/show/ack/investigate/resolve [ID] | export --redacted [--dir PATH] | tools list [--root PATH --name NAME --group GROUP --stage STAGE --status STATUS] | outbox | retry DELIVERY [--json --state DIR --offset N --limit 1..100]")
	opts := map[string]string{"--state": "/var/lib/nps", "--root": "/", "--offset": "0", "--limit": "100"}
	var args []string
	for i := 0; i < len(a); i++ {
		switch a[i] {
		case "--json", "--redacted", "--emergency":
			opts[a[i]] = "yes"
		case "--state", "--root", "--dir", "--name", "--group", "--stage", "--status", "--reason", "--profile", "--adapter", "--format", "--offset", "--limit":
			if i+1 >= len(a) {
				return usage
			}
			opts[a[i]] = a[i+1]
			i++
		default:
			args = append(args, a[i])
		}
	}
	if len(args) == 0 {
		return usage
	}
	asJSON := opts["--json"] != ""
	if len(args) == 2 && args[0] == "policy" && args[1] == "check" {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 65537))
		if err != nil {
			return err
		}
		cfg, err := policy.Reviewed(raw)
		if err != nil {
			return err
		}
		return output(map[string]any{"valid_structure": true, "exceptions": len(cfg.Exceptions), "review_verified": false})
	}
	if args[0] == "tools" && len(args) == 2 && args[1] == "list" {
		root, err := source.Open(opts["--root"])
		if err != nil {
			return err
		}
		defer root.Close()
		rows := root.Inventory()
		if opts["--root"] == "/" {
			if db, err := store.Open(opts["--state"], false, 0); err == nil {
				defer db.Close()
				db.Get("routes", &db.Routes)
				if v, err := db.View(time.Now().Unix(), rows); err == nil {
					rows = v.Tools
				}
			}
		}
		out := []source.Tool{}
		active := 0
		for _, r := range rows {
			if !strings.Contains(r.ID, strings.ToLower(opts["--name"])) {
				continue
			}
			match := true
			for k, v := range map[string]string{"--stage": r.Stage, "--group": r.Group, "--status": r.Status, "--profile": r.Profile, "--adapter": r.Adapter} {
				if opts[k] != "" && !strings.EqualFold(opts[k], v) {
					match = false
				}
			}
			if !match {
				continue
			}
			out = append(out, r)
			if r.Adapter == "active" {
				active++
			}
			if !asJSON {
				fmt.Printf("%-22s %-14s %s %-14s %-12s %s %s\n", r.ID, r.Group, r.Stage, r.Status, r.Adapter, r.Coverage, r.Access)
			}
		}
		if asJSON {
			return output(map[string]any{"v": 1, "observations": out, "active": active, "total": len(out)})
		}
		fmt.Printf("%d/%d active\n", active, len(out))
		return nil
	}
	if opts["--emergency"] != "" {
		if args[0] != "status" && args[0] != "doctor" {
			return usage
		}
		root, err := source.Open("/")
		if err != nil {
			return err
		}
		defer root.Close()
		b, _, err := root.Read("/run/nps/plesk/summary.json", 2<<20)
		if err != nil {
			return err
		}
		var v projection.View
		if len(b) > 2<<20 || json.Unmarshal(b, &v) != nil || v.V != 1 {
			return normalize.Invalid
		}
		fmt.Fprintln(os.Stderr, "Emergency snapshot only. Check generated_at and source freshness.")
		return output(v)
	}
	db, err := store.Open(opts["--state"], false, 0)
	if err != nil {
		return err
	}
	defer db.Close()
	if err = db.Get("routes", &db.Routes); err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	offset, e1 := strconv.Atoi(opts["--offset"])
	limit, e2 := strconv.Atoi(opts["--limit"])
	if e1 != nil || e2 != nil || offset < 0 || limit < 1 || limit > 100 {
		return usage
	}
	switch args[0] {
	case "identity":
		if asJSON {
			return output(map[string]string{"host": db.Host()})
		}
		fmt.Println(db.Host())
		return nil
	case "status", "doctor", "export":
		v, err := db.View(now, nil)
		if err != nil {
			return err
		}
		var last int64
		var duplicates int64
		db.QueryRow("SELECT n FROM counters WHERE name='duplicates'").Scan(&duplicates)
		db.Get("last_sample", &last)
		v.At = last
		if args[0] == "export" {
			if opts["--redacted"] == "" {
				return usage
			}
			v.Tools = []source.Tool{}
			v.Cases, err = db.List(offset, limit)
			if err != nil {
				return err
			}
			if opts["--dir"] != "" {
				return bundle(v, opts["--dir"])
			}
			if opts["--format"] != "" {
				return external(v, opts["--format"])
			}
			return output(v)
		}
		if asJSON {
			return output(struct {
				projection.View
				Duplicates int64 `json:"duplicates"`
				Stale      bool  `json:"stale"`
			}{v, duplicates, last < now-60 || last > now+30})
		}
		fmt.Printf("NPS %s  UTC %s  cases=%d  duplicates=%d  Hub=%s\n", v.Version, time.Unix(v.At, 0).UTC(), len(v.Cases), duplicates, v.Hub)
		if last < now-60 || last > now+30 {
			fmt.Println("STALE / brak aktualnych danych")
		}
		if v.Hub == "unconfigured" {
			fmt.Println("Po zatrzymaniu serwera alarmy lokalne przestaną działać. / No independent monitoring.")
		}
		for _, s := range v.Sources {
			fmt.Printf("%-18s %-14s last=%d dropped=%d %s\n", s.ID, s.Status, s.LastSuccess, s.Dropped, s.Detail)
		}
		for _, c := range v.Channels {
			fmt.Printf("%s: %s pending=%d last=%d\n", c.ID, c.Status, c.Pending, c.LastSuccess)
		}
		return nil
	case "outbox":
		rows, err := db.Query("SELECT id,destination,due,attempts FROM outbox WHERE sent IS NULL ORDER BY attempts DESC,due LIMIT ? OFFSET ?", limit, offset)
		if err != nil {
			return err
		}
		defer rows.Close()
		data := []map[string]any{}
		for rows.Next() {
			var id, dest string
			var due int64
			var attempts int
			if err = rows.Scan(&id, &dest, &due, &attempts); err != nil {
				return err
			}
			if asJSON {
				data = append(data, map[string]any{"delivery_id": id, "channel": dest, "attempts": attempts, "dead": attempts >= 8, "due": due})
			} else {
				fmt.Printf("%s %-12s attempts=%d dead=%t due=%d\n", id, dest, attempts, attempts >= 8, due)
			}
		}
		if err = rows.Err(); err != nil {
			return err
		}
		if asJSON {
			return output(data)
		}
		return nil
	case "retry":
		if len(args) != 2 {
			return usage
		}
		res, err := db.Exec("UPDATE outbox SET due=?,attempts=0 WHERE id=? AND attempts>=8 AND sent IS NULL", now, args[1])
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errors.New("no dead letter")
		}
		return nil
	case "incidents":
		if len(args) == 2 && args[1] == "list" {
			entries, err := db.List(offset, limit)
			if err != nil {
				return err
			}
			if asJSON {
				return output(entries)
			}
			for _, c := range entries {
				fmt.Printf("%s %s %-9s %-13s %s x%d\n", c.ID, time.Unix(c.Last, 0).UTC().Format(time.RFC3339), c.Severity, c.State, c.Rule, c.Count)
			}
			return nil
		}
		if len(args) != 3 {
			return usage
		}
		id := args[2]
		if args[1] != "show" {
			state := map[string]string{"ack": "acknowledged", "resolve": "resolved", "investigate": "investigating"}[args[1]]
			if state == "" {
				return usage
			}
			if err = db.Decide(id, state, opts["--reason"], now); err != nil {
				return err
			}
		}
		c, err := db.Case(id)
		if err != nil {
			return err
		}
		if asJSON {
			return output(c)
		}
		fmt.Printf("%s %s %s %s r%d\n", c.ID, c.Rule, c.Severity, c.State, c.Revision)
		for _, e := range c.Events {
			fmt.Printf("%s %-12s %s %s %s %s\n", time.Unix(e.At, 0).UTC().Format(time.RFC3339), e.Rule, e.Source, e.ID, e.Kind, e.Detail)
		}
		return nil
	}
	return usage
}
func bundle(v projection.View, dir string) error {
	path, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	parent := filepath.Dir(path)
	clean, err := filepath.EvalSymlinks(parent)
	if err != nil || clean != parent {
		return normalize.Invalid
	}
	if err = os.Mkdir(path, 0700); err != nil {
		return err
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer root.Close()
	var manifest strings.Builder
	write := func(name string, s string) error {
		f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if _, err = f.WriteString(s); err != nil {
			f.Close()
			return err
		}
		if err = f.Close(); err != nil {
			return err
		}
		b, err := root.ReadFile(name)
		if err != nil {
			return err
		}
		fmt.Fprintf(&manifest, "%s  %s\n", normalize.Hash(string(b)), name)
		return nil
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err = write("report.json", string(b)); err != nil {
		return err
	}
	var h strings.Builder
	t := template.Must(template.New("report").Parse(`<!doctype html><meta charset="utf-8"><title>NPS</title><h1>NPS · Evidence / Dowody</h1><p>Temporal correlation does not establish cause. Potwierdzenie odbioru nie oznacza naprawy.</p><pre>{{.}}</pre>`))
	if err = t.Execute(&h, string(b)); err != nil {
		return err
	}
	if err = write("report.html", h.String()); err != nil {
		return err
	}
	return write("SHA256SUMS", manifest.String())
}
func external(v projection.View, format string) error {
	if format != "ecs" && format != "otlp" && format != "loki" {
		return connector.Export(os.Stdout, v, format)
	}
	records := []any{}
	for _, c := range v.Cases {
		c.ID = normalize.Hash("nps-export-v1|" + format + "|" + c.ID)[:32]
		switch format {
		case "ecs":
			records = append(records, map[string]any{"@timestamp": time.Unix(c.Last, 0).UTC(), "event": map[string]string{"id": c.ID, "code": c.Rule, "provider": "nps"}, "log": map[string]string{"level": c.Severity}})
		case "otlp":
			records = append(records, map[string]any{"timeUnixNano": fmt.Sprint(c.Last * 1000000000), "severityText": c.Severity, "body": map[string]string{"stringValue": c.Rule}, "attributes": []any{map[string]any{"key": "incident.id", "value": map[string]string{"stringValue": c.ID}}}})
		case "loki":
			records = append(records, map[string]any{"stream": map[string]string{"service": "nps", "severity": c.Severity}, "values": [][]string{{fmt.Sprint(c.Last * 1000000000), c.Rule + " " + c.ID}}})
		default:
			return normalize.Invalid
		}
	}
	switch format {
	case "otlp":
		return output(map[string]any{"resourceLogs": []any{map[string]any{"scopeLogs": []any{map[string]any{"logRecords": records}}}}})
	case "loki":
		return output(map[string]any{"streams": records})
	case "ecs":
		return output(records)
	}
	return normalize.Invalid
}
