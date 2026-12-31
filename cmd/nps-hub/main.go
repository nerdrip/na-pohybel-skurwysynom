// nps-hub serves a write-only mTLS receiver and local administration commands.
// It starts no listener unless the operator explicitly chooses "serve".
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"reflect"
	"syscall"

	"nps/internal/ai"
	"nps/internal/hub"
	"nps/internal/hub/private"
)

const usage = "nps-hub serve|pair|revoke|alerts|retry|history|metrics|confirm|report|preview|analyze|permit-retry|stats [-state DIR] [-config FILE] [-org ID -host ID -incident ID]"

func main() {
	if len(os.Args) < 2 || os.Args[1] == "help" {
		fmt.Println(usage)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if run(ctx, os.Args[1:], os.Stdout) != nil {
		fmt.Fprintln(os.Stderr, "nps-hub: operation rejected or unavailable")
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, w io.Writer) error {
	if len(args) == 0 {
		return private.Invalid
	}
	flags := flag.NewFlagSet("nps-hub", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	state := flags.String("state", "/var/lib/nps-hub", "private hub state directory")
	config := flags.String("config", "/etc/nps-hub/hub.json", "operator configuration")
	cert := flags.String("cert", "", "client leaf certificate for pairing")
	org := flags.String("org", "", "organization")
	host := flags.String("host", "", "certificate identity")
	incident := flags.String("incident", "", "incident identifier")
	id := flags.Int64("id", 0, "failed delivery number")
	action := flags.String("action", "", "confirmed action")
	policy := flags.String("policy", "/etc/nps-ai/policy.json", "explicit signed-off policy")
	key := flags.String("key-file", "/run/credentials/nps-ai/openai", "private key file path")
	ledger := flags.String("ledger", "/var/lib/nps-ai", "AI state directory")
	locale := flags.String("lang", "pl", "pl or en")
	comment := flags.Bool("comment", false, "include validated AI annotation")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *locale != "pl" && *locale != "en" {
		return private.Invalid
	}
	output := func(data any, e error) error {
		if e != nil {
			return e
		}
		return json.NewEncoder(w).Encode(data)
	}
	cmd := args[0]
	if (cmd == "serve" || cmd == "analyze") && os.Geteuid() == 0 {
		return private.Invalid
	}
	if cmd == "stats" {
		l, e := ai.OpenLedger(*ledger)
		if e != nil {
			return e
		}
		defer l.Close()
		return output(l.Stats())
	}
	readOnly := true
	switch cmd {
	case "serve", "pair", "revoke", "confirm", "retry":
		readOnly = false
	}
	var conf hub.ServerConfig
	if cmd == "serve" || cmd == "pair" {
		if private.Config(*config, &conf) != nil || conf.Version != 1 {
			return private.Invalid
		}
	}
	r, e := hub.Open(*state, readOnly)
	if e != nil {
		return e
	}
	defer r.Close()
	switch cmd {
	case "serve":
		return r.Serve(ctx, conf, w)
	case "pair":
		return r.Pair(*org, *cert, conf.CA)
	case "revoke":
		return r.Revoke(*host)
	case "confirm":
		return r.Confirm(*org, *host, *incident, *action)
	case "alerts":
		return output(r.AlertHistory(*org))
	case "retry":
		return r.Retry(*id)
	case "metrics":
		return r.Metrics(w, *org)
	case "history":
		return output(r.History(*org, *host, *incident, 10000))
	case "report":
		if e = r.Report(w, *org, *host, *incident, *locale); e != nil || !*comment {
			return e
		}
	case "analyze", "preview", "permit-retry":
	default:
		return private.Invalid
	}
	if *host == "" || *incident == "" {
		return private.Invalid
	}
	snapshot := func() (ai.Case, error) {
		c := ai.Case{Org: *org, Host: *host, Incident: *incident}
		hist, e := r.History(*org, *host, *incident, 32)
		if e != nil || hist.Truncated || len(hist.Records) == 0 {
			return c, private.Invalid
		}
		seen := map[string]bool{}
		for _, v := range hist.Records {
			// A repeated notification is not a material change to the case.
			k := v.Rule + ":" + v.Evidence
			if v.Evidence != "" && seen[k] {
				continue
			}
			seen[k] = true
			c.Revision = max(c.Revision, v.Revision)
			c.Facts = append(c.Facts, ai.Fact{ID: v.ID, Rule: v.Rule, Source: v.Source, At: v.At, Count: v.Count})
		}
		return c, nil
	}
	c, e := snapshot()
	if e != nil {
		return e
	}
	if cmd == "preview" {
		var p ai.Policy
		if e = private.Config(*policy, &p); e != nil || c.Host != p.Host || c.Org != p.Org {
			return private.Invalid
		}
		proj, _, e := c.Project(p.Locale)
		if e != nil {
			return e
		}
		note := "Domyślnie monitoring nadużyć może obejmować treść do 30 dni lub dłużej w szczególnych przypadkach. Sprawdź aktualne zasady usługi."
		if p.Locale == "en" {
			note = "Abuse monitoring may retain content for up to 30 days or longer by exception. Review current provider terms."
		}
		return output(map[string]any{"projection": proj, "policy": p, "approval": p.Digest(), "retention": note}, nil)
	}
	if cmd == "analyze" {
		var p ai.Policy
		if private.Config(*policy, &p) != nil || !p.Enabled {
			fmt.Fprintln(w, "disabled")
			return nil
		}
	}
	l, e := ai.OpenLedger(*ledger)
	if e != nil {
		return e
	}
	defer l.Close()
	if cmd == "permit-retry" {
		return l.PermitRetry(c)
	}
	if cmd == "report" {
		result, refs, e := l.Comment(c, *locale)
		if e != nil {
			return e
		}
		return ai.Render(w, c, *locale, result, refs)
	}
	worker := ai.Worker{Ledger: l, PolicyPath: *policy, KeyFile: *key}
	code := worker.Analyze(ctx, c, func() bool { now, e := snapshot(); return e == nil && reflect.DeepEqual(now, c) })
	fmt.Fprintln(w, code)
	return nil
}
