package main

import (
	"encoding/json"
	"fmt"
	"nps/internal/normalize"
	"nps/internal/notify"
	"nps/internal/source"
	"nps/internal/store"
	"os"
	"path/filepath"
)

// Demo runs only built-in synthetic events. There is no test ingestion socket.
func demo(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0700); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return fmt.Errorf("demo needs a new directory: %w", err)
	}
	root, err := source.Open(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	db, err := store.Open(dir, true, 16)
	if err != nil {
		return err
	}
	defer db.Close()
	db.Routes = []string{"capture"}
	if err = db.Configure(root.Inventory(), "manual"); err != nil {
		return err
	}
	out, err := os.OpenFile(filepath.Join(dir, "alerts.jsonl"), os.O_EXCL|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer out.Close()
	const start = 1700000000
	image := normalize.Hash("fictional-demo-new")
	for i, e := range []normalize.Event{
		{At: start, Kind: "auth.success", Account: "root", Src: "192.0.2.9", Method: "password", Source: "sshd", Detail: "root password SSH"},
		{At: start + 30, Kind: "binary.changed", Object: "demo-tool", Before: normalize.Hash("fictional-demo-old"), Image: image, Source: "fim", Detail: "previous observation"},
		{At: start + 68, Kind: "persistence.changed", Source: "systemd", Image: image, Detail: "new service"},
	} {
		e.Host = "node-a.example"
		e.Boot = "boot-1"
		e.ID = fmt.Sprintf("E%d", i+1)
		hs := []source.Health{{ID: "sshd", Status: "ok", LastSuccess: e.At, LastEvent: start, Detail: "synthetic SSH"}, {ID: "auditd", Status: "missing", Detail: "no report"}}
		if err = db.Commit(store.Batch{Events: []normalize.Event{e}, At: e.At, Health: hs}); err != nil {
			return err
		}
		if err = db.Drain("capture", func(m notify.Message) error { return json.NewEncoder(out).Encode(m) }, e.At, 8); err != nil {
			return err
		}
		v, err := db.View(e.At, nil)
		if err != nil {
			return err
		}
		if len(v.Cases) != 1 {
			return normalize.Invalid
		}
		if err = v.Publish(filepath.Join(dir, "summary.json")); err != nil {
			return err
		}
		fmt.Println(e.At, v.Cases[0].ID, v.Cases[0].Rule, v.Cases[0].Severity, v.Cases[0].State)
		if i == 0 {
			if err = db.Decide(v.Cases[0].ID, "acknowledged", "fixture", e.At+1); err != nil {
				return err
			}
		}
	}
	return out.Sync()
}
