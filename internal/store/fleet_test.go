package store

import (
	"encoding/json"
	"nps/internal/normalize"
	"nps/internal/notify"
	"strings"
	"testing"
)

func TestHubScope(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		d, err := Open(t.TempDir(), true, 16)
		if err != nil {
			t.Fatal(err)
		}
		d.Routes = []string{"syslog", "hub"}
		if enabled {
			d.FleetKey = make([]byte, 32)
		}
		if err = d.Commit(Batch{Events: scenario(), At: 1068}); err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		if err = d.Drain("hub", func(m notify.Message) error {
			got[m.Rule] = true
			b, _ := json.Marshal(m)
			if strings.Contains(string(b), "192.0.2.") {
				t.Fatal("address")
			}
			if m.Rule == "FIM-01" && normalize.ValidDigest(m.FleetImage) != enabled {
				t.Fatal("image")
			}
			if m.Rule == "AUTH-01" && normalize.ValidDigest(m.FleetSource) != enabled {
				t.Fatal("alias")
			}
			return nil
		}, 1068, 16); err != nil {
			t.Fatal(err)
		}
		if len(got) != 4 || !got["PERSIST-01"] || !got["CORR-01"] {
			t.Fatal(got)
		}
		if err = d.Drain("syslog", func(m notify.Message) error {
			if m.FleetImage != "" || m.FleetSource != "" {
				t.Fatal("alias in local transport")
			}
			return nil
		}, 1068, 16); err != nil {
			t.Fatal(err)
		}
		d.Close()
	}
}
func TestScopedWAF(t *testing.T) {
	d, err := Open(t.TempDir(), true, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	a := normalize.Event{Kind: "adapter.alert", ID: "e1", At: 123, Host: "node.example", Source: "modsecurity", Object: "site"}
	b := a
	b.Source = "imunify360"
	if err = d.Commit(Batch{Events: []normalize.Event{a, b}, At: 123}); err != nil {
		t.Fatal(err)
	}
	for table, want := range map[string]int{"provenance": 2, "outbox": 1, "events": 1, "cases": 1} {
		var got int
		if err = d.QueryRow("SELECT count(*) FROM " + table).Scan(&got); err != nil || got != want {
			t.Fatal(table, err, got)
		}
	}
}
func TestWithdrawFleetAliasesWithoutLosingAlerts(t *testing.T) {
	d, e := Open(t.TempDir(), true, 16)
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	d.Routes = []string{"hub", "syslog"}
	d.FleetKey = make([]byte, 32)
	if e = d.Commit(Batch{Events: scenario(), At: 1068}); e != nil {
		t.Fatal(e)
	}
	d.FleetKey = nil
	if e = d.Configure(nil, "manual"); e != nil {
		t.Fatal(e)
	}
	d.FleetKey = make([]byte, 32)
	if e = d.Configure(nil, "manual"); e != nil {
		t.Fatal(e)
	}
	seen := 0
	if e = d.Drain("hub", func(m notify.Message) error {
		seen++
		if m.FleetSource != "" || m.FleetImage != "" {
			t.Fatal("withdrawn aliases restored")
		}
		return nil
	}, 1068, 16); e != nil {
		t.Fatal(e)
	}
	if seen != 4 {
		t.Fatal("lost alerts", seen)
	}
}
