package store

import (
	"database/sql"
	"errors"
	"fmt"
	"nps/internal/normalize"
	"nps/internal/notify"
	"path/filepath"
	"testing"
	"time"
)

func scenario() []normalize.Event {
	var es []normalize.Event
	for i, k := range []string{"auth.success", "binary.changed", "persistence.changed"} {
		e := normalize.Event{Host: "node.example", Boot: "a", ID: fmt.Sprint(i), Kind: k, Source: "test", At: []int64{1000, 1030, 1068}[i]}
		if i == 0 {
			e.Account = "root"
			e.Src = "192.0.2.7"
			e.Method = "password"
		} else {
			e.Image = normalize.Hash("fictional-demo-new")
		}
		es = append(es, e)
	}
	return es
}
func TestRestartAndDuplicates(t *testing.T) {
	dir := t.TempDir()
	d, err := Open(dir, true, 16)
	if err != nil {
		t.Fatal(err)
	}
	es := scenario()
	var items []normalize.Event
	for i := 0; i < 1000; i++ {
		e := es[0]
		if i%2 == 1 {
			e.Source = "file"
		}
		items = append(items, e)
	}
	if err = d.Commit(Batch{Events: items, Cursors: 17, At: 1000}); err != nil {
		t.Fatal(err)
	}
	var dup, origins int
	d.QueryRow("SELECT n FROM counters WHERE name='duplicates'").Scan(&dup)
	d.QueryRow("SELECT count(*) FROM provenance").Scan(&origins)
	if dup != 999 || origins != 2 {
		t.Fatal(dup, origins)
	}
	v, err := d.View(1000, nil)
	if err != nil || len(v.Cases) != 1 {
		t.Fatal(v, err)
	}
	if err = d.Decide(v.Cases[0].ID, "acknowledged", "review", 1001); err != nil {
		t.Fatal(err)
	}
	var first string
	if err = d.Drain("syslog", func(m notify.Message) error { first = m.Delivery; return errors.New("lost ack") }, 1001, 1); err != nil {
		t.Fatal(err)
	}
	if first == "" {
		t.Fatal("no alert")
	}
	d.Close()
	d, err = Open(dir, false, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var cursor int
	if err = d.Get("cursors", &cursor); err != nil || cursor != 17 {
		t.Fatal(cursor, err)
	}
	if err = d.Commit(Batch{Events: es, At: 1068}); err != nil {
		t.Fatal(err)
	}
	var got []notify.Message
	if err = d.Drain("syslog", func(m notify.Message) error { got = append(got, m); return nil }, 1100, 10); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Rule != "CORR-01" || got[1].Delivery != first {
		t.Fatal(got)
	}
	v, err = d.View(1100, nil)
	if err != nil || len(v.Cases) != 1 || v.Cases[0].State != "acknowledged" || v.Cases[0].Severity != "critical" {
		t.Fatal(v, err)
	}
	if err = d.Maintain(3000); err != nil {
		t.Fatal(err)
	}
}
func TestOutOfOrder(t *testing.T) {
	d, err := Open(t.TempDir(), true, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	es := scenario()
	for _, i := range []int{0, 2, 1} {
		if err = d.Commit(Batch{Events: es[i : i+1], At: 1100}); err != nil {
			t.Fatal(err)
		}
	}
	v, err := d.View(1100, nil)
	if err != nil || len(v.Cases) != 1 || v.Cases[0].Rule != "CORR-01" {
		t.Fatal(v, err)
	}
}
func TestRollbackAndUpgrade(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "nps.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(schema1 + "INSERT INTO kv VALUES('sentinel','42');"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	d, err := Open(dir, true, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var n int
	if err = d.Get("sentinel", &n); err != nil || n != 42 {
		t.Fatal(err, n)
	}
	if _, err = d.Exec("CREATE TRIGGER stop BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT,'full'); END;"); err != nil {
		t.Fatal(err)
	}
	if d.Commit(Batch{Events: scenario(), At: 1068, Cursors: 42}) == nil {
		t.Fatal("expected failure")
	}
	for _, table := range []string{"events", "cases", "outbox"} {
		if err = d.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil || n != 0 {
			t.Fatal(table, n, err)
		}
	}
	if err = d.Get("cursors", &n); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}
func TestLoad(t *testing.T) {
	if testing.Short() {
		t.Skip("stress")
	}
	d, err := Open(t.TempDir(), true, 128)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	start := time.Now()
	for batch := 0; batch < 100; batch++ {
		rows := make([]normalize.Event, 1000)
		for i := range rows {
			rows[i] = normalize.Event{ID: fmt.Sprint(batch, "-", i), Host: "node.example", Boot: "a", Kind: "auth.failure", At: 1700000000 + int64(batch/2), Source: "sshd"}
		}
		if err = d.Commit(Batch{Events: rows, At: rows[0].At}); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	d.QueryRow("SELECT count(*) FROM events").Scan(&n)
	if n != 100000 {
		t.Fatal(n)
	}
	t.Logf("%d synthetic records committed in %v", n, time.Since(start))
}
