package store

import (
	"fmt"
	"nps/internal/normalize"
	"nps/internal/notify"
	"nps/internal/source"
	"sort"
	"testing"
	"time"
)

func TestQuota(t *testing.T) {
	d, err := Open(t.TempDir(), true, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for i := 0; i < 32; i++ {
		es := make([]normalize.Event, 512)
		for n := range es {
			es[n] = normalize.Event{ID: fmt.Sprint(i, "-", n), At: int64(i + 1), Kind: "auth.failure", Host: "node.example", Source: "secure"}
		}
		if err = d.Commit(Batch{At: int64(i + 1), Events: es, Health: []source.Health{}}); err != nil {
			t.Fatal(err)
		}
	}
	if err = d.Commit(Batch{Events: scenario(), At: 1068}); err != nil {
		t.Fatal(err)
	}
	var drops int
	if err = d.QueryRow("SELECT n FROM counters WHERE name='storage-drops'").Scan(&drops); err != nil || drops < 1 {
		t.Fatal(err, drops)
	}
	v, err := d.View(1068, nil)
	if err != nil || len(v.Cases) < 1 || v.Cases[0].Severity != "critical" {
		t.Fatal(v, err)
	}
	t.Log("counted lower-priority losses", drops)
}
func TestWebFailureAndCancellation(t *testing.T) {
	d, err := Open(t.TempDir(), true, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.Routes = []string{"webhook"}
	if err = d.Commit(Batch{Events: scenario(), At: 1068}); err != nil {
		t.Fatal(err)
	}
	tries := 0
	failed := func(notify.Message) error { tries++; return notify.Failure{After: 120} }
	for i := int64(0); i <= 12; i++ {
		if err = d.Drain("webhook", failed, 1068+int64(i)*2000, 3); err != nil {
			t.Fatal(err)
		}
	}
	if tries != 16 {
		t.Fatal(tries)
	}
	d.Routes = []string{"syslog"}
	if err = d.Configure(nil, "manual"); err != nil {
		t.Fatal(err)
	}
	var cancelled int
	d.QueryRow("SELECT count(*) FROM outbox WHERE sent=-1").Scan(&cancelled)
	if cancelled != 2 {
		t.Fatal(cancelled)
	}
}
func TestQueueLatency(t *testing.T) {
	d, err := Open(t.TempDir(), true, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var times []time.Duration
	for i := 0; i < 100; i++ {
		e := scenario()[0]
		e.Host = fmt.Sprintf("node-%d.example", i)
		start := time.Now()
		if err = d.Commit(Batch{Events: []normalize.Event{e}, At: 1000}); err != nil {
			t.Fatal(err)
		}
		times = append(times, time.Since(start))
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	t.Logf("100 sequential high-priority transactions p95=%v, max=%v", times[94], times[99])
}
