// Isolated high-priority queue benchmark. No live sources or connections.
package main

import (
	"fmt"
	"nps/internal/normalize"
	"nps/internal/notify"
	"nps/internal/store"
	"os"
	"sort"
	"time"
)

func measure() error {
	dir, err := os.MkdirTemp("", "nps-rate-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	d, err := store.Open(dir, true, 32)
	if err != nil {
		return err
	}
	defer d.Close()
	d.Routes = []string{"capture"}
	const n = 500
	const epoch = 1700000000
	var queued, attempted []time.Duration
	begin := time.Now()
	for i := 0; i < n; i++ {
		due := begin.Add(time.Duration(i) * 10 * time.Millisecond)
		time.Sleep(time.Until(due))
		at := int64(epoch + i/100)
		e := normalize.Event{ID: fmt.Sprint("e", i), Host: fmt.Sprintf("node-%d.example", i), Boot: "a", At: at, Kind: "auth.success", Method: "password", Account: "root", Src: "192.0.2.9", Source: "fixture"}
		if err = d.Commit(store.Batch{Events: []normalize.Event{e}, At: at}); err != nil {
			return err
		}
		queued = append(queued, time.Since(due))
		if err = d.Drain("capture", func(m notify.Message) error {
			if m.Rule != "AUTH-01" || m.Host != e.Host {
				return fmt.Errorf("wrong delivery")
			}
			attempted = append(attempted, time.Since(due))
			return nil
		}, at, 1); err != nil {
			return err
		}
	}
	if len(attempted) != n {
		return fmt.Errorf("missing delivery")
	}
	for _, v := range [][]time.Duration{queued, attempted} {
		sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
	}
	p95 := n*95/100 - 1
	fmt.Printf("synthetic high priority; 100/s; n=%d; elapsed=%v; queue p95=%v; synchronous capture p95=%v max=%v\n", n, time.Since(begin), queued[p95], attempted[p95], attempted[n-1])
	if queued[p95] >= 2*time.Second || attempted[n-1] >= 5*time.Second {
		return fmt.Errorf("lab threshold exceeded")
	}
	return nil
}
func main() {
	if err := measure(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
