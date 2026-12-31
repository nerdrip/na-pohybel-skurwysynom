package store

import (
	"database/sql"
	"fmt"
	"nps/internal/normalize"
	"nps/internal/source"
)

// Account for allocated SQLite pages in use (WAL and filesystem are monitored separately).
// The budget never deletes unacknowledged transports to make room.
func pressure(tx *sql.Tx, b *Batch, limit int64) error {
	var pages, size, free int64
	if err := tx.QueryRow("SELECT page_count,page_size,freelist_count FROM pragma_page_count(),pragma_page_size(),pragma_freelist_count()").Scan(&pages, &size, &free); err != nil {
		return err
	}
	percent := 100 * (pages - free) * size / limit
	var prev int64
	if err := tx.QueryRow("SELECT coalesce((SELECT n FROM counters WHERE name='storage-drops'),0)").Scan(&prev); err != nil {
		return err
	}
	var lost int64
	if percent >= 85 {
		out := b.Events[:0]
		for _, e := range b.Events {
			if e.Kind == "auth.failure" || percent >= 95 && (e.Kind == "adapter.observation" || e.Kind == "listener.changed") {
				lost++
				continue
			}
			out = append(out, e)
		}
		b.Events = out
		if lost > 0 {
			if _, err := tx.Exec("INSERT INTO counters VALUES('storage-drops',?) ON CONFLICT(name) DO UPDATE SET n=n+excluded.n", lost); err != nil {
				return err
			}
			if err := put(tx, "last-loss", map[string]int64{"at": b.At, "dropped": lost}); err != nil {
				return err
			}
		}
	}
	if b.Health == nil {
		return nil
	}
	h := source.Health{ID: "storage", Status: "ok", LastSuccess: b.At, Dropped: prev + lost, Detail: fmt.Sprintf("SQLite pages=%d%%; limit=%d MiB; skipped=%d", percent, limit>>20, lost)}
	if percent >= 70 {
		h.Status = "partial"
	}
	if percent >= 95 || lost > 0 {
		h.Status = "gap"
	}
	if percent >= 70 {
		var host string
		if err := tx.QueryRow("SELECT v FROM kv WHERE k='host'").Scan(&host); err != nil {
			return err
		}
		kind := "disk.low"
		if percent >= 85 {
			kind = "disk.full"
		}
		b.Events = append(b.Events, normalize.Event{Host: host, At: b.At, ID: normalize.Hash(fmt.Sprintf("storage|%s|%d", kind, b.At/900)), Kind: kind, Source: h.ID, Detail: h.Detail})
	}
	b.Health = append(b.Health, h)
	return nil
}
