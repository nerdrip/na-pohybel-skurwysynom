// Package private provides local-only storage and strict, bounded JSON decoding.
package private

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

var Invalid = errors.New("invalid or inaccessible private data")

// CheckJSON screens envelopes too, including fields ignored by a consumer.
// Reject case-folded duplicates because encoding/json matches keys case-insensitively.
func CheckJSON(data []byte) error {
	if !utf8.Valid(data) {
		return Invalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var visit func(int) error
	visit = func(depth int) error {
		if depth > 20 {
			return Invalid
		}
		t, e := d.Token()
		if e != nil {
			return Invalid
		}
		if t != json.Delim('{') && t != json.Delim('[') {
			return nil
		}
		seen := map[string]bool{}
		for d.More() {
			if t == json.Delim('{') {
				key, e := d.Token()
				k, ok := key.(string)
				k = strings.ToLower(k)
				if e != nil || !ok || seen[k] {
					return Invalid
				}
				seen[k] = true
			}
			if e := visit(depth + 1); e != nil {
				return e
			}
		}
		_, e = d.Token()
		return e
	}
	if e := visit(0); e != nil {
		return Invalid
	}
	if _, e := d.Token(); e != io.EOF {
		return Invalid
	}
	return nil
}

func Decode(data []byte, v any) error {
	if CheckJSON(data) != nil {
		return Invalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return Invalid
	}
	return nil
}

func Read(path string, secret bool) ([]byte, error) {
	fi, e := os.Lstat(path)
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 || secret && fi.Mode().Perm()&0077 != 0 {
		return nil, Invalid
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, Invalid
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !os.SameFile(fi, opened) {
		return nil, Invalid
	}
	b, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil || len(b) > 65536 {
		return nil, Invalid
	}
	return b, nil
}

func Config(path string, v any) error {
	raw, e := Read(path, false)
	if e != nil {
		return e
	}
	return Decode(raw, v)
}

// Only the intended local service account may modify the state directory.
// Database names are constants and never come from incoming data.
func DB(dir, name string, readOnly bool, ddl string) (*sql.DB, error) {
	abs, e := filepath.Abs(dir)
	if e != nil || dir == "" {
		return nil, Invalid
	}
	fi, e := os.Lstat(abs)
	if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
		return nil, Invalid
	}
	p := filepath.Join(abs, name)
	if !readOnly {
		f, e := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e == nil {
			f.Close()
		} else if !errors.Is(e, os.ErrExist) {
			return nil, Invalid
		}
	}
	fi, e = os.Lstat(p)
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0027 != 0 {
		return nil, Invalid
	}
	u := url.URL{Scheme: "file", Path: p}
	q := u.Query()
	q.Add("_pragma", "busy_timeout(3000)")
	q.Add("_pragma", "trusted_schema(0)")
	if readOnly {
		q.Set("mode", "ro")
	} else {
		q.Set("mode", "rw")
		q.Set("_txlock", "immediate")
		q.Add("_pragma", "synchronous(FULL)")
	}
	u.RawQuery = q.Encode()
	db, e := sql.Open("sqlite", u.String())
	if e != nil {
		return nil, e
	}
	db.SetMaxOpenConns(1)
	if readOnly {
		e = db.Ping()
	} else {
		_, e = db.Exec("PRAGMA journal_mode=WAL; PRAGMA max_page_count=262144; " + ddl)
	}
	if e != nil {
		db.Close()
		return nil, e
	}
	return db, nil
}
