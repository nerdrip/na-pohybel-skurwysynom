// Package normalize owns the internal observation and the strict offline v1 decoder.
package normalize

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

type Event struct {
	ID, Host, Boot, Kind, Source, Detail             string
	At                                               int64
	Account, Method, Src, Object, Before, Image, Dst string
	PID, Start, Port, Seq                            int64
	Approved, Outbound, Fresh, Suspended             bool
}

func Hash(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

var ident = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
var digest = regexp.MustCompile("^[a-f0-9]{64}$")
var Invalid = errors.New("invalid or oversized record")

func ValidID(s string) bool     { return ident.MatchString(s) }
func ValidDigest(s string) bool { return digest.MatchString(s) }
func Address(s string) string {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" {
		return ""
	}
	return ip.Unmap().String()
}

// Reject duplicates before decoding. encoding/json alone accepts last-key-wins.
func check(d *json.Decoder, depth int) error {
	if depth > 16 {
		return Invalid
	}
	t, err := d.Token()
	if err != nil {
		return Invalid
	}
	if delim, ok := t.(json.Delim); ok {
		keys := map[string]bool{}
		for d.More() {
			if delim == '{' {
				key, err := d.Token()
				k, ok := key.(string)
				if err != nil || !ok || keys[strings.ToLower(k)] {
					return Invalid
				}
				keys[strings.ToLower(k)] = true
			}
			if err = check(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
	}
	return err
}
func Strict(b []byte, v any) error {
	if !utf8.Valid(b) || check(json.NewDecoder(bytes.NewReader(b)), 0) != nil {
		return Invalid
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil || dec.Decode(new(any)) != io.EOF {
		return Invalid
	}
	return nil
}

type record map[string]json.RawMessage

func (r record) read(fields map[string]any) error {
	if len(fields) != len(r) {
		return Invalid
	}
	for k, v := range fields {
		if bytes.Equal(r[k], []byte("null")) || json.Unmarshal(r[k], v) != nil {
			return Invalid
		}
	}
	return nil
}
func Decode(b []byte) ([]Event, error) {
	var top record
	var version int
	var events []json.RawMessage
	if len(b) > 4<<20 || Strict(b, &top) != nil || top.read(map[string]any{"v": &version, "events": &events}) != nil || version != 1 || len(events) > 20000 {
		return nil, Invalid
	}
	var out []Event
	seen := map[string]Event{}
	for _, raw := range events {
		var r, data record
		var e Event
		if len(raw) > 65536 || json.Unmarshal(raw, &r) != nil || r.read(map[string]any{"id": &e.ID, "boot": &e.Boot, "host": &e.Host, "kind": &e.Kind, "at": &e.At, "data": &data}) != nil || !ValidID(e.ID) || !ValidID(e.Boot) || !ValidID(e.Host) || e.At < 0 || e.At > 253402300799 {
			return nil, Invalid
		}
		f := map[string]any{}
		var lost int64
		var running bool
		switch e.Kind {
		case "auth.success", "auth.failure":
			f = map[string]any{"account": &e.Account, "method": &e.Method, "src": &e.Src, "approved": &e.Approved}
		case "binary.changed":
			f = map[string]any{"object": &e.Object, "before": &e.Before, "image": &e.Image, "approved": &e.Approved}
		case "persistence.changed":
			f = map[string]any{"image": &e.Image, "approved": &e.Approved}
		case "net.connect":
			f = map[string]any{"pid": &e.PID, "start_ticks": &e.Start, "dst": &e.Dst, "port": &e.Port, "image": &e.Image, "outbound": &e.Outbound}
		case "audit.state":
			f = map[string]any{"lost": &lost, "daemon_running": &running, "fresh": &e.Fresh, "suspended": &e.Suspended}
		case "heartbeat":
			f["seq"] = &e.Seq
		case "tick":
		default:
			return nil, Invalid
		}
		if data == nil || data.read(f) != nil || lost < 0 || e.Seq < 0 {
			return nil, Invalid
		}
		if _, ok := f["src"]; ok && (!ValidID(e.Account) || Address(e.Src) == "" || (e.Method != "password" && e.Method != "publickey" && e.Method != "keyboard-interactive")) {
			return nil, Invalid
		}
		if _, ok := f["image"]; ok && !ValidDigest(e.Image) {
			return nil, Invalid
		}
		if e.Kind == "binary.changed" && (!ValidID(e.Object) || !ValidDigest(e.Before)) {
			return nil, Invalid
		}
		if e.Kind == "net.connect" && (e.PID <= 0 || e.Start <= 0 || Address(e.Dst) == "" || e.Port < 1 || e.Port > 65535) {
			return nil, Invalid
		}
		// Keep the entire wire identity, including diagnostics omitted from rule input.
		canonical, _ := json.Marshal(data)
		e.Detail = Hash(string(canonical))
		if old, ok := seen[e.ID]; ok {
			if old != e {
				return nil, Invalid
			}
			continue
		}
		seen[e.ID] = e
		e.Detail = ""
		e.Src = Address(e.Src)
		e.Dst = Address(e.Dst)
		e.Source = "fixture"
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At < out[j].At })
	return out, nil
}
