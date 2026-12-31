package policy

import (
	"fmt"
	"net/netip"
	"nps/internal/normalize"
	"strings"
)

type Rules struct {
	V         int   `json:"v"`
	Window    int64 `json:"net_window_seconds"`
	Threshold int   `json:"net_threshold"`
}

func Default() Rules { return Rules{1, 60, 20} }
func (r Rules) Reached(targets map[string]int64, dst string, at int64) bool {
	for ip, last := range targets {
		if at-last > r.Window {
			delete(targets, ip)
		}
	}
	targets[dst] = at
	return len(targets) >= r.Threshold
}
func VerifyRules(raw []byte) error {
	var r Rules
	if len(raw) > 1024 || normalize.Strict(raw, &r) != nil || r.V != 1 || r.Window < 30 || r.Window > 120 || r.Threshold < 10 || r.Threshold > 50 {
		return normalize.Invalid
	}
	test := map[string]int64{}
	for i := 1; i <= r.Threshold; i++ {
		if r.Reached(test, fmt.Sprintf("192.0.2.%d", i), 0) != (i == r.Threshold) {
			return normalize.Invalid
		}
	}
	if !r.Reached(test, "192.0.2.1", r.Window) || r.Reached(test, "192.0.2.1", r.Window+1) {
		return normalize.Invalid
	}
	return nil
}

type Exception struct {
	Owner, Reason, Host, Kind, Object, Image, Account, Method, CIDR string
	From, Until                                                     int64
}

func (x Exception) Valid() bool {
	if strings.TrimSpace(x.Owner) == "" || strings.TrimSpace(x.Reason) == "" || !normalize.ValidID(x.Host) || x.From < 0 || x.Until <= x.From {
		return false
	}
	switch x.Kind {
	case "auth.success":
		p, e := netip.ParsePrefix(x.CIDR)
		return e == nil && p.Bits() > 0 && x.Account != "" && x.Method != ""
	case "binary.changed", "persistence.changed":
		return x.Object != "" && normalize.ValidDigest(x.Image)
	}
	return false
}
func (x Exception) Allows(e normalize.Event) bool {
	if !x.Valid() || x.Host != e.Host || e.At < x.From || e.At >= x.Until || x.Kind != e.Kind {
		return false
	}
	if e.Kind == "auth.success" {
		p, _ := netip.ParsePrefix(x.CIDR)
		a, err := netip.ParseAddr(e.Src)
		return err == nil && p.Contains(a.Unmap()) && x.Account == e.Account && x.Method == e.Method
	}
	return x.Object == e.Object && x.Image == e.Image
}
