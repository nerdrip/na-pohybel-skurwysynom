package policy

import (
	"nps/internal/normalize"
	"testing"
)

func TestExact(t *testing.T) {
	ex := Exception{Host: "node.example", Owner: "admin", Reason: "planned", From: 100, Until: 200, Kind: "binary.changed", Object: "file1", Image: normalize.Hash("new")}
	e := normalize.Event{Host: ex.Host, Kind: ex.Kind, Object: ex.Object, Image: ex.Image, At: 100}
	if !ex.Allows(e) {
		t.Fatal("expected scoped match")
	}
	e.Object = "file2"
	if ex.Allows(e) {
		t.Fatal("scope")
	}
	ex.Kind = "auth.success"
	ex.CIDR = "192.0.2.0/24"
	ex.Account = "root"
	ex.Method = "password"
	e.Account = "root"
	e.Method = "password"
	e.Kind = ex.Kind
	e.Src = "192.0.2.9"
	if !ex.Allows(e) {
		t.Fatal("scoped login")
	}
	e.At = 200
	if ex.Allows(e) {
		t.Fatal("expired")
	}
	e.At = 101
	e.Host = "else.example"
	if ex.Allows(e) {
		t.Fatal("host")
	}
}
func TestClosedRules(t *testing.T) {
	if VerifyRules([]byte(`{"v":1,"net_window_seconds":60,"net_threshold":20}`)) != nil {
		t.Fatal("valid rule")
	}
	if VerifyRules([]byte(`{"v":1,"net_window_seconds":60,"net_threshold":20,"run":"true"}`)) == nil {
		t.Fatal("unexpected key")
	}
}
