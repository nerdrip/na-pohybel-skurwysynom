package correlate

import (
	"encoding/json"
	"fmt"
	"nps/internal/normalize"
	"nps/internal/policy"
	"os"
	"reflect"
	"testing"
)

func TestCases(t *testing.T) {
	b, err := os.ReadFile("../../fixtures/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name     string
		Input    json.RawMessage
		Expected struct{ Hits []Hit }
	}
	if err = json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			es, err := normalize.Decode(c.Input)
			if err != nil {
				t.Fatal(err)
			}
			if got := Replay(es); !reflect.DeepEqual(got, c.Expected.Hits) {
				t.Fatalf("%v != %v", got, c.Expected.Hits)
			}
		})
	}
}
func TestNetworkInclusive(t *testing.T) {
	for _, at := range []int64{60, 61} {
		s := New()
		for i := 1; i <= 20; i++ {
			var now int64
			if i == 20 {
				now = at
			}
			e := normalize.Event{At: now, Kind: "net.connect", PID: 12, Start: 1, Outbound: true, Port: 22, Dst: fmt.Sprintf("192.0.2.%d", i)}
			if got := s.Apply(e, policy.Default()); (len(got) > 0) != (i == 20 && at == 60) {
				t.Fatal(i, got)
			}
		}
	}
}
func TestCorrection(t *testing.T) {
	s := New()
	e := normalize.Event{Kind: "binary.changed", Object: "a", Image: "b"}
	s.Apply(e, policy.Default())
	e.Image = "c"
	e.Approved = true
	s.Apply(e, policy.Default())
	if len(s.Images) != 0 {
		t.Fatal("obsolete image persisted")
	}
}
