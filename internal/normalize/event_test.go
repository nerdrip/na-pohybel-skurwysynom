package normalize

import "testing"

func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{"v":1,"events":[]}`))
	f.Fuzz(func(t *testing.T, b []byte) { Decode(b) })
}
func TestReject(t *testing.T) {
	for _, x := range []string{`{}`, `{"v":2,"events":[]}`, `{"v":1,"v":1,"events":[]}`, `{"v":1,"events":[{}]}`, `{"v":1,"events":null}`, `{"v":1,"events":[],"other":2}`} {
		if _, e := Decode([]byte(x)); e == nil {
			t.Fatal(x)
		}
	}
}
