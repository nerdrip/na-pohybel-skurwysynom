package policy

import (
	"strings"
	"testing"
)

func TestReview(t *testing.T) {
	raw := `{"v":1,"author":"alice","reviewer":"bob","commit":"0011223344556677889900112233445566778899","exceptions":[]}`
	if _, err := Reviewed([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Replace(raw, "bob", "ALICE", 1), strings.Replace(raw, "[]", `[{"exec":"anything"}]`, 1), strings.Replace(raw, "0011", "", 1)} {
		if _, err := Reviewed([]byte(bad)); err == nil {
			t.Fatal(bad)
		}
	}
}
