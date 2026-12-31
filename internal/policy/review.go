package policy

import (
	"encoding/hex"
	"nps/internal/normalize"
	"strings"
)

type Review struct {
	V          int         `json:"v"`
	Commit     string      `json:"commit"`
	Author     string      `json:"author"`
	Reviewer   string      `json:"reviewer"`
	Exceptions []Exception `json:"exceptions"`
}

// Reviewed validates structure only. Repository identity, signatures and reviewer
// authorization are checked at deployment by the operator, outside the agent.
func Reviewed(b []byte) (Review, error) {
	var r Review
	if len(b) > 65536 || normalize.Strict(b, &r) != nil || r.V != 1 || r.Exceptions == nil || len(r.Exceptions) > 256 ||
		!normalize.ValidID(r.Author) || !normalize.ValidID(r.Reviewer) || strings.EqualFold(r.Reviewer, r.Author) ||
		len(r.Commit) != 40 && len(r.Commit) != 64 {
		return Review{}, normalize.Invalid
	}
	if _, err := hex.DecodeString(r.Commit); err != nil {
		return Review{}, normalize.Invalid
	}
	for _, ex := range r.Exceptions {
		if !ex.Valid() {
			return Review{}, normalize.Invalid
		}
	}
	return r, nil
}
