package ai

import (
	"fmt"
	"io"
	"strings"
)

// Render emits terminal-safe plain text only. Local evidence references are
// resolved independently from the model's aliases. No action dispatcher exists.
func Render(out io.Writer, c Case, locale string, result *Result, refs Map) error {
	idx := 0
	if locale == "en" {
		idx = 1
	}
	tr := func(pl, en string) string { return [2]string{pl, en}[idx] }
	var b strings.Builder
	fmt.Fprintln(&b, tr("\nKomentarz AI · wymaga sprawdzenia", "\nAI comment · requires verification"))
	fmt.Fprintln(&b, result.Summary)
	for _, f := range result.Hypotheses {
		fmt.Fprintln(&b, tr("Hipoteza", "Hypothesis"), "·", f.Claim, "["+strings.Join(f.Evidence, ", ")+"]")
	}
	for _, v := range result.Gaps {
		fmt.Fprintln(&b, tr("Luka", "Gap"), "·", gaps[v][idx])
	}
	for _, v := range result.Checks {
		fmt.Fprintln(&b, tr("Kontrola", "Check"), "·", checks[v][idx])
	}
	fmt.Fprintln(&b, tr("Dowody podsumowania", "Summary evidence"), strings.Join(result.Evidence, ", "))
	for i, f := range c.Facts {
		k := fmt.Sprintf("E%d", i+1)
		fmt.Fprintln(&b, k, f.Rule, refs[k])
	}
	_, e := io.WriteString(out, b.String())
	return e
}
