package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"nps/internal/correlate"
	"nps/internal/normalize"
	"os"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "npsctl:", err)
		os.Exit(1)
	}
}
func run(a []string) error {
	if len(a) > 0 && a[0] == "replay" {
		if len(a) != 3 || a[1] != "--contract" || a[2] != "v1" {
			return errors.New("expected replay --contract v1")
		}
		b, err := io.ReadAll(io.LimitReader(os.Stdin, (4<<20)+1))
		if err != nil {
			return err
		}
		es, err := normalize.Decode(b)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"hits": correlate.Replay(es)})
	}
	return operate(a)
}
