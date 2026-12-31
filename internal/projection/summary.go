package projection

import (
	"encoding/json"
	"nps/internal/normalize"
	"nps/internal/source"
	"os"
	"path/filepath"
)

type Evidence struct {
	ID     string `json:"id"`
	At     int64  `json:"at"`
	Rule   string `json:"rule"`
	Source string `json:"source"`
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}
type Incident struct {
	ID       string     `json:"id"`
	Rule     string     `json:"rule"`
	Severity string     `json:"severity"`
	State    string     `json:"state"`
	First    int64      `json:"first_at"`
	Last     int64      `json:"last_at"`
	Revision int64      `json:"revision"`
	Count    int64      `json:"count"`
	Events   []Evidence `json:"events"`
}
type Channel struct {
	ID          string `json:"id"`
	Status      string `json:"status"`
	LastSuccess int64  `json:"last_success"`
	Pending     int64  `json:"pending"`
}
type View struct {
	V        int             `json:"v"`
	Version  string          `json:"agent_version"`
	At       int64           `json:"generated_at"`
	Hub      string          `json:"hub"`
	Updates  string          `json:"updates"`
	Sources  []source.Health `json:"sources"`
	Channels []Channel       `json:"channels"`
	Cases    []Incident      `json:"incidents"`
	Tools    []source.Tool   `json:"tools"`
}

func (v View) Publish(path string) error {
	data, err := json.Marshal(v)
	if err != nil || len(data) > 2<<20 || len(v.Sources) > 128 {
		return normalize.Invalid
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".summary-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Chmod(0640); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
