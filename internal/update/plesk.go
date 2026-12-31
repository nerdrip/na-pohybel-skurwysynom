package update

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"time"
)

var errHealth = errors.New("Plesk presence, active version or projection not confirmed")

type settings struct {
	Schema int `json:"schema"`
}
type health struct {
	Build
	ID         string   `json:"id"`
	Active     bool     `json:"active"`
	Settings   settings `json:"settings"`
	Projection string   `json:"projection"`
	Protocol   int      `json:"v"`
	Plesk      string   `json:"plesk"`
	PHP        string   `json:"php"`
}

func (h health) compatible(target Target, tested string) bool {
	if h.ID != "nps" || !h.Active || h.Settings.Schema != 1 || !h.Build.valid() || h.Projection != "ok" || h.Protocol < target.ProtocolMin || h.Protocol > target.ProtocolMax || h.Plesk != tested {
		return false
	}
	for _, pair := range [][2]string{{h.Plesk, target.MinPlesk}, {h.PHP, target.MinPHP}} {
		if !versionPattern.MatchString(pair[0]) || (Build{pair[0], 1}).before(Build{pair[1], 1}) {
			return false
		}
	}
	return true
}

type panel interface {
	inspect() (health, error)
	upgrade() error
}

type pleskCLI struct{}
type bounded struct{ buf bytes.Buffer }

func (b *bounded) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > 4096 {
		return 0, errHealth
	}
	return b.buf.Write(p)
}

func pleskCommand(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/usr/sbin/plesk", args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "HOME=/root"}
	cmd.WaitDelay = 2 * time.Second
	return cmd
}
func (pleskCLI) inspect() (health, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := pleskCommand(ctx, "bin", "extension", "--exec", "nps", "nps-health.php")
	var out bounded
	cmd.Stdout = &out
	var h health
	if cmd.Run() != nil || strict(out.buf.Bytes(), &h) != nil {
		return health{}, errHealth
	}
	return h, nil
}
func (pleskCLI) upgrade() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return pleskCommand(ctx, "bin", "extension", "--upgrade", base+"/plesk/nps.zip").Run()
}
