// Package correlate evaluates ordered observations. Each Engine belongs to one host.
package correlate

import (
	"fmt"
	"nps/internal/normalize"
	"nps/internal/policy"
	"sort"
)

type Hit struct {
	Host     string `json:"host"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	At       int64  `json:"at"`
}
type Engine struct {
	Last      map[string]int64
	Logins    map[string][]int64
	Targets   map[string]map[string]int64
	Images    map[string]string
	Beat, Seq int64
}

func New() *Engine {
	return &Engine{map[string]int64{}, map[string][]int64{}, map[string]map[string]int64{}, map[string]string{}, -1, -1}
}
func (s *Engine) Apply(e normalize.Event, r policy.Rules) []Hit {
	var hits []Hit
	t := e.At
	emit := func(id, level string) { s.Last[id] = t; hits = append(hits, Hit{e.Host, id, level, t}) }
	switch e.Kind {
	case "auth.success":
		if e.Approved {
			break
		}
		if e.Account == "root" && e.Method == "password" {
			emit("AUTH-01", "high")
		}
		k := e.Src + "|" + e.Account + "|" + e.Method
		times := s.Logins[k]
		i := sort.Search(len(times), func(i int) bool { return times[i] >= t-7440 })
		times = append(times[i:], t)
		s.Logins[k] = times
		n := len(times)
		if n >= 3 && valid(t-times[n-2]) && valid(times[n-2]-times[n-3]) {
			emit("AUTH-02", "medium")
		}
	case "binary.changed":
		delete(s.Images, e.Object)
		if !e.Approved && e.Before != e.Image {
			emit("FIM-01", "high")
			if e.Image != "" {
				s.Images[e.Object] = e.Image
			}
		}
	case "persistence.changed":
		if !e.Approved {
			emit("PERSIST-01", "high")
		}
	case "net.connect":
		if !e.Outbound || e.Port != 22 || e.PID <= 0 || e.Start <= 0 || e.Dst == "" {
			break
		}
		k := fmt.Sprintf("%s/%d/%d", e.Boot, e.PID, e.Start)
		if s.Targets[k] == nil {
			s.Targets[k] = map[string]int64{}
		}
		if r.Reached(s.Targets[k], e.Dst, t) {
			emit("NET-01", "high")
			for _, image := range s.Images {
				if image != "" && image == e.Image {
					emit("CORR-02", "critical")
					break
				}
			}
		}
	case "audit.state":
		if e.Fresh && e.Suspended {
			emit("HEALTH-01", "high")
		}
	case "heartbeat":
		if e.Seq > s.Seq {
			s.Seq = e.Seq
			s.Beat = t
		}
	case "tick":
		if s.Beat >= 0 && t-s.Beat >= 180 {
			emit("HEALTH-02", "critical")
		}
	case "source.gap":
		emit("HEALTH-03", "high")
	case "disk.low":
		emit("HEALTH-04", "medium")
	case "disk.full":
		emit("HEALTH-04", "high")
	case "cpu.high":
		emit("CPU-01", "medium")
	case "adapter.alert":
		emit("ADAPTER-01", "high")
	case "adapter.observation":
		emit("ADAPTER-02", "medium")
	case "listener.changed":
		emit("NET-02", "medium")
	}
	if len(hits) > 0 {
		switch hits[0].Rule {
		case "AUTH-01", "FIM-01", "PERSIST-01":
			for _, rule := range []string{"AUTH-01", "FIM-01", "PERSIST-01"} {
				if at, ok := s.Last[rule]; !ok || t-at > 600 {
					return hits
				}
			}
			emit("CORR-01", "critical")
		}
	}
	return hits
}
func valid(t int64) bool { return t >= 3480 && t <= 3720 }
func (s *Engine) Prune(now int64) {
	for k, v := range s.Logins {
		if len(v) == 0 || v[len(v)-1] < now-7440 {
			delete(s.Logins, k)
		}
	}
	for k, v := range s.Targets {
		for a, t := range v {
			if t < now-120 {
				delete(v, a)
			}
		}
		if len(v) == 0 {
			delete(s.Targets, k)
		}
	}
}
func Replay(es []normalize.Event) []Hit {
	hosts := map[string]*Engine{}
	seen := map[[2]string]bool{}
	out := []Hit{}
	for _, e := range es {
		if hosts[e.Host] == nil {
			hosts[e.Host] = New()
		}
		for _, h := range hosts[e.Host].Apply(e, policy.Default()) {
			k := [2]string{e.Host, h.Rule}
			if !seen[k] {
				out = append(out, h)
				seen[k] = true
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.At != b.At {
			return a.At < b.At
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return a.Rule < b.Rule
	})
	return out
}
