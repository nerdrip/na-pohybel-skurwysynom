package source

import (
	"encoding/json"
	"nps/contracts"
)

type Tool struct {
	ID          string `json:"id"`
	Group       string `json:"group"`
	Stage       string `json:"stage"`
	Status      string `json:"status"`
	Adapter     string `json:"adapter"`
	Coverage    string `json:"coverage"`
	Access      string `json:"access"`
	Conflict    string `json:"conflict"`
	Profile     string `json:"profile"`
	LastSuccess int64  `json:"last_success"`
}
type Health struct {
	ID          string `json:"id"`
	Status      string `json:"status"`
	LastSuccess int64  `json:"last_success"`
	LastEvent   int64  `json:"last_event"`
	Dropped     int64  `json:"dropped"`
	Detail      string `json:"detail"`
}
type Entry struct {
	ID, Group, Stage string
	Markers          []string
}

func Registry() []Entry {
	var entries []Entry
	if json.Unmarshal(contracts.Catalog, &entries) != nil {
		panic("invalid built-in registry")
	}
	return entries
}
func (r *Root) Inventory() []Tool {
	var rows []Tool
	for _, item := range Registry() {
		row := Tool{ID: item.ID, Group: item.Group, Stage: item.Stage, Status: "manual", Adapter: "unavailable", Access: "explicit consent", Profile: "offline", Coverage: "0/1", Conflict: "none"}
		if len(item.Markers) > 0 {
			row.Access = "metadata only"
			row.Status = "not_observed"
			for _, path := range item.Markers {
				q := r.Probe(path)
				if q == "hint" {
					row.Status = q
					break
				}
				if q == "unverified" {
					row.Status = q
				}
			}
		}
		if item.Stage == "P0" {
			row.Profile = "base"
		} else if item.Stage == "P1" {
			row.Profile = "hosting"
		}
		switch item.ID {
		case "journald", "rsyslog", "syslog-ng", "sshd":
			row.Conflict = "one primary SSH source"
		case "postfix", "qmail":
			row.Conflict = "one primary MTA"
		case "falco", "wazuh":
			row.Conflict = "runtime evidence"
		case "imunify360", "modsecurity":
			row.Conflict = "WAF event ID"
		case "docker", "podman":
			row.Conflict = "container identity"
		}
		switch item.ID {
		case "journald", "sshd", "auditd", "systemd", "procfs", "cron", "syslog", "smtp", "webhook", "selinux":
			row.Adapter = "inactive"
			row.Access = "read-only source or configured route"
		}
		if HasAdapter(item.ID) {
			row.Adapter = "inactive"
			row.Access = "explicit read-only export"
		}
		rows = append(rows, row)
	}
	return rows
}
func Coverage(rows []Tool, states []Health) []Tool {
	byID := map[string]Health{}
	for _, s := range states {
		byID[s.ID] = s
	}
	out := append([]Tool{}, rows...)
	for i, r := range out {
		if h, ok := byID[r.ID]; ok && r.Adapter != "unavailable" {
			out[i].LastSuccess = h.LastSuccess
			switch h.Status {
			case "ok":
				out[i].Adapter = "active"
				out[i].Coverage = "1/1"
			case "partial", "gap", "stale":
				out[i].Adapter = "partial"
				out[i].Coverage = "partial"
			}
		}
	}
	return out
}
