package source

import (
	"fmt"
	"nps/internal/normalize"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Subsets of producer formats, never commands for invoking a vendor program.
const postfixDelay = `[0-9]{1,10}(?:\.[0-9]{1,9})?`

var mailStatus = regexp.MustCompile(`^postfix/(?:smtp|lmtp|local|virtual)\[[1-9][0-9]{0,9}\]: ([a-zA-Z0-9]{5,32}): to=<[^<>\r\n]{1,320}>, (?:orig_to=<[^<>\r\n]{1,320}>, )?relay=[^, \t]{1,320}, delay=` + postfixDelay + `, delays=` + postfixDelay + `(?:/` + postfixDelay + `){3}, dsn=([245])\.[0-9]{1,3}\.[0-9]{1,3}, status=(sent|deferred|bounced) \(.+\)$`)
var imunifyRow = regexp.MustCompile(`^[ \t]*([1-9][0-9]{9})[ \t]+([a-fA-F0-9:.]{2,45})[ \t]+[A-Z]{2}[ \t]+([1-9][0-9]{0,7})[ \t]+([^ \t].{0,255})[ \t]+([1-5])[ \t]*$`)

func hostingLine(id string, b []byte) (Finding, error) {
	line := string(b)
	if len(line) > 4096 || !utf8.ValidString(line) || strings.ContainsAny(line, "\x00\r\n") {
		return Finding{}, ErrInvalid
	}
	switch id {
	case "postfix":
		m := mailStatus.FindStringSubmatch(line)
		if m == nil || map[string]string{"2": "sent", "4": "deferred", "5": "bounced"}[m[2]] != m[3] {
			return Finding{}, ErrInvalid
		}
		// A retry is a delivery result, not a new outgoing message or proof of abuse.
		return Finding{Key: normalize.Hash("postfix|" + line), Scope: normalize.Hash(m[1])[:12], Result: m[3], Count: 1}, nil
	case "imunify360":
		m := imunifyRow.FindStringSubmatch(line)
		if m == nil || normalize.Address(m[2]) == "" {
			return Finding{}, ErrInvalid
		}
		count, err := strconv.Atoi(m[3])
		if err != nil {
			return Finding{}, ErrInvalid
		}
		// A table row has no reliable cross-product transaction identifier.
		key := normalize.Hash("imunify-table|" + strings.Join(strings.Fields(line), " "))
		return Finding{Key: key, Result: "detected-level-" + m[5], Count: count, Alert: m[5] == "5"}, nil
	}
	return Finding{}, ErrInvalid
}

type fpmSummary struct {
	Pool       string `json:"pool"`
	Manager    string `json:"process manager"`
	Start      *int64 `json:"start time"`
	Uptime     *int64 `json:"start since"`
	Accepted   *int64 `json:"accepted conn"`
	Queue      *int64 `json:"listen queue"`
	PeakQueue  *int64 `json:"max listen queue"`
	QueueLimit *int64 `json:"listen queue len"`
	Idle       *int64 `json:"idle processes"`
	Active     *int64 `json:"active processes"`
	Total      *int64 `json:"total processes"`
	PeakActive *int64 `json:"max active processes"`
	Reached    *int64 `json:"max children reached"`
	Slow       *int64 `json:"slow requests"`
	MemoryPeak *int64 `json:"memory peak,omitempty"`
}

func parseFPM(b []byte) (Finding, error) {
	var p fpmSummary
	if normalize.Strict(b, &p) != nil || !normalize.ValidID(p.Pool) {
		return Finding{}, ErrInvalid
	}
	switch p.Manager {
	case "static", "dynamic", "ondemand":
	default:
		return Finding{}, ErrInvalid
	}
	for _, n := range []*int64{p.Start, p.Uptime, p.Accepted, p.Queue, p.PeakQueue, p.QueueLimit, p.Idle, p.Active, p.Total, p.PeakActive, p.Reached, p.Slow} {
		if n == nil || *n < 0 {
			return Finding{}, ErrInvalid
		}
	}
	if *p.Start == 0 || *p.Queue > 100000000 || *p.Queue > *p.PeakQueue || *p.Active > *p.PeakActive ||
		*p.Active > 100000000 || *p.Idle > 100000000 || *p.Active+*p.Idle != *p.Total || p.MemoryPeak != nil && *p.MemoryPeak < 0 {
		return Finding{}, ErrInvalid
	}
	key := normalize.Hash(fmt.Sprintf("php-fpm|%s|%d|%d", p.Pool, *p.Start, *p.Uptime))
	f := Finding{Key: key, Scope: normalize.Hash(p.Pool)[:12], Result: "queue", Count: int(*p.Queue)}
	// Reached is a historical counter. Only describe pressure in this sample.
	if *p.Queue > 0 && *p.Idle == 0 {
		f.Result = "queue-no-idle"
	}
	return f, nil
}

type wafSummary struct {
	Transaction struct {
		UniqueID string `json:"unique_id"`
		ServerID string `json:"server_id"`
		Producer struct {
			Connector string `json:"connector"`
			Engine    string `json:"secrules_engine"`
		} `json:"producer"`
		Messages []struct {
			Details struct {
				Rule string `json:"ruleId"`
				Ver  string `json:"ver"`
			} `json:"details"`
		} `json:"messages"`
	} `json:"transaction"`
}

var wafRule = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)
var wafConnector = regexp.MustCompile(`(?i)^ModSecurity-(nginx|apache)(?: v?[0-9]+(?:\.[0-9]+){1,3})?$`)
var crsVersion = regexp.MustCompile(`^OWASP_CRS/[0-9]+\.[0-9]+\.[0-9]+$`)

func parseWAF(b []byte) (Finding, error) {
	var data wafSummary
	if normalize.Strict(b, &data) != nil {
		return Finding{}, ErrInvalid
	}
	x := data.Transaction
	connector := wafConnector.FindStringSubmatch(x.Producer.Connector)
	if connector == nil || !normalize.ValidID(x.ServerID) || !normalize.ValidID(x.UniqueID) || len(x.Messages) != 1 {
		return Finding{}, ErrInvalid
	}
	mode := ""
	switch x.Producer.Engine {
	case "DetectionOnly":
		mode = "observe"
	case "Enabled":
		mode = "detected"
	default:
		return Finding{}, ErrInvalid
	}
	d := x.Messages[0].Details
	if !wafRule.MatchString(d.Rule) || len(d.Ver) > 64 {
		return Finding{}, ErrInvalid
	}
	family := "other"
	if crsVersion.MatchString(d.Ver) {
		family = "crs"
	}
	scope := normalize.Hash(x.ServerID)[:12]
	// Operator metadata can explicitly refer to the same (server, transaction).
	// Neither an enabled engine nor an HTTP error implies a block.
	return Finding{Key: normalize.Hash("waf|" + scope + "|" + normalize.Hash(x.UniqueID)),
		Scope: scope, Result: mode + "-" + strings.ToLower(connector[1]) + "-" + family + "-" + d.Rule, Count: 1, Alert: mode == "detected"}, nil
}

var nginxRequest = regexp.MustCompile(`^[a-f0-9]{32}$`)
var nginxTime = regexp.MustCompile(`^[1-9][0-9]{9}\.[0-9]{3}$`)
var nginxStatus = regexp.MustCompile(`^[1-5][0-9]{2}$`)

func hostingJSON(id string, b []byte) (Finding, error) {
	switch id {
	case "php-fpm":
		return parseFPM(b)
	case "modsecurity":
		return parseWAF(b)
	case "nginx":
		var x struct {
			Request string `json:"request_id"`
			Status  string `json:"status"`
			Msec    string `json:"msec"`
		}
		if normalize.Strict(b, &x) != nil || !nginxRequest.MatchString(x.Request) ||
			!nginxStatus.MatchString(x.Status) || !nginxTime.MatchString(x.Msec) {
			return Finding{}, ErrInvalid
		}
		// Request identity is server-generated. Do not retain URL, user or peer.
		return Finding{Key: normalize.Hash("nginx|" + x.Request), Result: "http-" + x.Status[:1] + "xx", Count: 1}, nil
	}
	return Finding{}, ErrInvalid
}
