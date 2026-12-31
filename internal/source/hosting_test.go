package source

import (
	"encoding/json"
	"strings"
	"testing"
)

const mailFixture = `postfix/smtp[123]: A1B2C3D4: to=<TRAP@example.org>, relay=mx.example.org[192.0.2.1]:25, delay=1.1, delays=0/0.1/0.8/0.2, dsn=4.2.0, status=deferred (TRAP)`
const imunifyFixture = `1700000068  192.0.2.7    PL   3  SSHD authentication failed. TRAP    5`
const fpmFixture = `{"pool":"TRAP","process manager":"dynamic","start time":1700000000,"start since":68,"accepted conn":23,"listen queue":3,"max listen queue":5,"listen queue len":128,"idle processes":0,"active processes":8,"total processes":8,"max active processes":8,"max children reached":12,"slow requests":2}`
const wafFixture = `{"transaction":{"server_id":"TRAP","unique_id":"A1","producer":{"connector":"ModSecurity-nginx v1.0.3","secrules_engine":"DetectionOnly"},"messages":[{"details":{"ruleId":"10001","ver":"OWASP_CRS/4.0.0"}}]}}`
const nginxFixture = `{"request_id":"0123456789abcdef0123456789abcdef","status":"503","msec":"1700000068.015"}`

func TestHostingFormats(t *testing.T) {
	for _, test := range []struct {
		id, line, result string
		count            int
		alert            bool
	}{
		{"postfix", mailFixture, "deferred", 1, false},
		{"postfix", strings.NewReplacer("deferred", "sent", "4.2.0", "2.0.0").Replace(mailFixture), "sent", 1, false},
		{"postfix", strings.NewReplacer("deferred", "bounced", "4.2.0", "5.1.1").Replace(mailFixture), "bounced", 1, false},
		{"imunify360", imunifyFixture, "detected-level-5", 3, true},
		{"php-fpm", fpmFixture, "queue-no-idle", 3, false},
		{"php-fpm", strings.Replace(fpmFixture, `"listen queue":3`, `"listen queue":0`, 1), "queue", 0, false},
		{"nginx", nginxFixture, "http-5xx", 1, false},
		{"modsecurity", wafFixture, "observe-nginx-crs-10001", 1, false},
		{"modsecurity", strings.Replace(wafFixture, "DetectionOnly", "Enabled", 1), "detected-nginx-crs-10001", 1, true},
	} {
		t.Run(test.id, func(t *testing.T) {
			found, err := ParseExport(test.id, []byte(test.line))
			if err != nil || found.Result != test.result || found.Count != test.count || found.Alert != test.alert {
				t.Fatal("classification")
			}
			again, err := ParseExport(test.id, []byte(test.line))
			if err != nil || found != again {
				t.Fatal("unstable")
			}
			b, _ := json.Marshal(found)
			for _, token := range []string{"TRAP", "@", "example.org", "192.0.2.", "0123456789abcdef", "A1B2C3D4", "SSHD authentication"} {
				if strings.Contains(string(b)+found.Detail(), token) {
					t.Fatal("raw data")
				}
			}
		})
	}
}

func TestHostingConflicts(t *testing.T) {
	f, err := ParseExport("modsecurity", []byte(strings.Replace(wafFixture, "DetectionOnly", "Enabled", 1)))
	twin, e := ParseExport("imunify360", []byte(`{"v":1,"id":"A1","scope":"TRAP","result":"detected","count":1}`))
	if err != nil || e != nil || f.Key != twin.Key || !f.Alert || !twin.Alert {
		t.Fatal("same trusted transaction")
	}
	independent, e := ParseExport("imunify360", []byte(imunifyFixture))
	if e != nil || independent.Key == f.Key {
		t.Fatal("unrelated sources")
	}
	other, e := ParseExport("modsecurity", []byte(strings.Replace(wafFixture, "TRAP", "other", 1)))
	if e != nil || other.Key == f.Key {
		t.Fatal("different server")
	}
}

func TestHostingInvalid(t *testing.T) {
	for id, rows := range map[string][]string{
		"postfix":     {strings.Replace(mailFixture, "4.2.0", "2.2.0", 1), mailFixture + "\n" + mailFixture, strings.Replace(mailFixture, "smtp", "command", 1), strings.Replace(mailFixture, "status=", "", 1)},
		"imunify360":  {strings.Replace(imunifyFixture, "192.0.2.7", "999.999.999.999", 1), imunifyFixture + " invalid"},
		"nginx":       {strings.Replace(nginxFixture, "503", "000", 1), strings.Replace(nginxFixture, "{", `{"uri":"TRAP",`, 1)},
		"php-fpm":     {strings.Replace(fpmFixture, "{", `{"processes":[],`, 1), strings.Replace(fpmFixture, `"listen queue":3,`, "", 1), strings.Replace(fpmFixture, `"idle processes":0`, `"idle processes":-1`, 1)},
		"modsecurity": {strings.Replace(wafFixture, "DetectionOnly", "bad", 1), strings.Replace(wafFixture, `"transaction":{`, `"transaction":{"request":{"uri":"TRAP"},`, 1), strings.Replace(wafFixture, "10001", "abc", 1), strings.Replace(wafFixture, "{", `{"v":1,"id":"a","scope":"b","result":"blocked","count":1,`, 1)},
	} {
		for _, row := range rows {
			f, err := ParseExport(id, []byte(row))
			if err == nil || f != (Finding{}) || strings.Contains(err.Error(), "TRAP") {
				t.Fatal(id, "invalid input accepted")
			}
		}
	}
}

func FuzzHosting(f *testing.F) {
	for _, s := range []string{mailFixture, imunifyFixture, fpmFixture, nginxFixture, wafFixture} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, id := range []string{"postfix", "imunify360", "php-fpm", "nginx", "modsecurity"} {
			result, err := ParseExport(id, []byte(s))
			if err == nil && (len(result.Detail()) > 256 || strings.ContainsAny(result.Detail(), "\r\n\x00")) {
				t.Fatal("unsafe detail")
			}
		}
	})
}
