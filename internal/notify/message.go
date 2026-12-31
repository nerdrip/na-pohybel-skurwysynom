package notify

import (
	"crypto/rand"
	"encoding/hex"
	"nps/internal/projection"
	"time"
)

func Token() string { var id [16]byte; rand.Read(id[:]); return hex.EncodeToString(id[:]) }

type Message struct {
	FleetSource string    `json:"fleet_source,omitempty"`
	FleetImage  string    `json:"fleet_image,omitempty"`
	V           int       `json:"v"`
	Delivery    string    `json:"delivery_id"`
	Incident    string    `json:"incident_id"`
	Revision    int64     `json:"revision"`
	Reason      string    `json:"reason"`
	At          time.Time `json:"at"`
	Host        string    `json:"host"`
	Severity    string    `json:"severity"`
	Rule        string    `json:"rule"`
	Observed    string    `json:"observed"`
	Limitation  string    `json:"limitation"`
	Check       string    `json:"next_check"`
	Evidence    []string  `json:"evidence_ids"`
	Count       int64     `json:"count"`
	Source      string    `json:"source"`
}

var observed = map[string][2]string{
	"AUTH-01":    {"Udane logowanie SSH roota hasłem poza polityką.", "Root SSH password login outside policy."},
	"AUTH-02":    {"Regularne logowania.", "Periodic successful logins."},
	"FIM-01":     {"Zmiana chronionego pliku.", "Protected file changed."},
	"PERSIST-01": {"Zmiana autostartu lub klucza.", "Persistence or key changed."},
	"CORR-01":    {"Logowanie roota hasłem, zmiana programu i autostartu w ciągu 10 minut.", "Root password login, file and persistence changes within ten minutes."},
	"CORR-02":    {"Zmieniony obraz inicjuje liczne połączenia SSH.", "Changed image initiated multiple SSH connections."},
	"NET-01":     {"Wiele celów TCP/22 dla jednego procesu.", "Multiple TCP/22 destinations for one process."},
	"HEALTH-01":  {"Świeży raport wskazuje wstrzymanie zapisu audytu.", "Fresh report indicates suspended audit logging."},
	"HEALTH-03":  {"Utrata obserwacji.", "Observation gap."},
	"HEALTH-04":  {"Mało miejsca lub wolnych inode.", "Low disk space or inodes."},
}

func Build(c projection.Incident, host, reason, lang string, at int64) Message {
	i := 0
	if lang == "en" {
		i = 1
	}
	o, ok := observed[c.Rule]
	if !ok {
		o = [2]string{"Sygnał z lokalnego źródła.", "Local source signal."}
	}
	m := Message{V: 1, Delivery: Token(), Incident: c.ID, Revision: c.Revision, Reason: reason, At: time.Unix(at, 0).UTC(), Host: host, Severity: c.Severity, Rule: c.Rule, Observed: o[i], Count: c.Count,
		Limitation: [2]string{"Tylko obserwowany zakres. Związek czasowy nie dowodzi sprawstwa.", "Observed scope only. Timing does not establish attribution."}[i],
		Check:      [2]string{"Sprawdź źródła, oś czasu i zatwierdzone prace.", "Review sources, timeline and approved maintenance."}[i]}
	for _, e := range c.Events {
		m.Source = e.Source
		m.Evidence = append(m.Evidence, e.ID)
	}
	return m
}

type Sender func(Message) error
type Failure struct {
	Permanent bool
	After     int64
}

func (Failure) Error() string { return "delivery failed" }
