package source

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"nps/internal/normalize"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var linePattern = regexp.MustCompile(`^(?:([A-Z][a-z]{2}\s+[ 0-9]?[0-9] [0-9:]{8})|([0-9]{4}-[^ ]+)) [^ ]+ (sshd(?:-session|-auth)?)\[([1-9][0-9]*)\]: (.*)$`)
var loginPattern = regexp.MustCompile(`^(Accepted|Failed) (password|publickey|keyboard-interactive(?:/pam)?) for (?:invalid user )?([A-Za-z0-9_.@$-]{1,128}) from ([0-9a-fA-F.:]+) port ([0-9]{1,5})(?: |$)`)
var pamPattern = regexp.MustCompile(`^pam_unix\(sshd:auth\): authentication failure; .*rhost=([0-9a-fA-F.:]+) +user=([A-Za-z0-9_.@$-]{1,128})`)

func SSH(message, pid, boot, host, source string, at int64) (normalize.Event, bool) {
	var e normalize.Event
	if len(message) > 65536 || strings.ContainsAny(message, "\r\n\x00") || at < 0 {
		return e, false
	}
	m := loginPattern.FindStringSubmatch(message)
	if m == nil {
		if pam := pamPattern.FindStringSubmatch(message); pam != nil {
			m = []string{"", "Failed", "pam", pam[2], pam[1], "0"}
		} else {
			return e, false
		}
	}
	port, err := strconv.Atoi(m[5])
	if err != nil || port > 65535 || port == 0 && m[2] != "pam" {
		return e, false
	}
	remote := normalize.Address(m[4])
	if remote == "" {
		return e, false
	}
	e = normalize.Event{At: at, Host: host, Boot: boot, Source: source, Kind: "auth.failure", Account: m[3], Src: remote, Method: strings.TrimSuffix(m[2], "/pam")}
	if m[1] == "Accepted" {
		e.Kind = "auth.success"
	}
	e.ID = normalize.Hash(fmt.Sprintf("%s|%s|%d|%s|%d|%s|%s|%s|%s", host, boot, at, pid, port, e.Kind, remote, e.Account, e.Method))
	e.Detail = "SSH " + e.Method + " source=" + normalize.Hash(host + remote)[:12]
	return e, true
}
func SyslogSSH(line, boot, host string, now time.Time) (normalize.Event, bool) {
	var e normalize.Event
	m := linePattern.FindStringSubmatch(line)
	if m == nil {
		return e, false
	}
	var t time.Time
	var err error
	ambiguous := false
	if m[2] != "" {
		t, err = time.Parse(time.RFC3339Nano, m[2])
	} else {
		normalized := strings.Join(strings.Fields(m[1]), " ")
		t, err = time.ParseInLocation("2006 Jan 2 15:04:05", fmt.Sprint(now.Year(), " ", normalized), now.Location())
		if t.After(now.Add(48 * time.Hour)) {
			t = t.AddDate(-1, 0, 0)
		} else if t.Before(now.AddDate(0, -11, 0)) {
			t = t.AddDate(1, 0, 0)
		}
		// A civil time inside the spring gap has no corresponding instant.
		// A repeated autumn hour cannot be resolved from legacy syslog alone.
		if t.Format("Jan 2 15:04:05") != normalized && t.Format("Jan 02 15:04:05") != normalized {
			return e, false
		}
		_, offset := t.Zone()
		for _, delta := range []time.Duration{-24 * time.Hour, 24 * time.Hour} {
			_, other := t.Add(delta).Zone()
			alternative := t.Add(time.Duration(offset-other) * time.Second)
			if other != offset && alternative.Format("2006 Jan 2 15:04:05") == t.Format("2006 Jan 2 15:04:05") {
				ambiguous = true
			}
		}
	}
	if err != nil || t.After(now.Add(30*time.Second)) {
		return e, false
	}
	e, ok := SSH(m[5], m[4], boot, host, "sshd", t.Unix())
	if ok {
		_, off := t.Zone()
		e.Detail += fmt.Sprintf(" offset=%d", off)
		if m[1] != "" {
			e.Detail += " inferred-year"
		}
		if ambiguous {
			e.Detail += " ambiguous-offset"
		}
	}
	return e, ok
}

type fileCursor struct {
	Dev, Inode uint64
	Offset     int64
	Discard    bool
	Tail       string
}

func anchor(f *os.File, n int64) string {
	if n == 0 {
		return ""
	}
	b := make([]byte, min(n, 128))
	if _, err := f.ReadAt(b, n-int64(len(b))); err != nil {
		return "unstable"
	}
	return normalize.Hash(string(b))
}

// Only completed lines advance the cursor. Bound initial backfill and skip oversized lines.
func (r *Root) tail(path string, c *fileCursor, consume func([]byte) bool) (int64, error) {
	f, err := r.File(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	s := st.Sys().(*syscall.Stat_t)
	var dropped int64
	if c.Inode != 0 && (c.Dev != s.Dev || c.Inode != s.Ino || c.Offset > st.Size() || anchor(f, c.Offset) != c.Tail) {
		dropped++
		c.Offset = 0
		c.Discard = false
	}
	c.Dev = s.Dev
	c.Inode = s.Ino
	if c.Offset == 0 && st.Size() > 2<<20 {
		c.Offset = st.Size() - (2 << 20)
		c.Discard = true
		dropped++
	}
	if _, err = f.Seek(c.Offset, io.SeekStart); err != nil {
		return dropped, err
	}
	rd := bufio.NewReaderSize(io.LimitReader(f, 2<<20), 65536)
	for i := 0; i < 512; i++ {
		b, err := rd.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			if !c.Discard {
				dropped++
			}
			c.Discard = true
			for err == bufio.ErrBufferFull {
				c.Offset += int64(len(b))
				b, err = rd.ReadSlice('\n')
			}
			c.Offset += int64(len(b))
			if err == nil {
				c.Discard = false
			}
			continue
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return dropped, err
		}
		if c.Discard {
			c.Discard = false
			c.Offset += int64(len(b))
			continue
		}
		if !consume(bytes.TrimSuffix(b, []byte("\n"))) {
			dropped++
		}
		c.Offset += int64(len(b))
	}
	c.Tail = anchor(f, c.Offset)
	return dropped, nil
}

type journalLine struct {
	Cursor  string `json:"__CURSOR"`
	Micros  string `json:"__REALTIME_TIMESTAMP"`
	Boot    string `json:"_BOOT_ID"`
	PID     string `json:"_PID"`
	Comm    string `json:"_COMM"`
	Unit    string `json:"_SYSTEMD_UNIT"`
	Message string `json:"MESSAGE"`
}

func journalEvent(j journalLine, host string, now int64) (normalize.Event, bool) {
	ts, err := strconv.ParseInt(j.Micros, 10, 64)
	t := ts / 1000000
	if err != nil || t < 0 || t > now+30 || len(j.Boot) != 32 {
		return normalize.Event{}, false
	}
	switch j.Unit {
	case "sshd.service", "ssh.service":
		if j.Comm == "sshd" || j.Comm == "sshd-session" || j.Comm == "sshd-auth" {
			return SSH(j.Message, j.PID, j.Boot, host, "journald", t)
		}
	case "nps-update@plesk.service", "nps-fetch@plesk.service", "nps-update@rules.service", "nps-fetch@rules.service":
		if strings.Contains(j.Message, "NPS_UPDATE_FAILED component=") {
			return normalize.Event{Host: host, Boot: j.Boot, ID: normalize.Hash(j.Cursor), Source: "updater", At: t, Kind: "adapter.alert", Detail: "update failed"}, true
		}
	}
	return normalize.Event{}, false
}
func journal(cursor, host string, now int64) (string, []normalize.Event, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	args := []string{"--quiet", "--no-pager", "--output=json", "--unit=sshd.service", "--unit=ssh.service", "--unit=nps-update@*.service", "--unit=nps-fetch@*.service"}
	if cursor != "" {
		args = append(args, "--after-cursor="+cursor)
	} else {
		args = append(args, "--lines=512")
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/journalctl", args...)
	cmd.Env = []string{"LANG=C", "SYSTEMD_COLORS=0"}
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return cursor, nil, err
	}
	if err = cmd.Start(); err != nil {
		return cursor, nil, err
	}
	var out []normalize.Event
	sc := bufio.NewScanner(pipe)
	n := 0
	prior := cursor
	for sc.Scan() {
		var j journalLine
		if json.Unmarshal(sc.Bytes(), &j) != nil || len(j.Cursor) > 1024 || j.Cursor == "" {
			cancel()
			cmd.Wait()
			return prior, nil, ErrInvalid
		}
		cursor = j.Cursor
		if e, ok := journalEvent(j, host, now); ok {
			out = append(out, e)
		}
		n++
		if n == 512 {
			cancel()
			cmd.Wait()
			return cursor, out, nil
		}
	}
	if sc.Err() != nil {
		cancel()
		cmd.Wait()
		return prior, nil, ErrInvalid
	}
	if err = cmd.Wait(); err != nil {
		return prior, nil, err
	}
	if n == 0 && prior == "" {
		return prior, nil, ErrInvalid
	}
	return cursor, out, nil
}
