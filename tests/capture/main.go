// Synthetic syslog sink, only in a disposable test container.
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

func main() {
	if _, err := os.Stat("/.dockerenv"); err != nil {
		panic("container required")
	}
	c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: "/dev/log", Net: "unixgram"})
	if err != nil {
		panic(err)
	}
	defer c.Close()
	if err = os.Chmod("/dev/log", 0666); err != nil {
		panic(err)
	}
	c.SetReadDeadline(time.Now().Add(45 * time.Second))
	var id string
	for _, want := range []string{"AUTH-01", "CORR-01"} {
		for {
			var b [32768]byte
			n, _, err := c.ReadFromUnix(b[:])
			if err != nil {
				panic(err)
			}
			s := string(b[:n])
			offset := strings.IndexByte(s, '{')
			if offset < 0 {
				continue
			}
			var row struct {
				Rule string
				ID   string `json:"incident_id"`
			}
			if json.Unmarshal([]byte(s[offset:]), &row) != nil || strings.Contains(s, "192.0.2.9") {
				panic("invalid delivery")
			}
			if row.Rule != want {
				continue
			}
			if row.ID == "" || id != "" && id != row.ID {
				panic("incident identity")
			}
			id = row.ID
			fmt.Println("accepted", want)
			break
		}
	}
}
