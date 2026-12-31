package update

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

type policyFile struct {
	V         int    `json:"v"`
	Mode      string `json:"mode"`
	Component string `json:"component"`
	Host      string `json:"host"`
	IP        string `json:"ip"`
	WindowUTC []int  `json:"window_utc"`
	// Plesk does not expose a documented catalog ownership API. A tested
	// private installation must be explicitly confirmed by its operator.
	PrivateOnly bool   `json:"private_only"`
	TestedOn    string `json:"tested_on"`
	Initial     Build  `json:"initial"`
}

var (
	errPolicy    = errors.New("update policy or ownership not confirmed")
	errTransport = errors.New("update source unavailable or rejected")
	hostPattern  = regexp.MustCompile("^[a-z0-9][a-z0-9.-]{0,249}[a-z0-9]$")
)

func (p policyFile) validate(part string) error {
	if p.V != 1 || p.Component != part || names[part] == "" {
		return errPolicy
	}
	switch p.Mode {
	case "manual":
		return nil
	case "catalog":
		if part != "plesk" || p.PrivateOnly {
			return errPolicy
		}
		return nil
	case "private":
		if part == "plesk" && (!p.PrivateOnly || !versionPattern.MatchString(p.TestedOn) || !p.Initial.valid()) {
			return errPolicy
		}
		if len(p.WindowUTC) == 0 || len(p.WindowUTC) > 24 {
			return errPolicy
		}
		for _, h := range p.WindowUTC {
			if h < 0 || h > 23 {
				return errPolicy
			}
		}
		if !hostPattern.MatchString(p.Host) || !strings.Contains(p.Host, ".") || strings.Contains(p.Host, "..") || net.ParseIP(p.Host) != nil {
			return errPolicy
		}
		if _, err := publicPin(p.IP); err != nil {
			return err
		}
		return nil
	}
	return errPolicy
}

func publicPin(ip string) (netip.Addr, error) {
	a, err := netip.ParseAddr(ip)
	a = a.Unmap()
	if err != nil || !a.IsGlobalUnicast() || a.IsPrivate() || a.Zone() != "" {
		return a, errTransport
	}
	for _, prefix := range []string{"0.0.0.0/8", "100.64.0.0/10", "198.18.0.0/15", "192.0.0.0/24", "240.0.0.0/4", "64:ff9b::/96", "2002::/16", "2001::/32"} {
		if netip.MustParsePrefix(prefix).Contains(a) {
			return a, errTransport
		}
	}
	return a, nil
}

func (p policyFile) origin() string { return "https://" + p.Host + "/nps/" + p.Component + "/stable" }

// Resolve exactly one administrator-selected DNS name, then connect to
// its configured IP literal only. TLS still authenticates the DNS name.
func (p policyFile) remote(ctx context.Context) getFile {
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != p.Host+":443" {
			return nil, errTransport
		}
		pin, err := publicPin(p.IP)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", p.Host+".")
		if err != nil {
			return nil, errTransport
		}
		for _, ip := range ips {
			if ip.Unmap() == pin {
				d := net.Dialer{Timeout: 5 * time.Second}
				return d.DialContext(ctx, network, net.JoinHostPort(pin.String(), "443"))
			}
		}
		return nil, errTransport
	}
	return p.download(ctx, &http.Transport{DialContext: dial, DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 16384, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}})
}

func (p policyFile) download(ctx context.Context, rt http.RoundTripper) getFile {
	client := http.Client{
		Timeout:       20 * time.Second,
		Transport:     rt,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errTransport },
	}
	return func(path string, limit int64) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, "GET", p.origin()+"/"+path, nil)
		if err != nil {
			return nil, errTransport
		}
		req.Header.Set("User-Agent", "NPS-update/1")
		res, err := client.Do(req)
		if err != nil {
			return nil, errTransport
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return nil, &metadata.ErrDownloadHTTP{StatusCode: res.StatusCode}
		}
		if res.ContentLength > limit || res.Header.Get("Content-Encoding") != "" {
			return nil, errTransport
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
		if err != nil || int64(len(b)) > limit {
			return nil, errTransport
		}
		return b, nil
	}
}

func expiryWarning(v verified, now time.Time) string {
	if v.expires.Sub(now) <= 24*time.Hour {
		return fmt.Sprintf(" (recheck metadata by %s)", v.expires.UTC().Format(time.RFC3339))
	}
	return ""
}
