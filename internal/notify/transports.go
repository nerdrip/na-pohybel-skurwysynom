package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/syslog"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func Syslog(m Message) error {
	w, err := syslog.New(syslog.LOG_AUTHPRIV|syslog.LOG_WARNING, "nps")
	if err != nil {
		return err
	}
	defer w.Close()
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return w.Warning(string(b))
}

type Route struct {
	Target                   string
	Pin                      string
	KeyID                    string
	Secret                   []byte
	From, To, User, Password string
}

var deny = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("::/96"), netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2001::/32"),
}

func allowed(ip netip.Addr, pin string) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return false
	}
	if pin != "" {
		p, err := netip.ParseAddr(pin)
		return err == nil && ip == p.Unmap() && (ip.IsGlobalUnicast() || ip.IsLoopback())
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, net := range deny {
		if net.Contains(ip) {
			return false
		}
	}
	return true
}
func (r Route) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, Failure{Permanent: true}
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, Failure{}
	}
	for _, ip := range ips {
		if !allowed(ip, r.Pin) {
			return nil, Failure{Permanent: true}
		}
	}
	ip := ips[0].Unmap()
	c, err := new(net.Dialer).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
	if err != nil {
		return nil, Failure{}
	}
	if c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap() != ip {
		c.Close()
		return nil, Failure{Permanent: true}
	}
	return c, nil
}
func (r Route) Webhook(m Message) error {
	tr := &http.Transport{DialContext: r.Dial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 65536}
	return r.post(m, tr, time.Now().UTC())
}

var headerID = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,128}$`)

func (r Route) post(m Message, tr http.RoundTripper, now time.Time) error {
	u, err := url.Parse(r.Target)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(r.Secret) < 32 || !headerID.MatchString(r.KeyID) || !headerID.MatchString(m.Delivery) {
		return Failure{Permanent: true}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return Failure{Permanent: true}
	}
	req, err := http.NewRequest("POST", u.String(), bytes.NewReader(b))
	if err != nil {
		return Failure{Permanent: true}
	}
	ts := strconv.FormatInt(now.Unix(), 10)
	mac := hmac.New(sha256.New, r.Secret)
	fmt.Fprintf(mac, "%s.%s.", ts, m.Delivery)
	mac.Write(b)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", m.Delivery)
	req.Header.Set("X-NPS-Timestamp", ts)
	req.Header.Set("X-NPS-Key-Id", r.KeyID)
	req.Header.Set("X-NPS-Signature", "v1="+hex.EncodeToString(mac.Sum(nil)))
	client := http.Client{Timeout: 10 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return Failure{}
	}
	defer res.Body.Close()
	n, err := io.Copy(io.Discard, io.LimitReader(res.Body, 65537))
	if err != nil || n > 65536 {
		return Failure{}
	}
	code := res.StatusCode
	if code >= 200 && code < 300 {
		return nil
	}
	after, _ := strconv.ParseInt(res.Header.Get("Retry-After"), 10, 32)
	if t, e := http.ParseTime(res.Header.Get("Retry-After")); e == nil {
		after = t.Unix() - now.Unix()
	}
	return Failure{Permanent: code < 500 && code != 408 && code != 429, After: max(0, after)}
}
func mailbox(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s && !strings.ContainsAny(s, "\r\n")
}
func (r Route) SMTP(m Message) error {
	return r.smtpTLS(m, nil, nil)
}

// Trust roots and time are injectable only in package tests. SMTP always
// verifies the configured server identity against the system trust store.
func (r Route) smtpTLS(m Message, roots *x509.CertPool, now func() time.Time) error {
	host, _, err := net.SplitHostPort(r.Target)
	if err != nil || host == "" || !mailbox(r.From) || !mailbox(r.To) ||
		!headerID.MatchString(m.Delivery) || !headerID.MatchString(m.Severity) || !headerID.MatchString(m.Rule) {
		return Failure{Permanent: true}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	raw, err := r.Dial(ctx, "tcp", r.Target)
	if err != nil {
		return err
	}
	defer raw.Close()
	deadline, _ := ctx.Deadline()
	raw.SetDeadline(deadline)
	secure := tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: roots, Time: now})
	if err = secure.HandshakeContext(ctx); err != nil {
		return Failure{}
	}
	client, err := smtp.NewClient(secure, host)
	if err == nil {
		err = r.mail(client, m, host)
	}
	if err != nil {
		var status *textproto.Error
		return Failure{Permanent: errors.As(err, &status) && status.Code >= 500}
	}
	return nil
}
func (r Route) mail(c *smtp.Client, m Message, host string) error {
	defer c.Close()
	if err := c.Hello("nps.invalid"); err != nil {
		return err
	}
	if r.User != "" {
		if err := c.Auth(smtp.PlainAuth("", r.User, r.Password, host)); err != nil {
			return err
		}
	}
	if err := c.Mail(r.From); err != nil {
		return err
	}
	if err := c.Rcpt(r.To); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nDate: %s\r\nMessage-ID: <%s@nps.invalid>\r\nSubject: NPS %s %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s UTC %s / %s / %s / %s\r\n%s\r\n%s\r\n%s\r\n", r.From, r.To, m.At.Format(time.RFC1123Z), m.Delivery, m.Severity, m.Rule, m.At.UTC().Format(time.DateTime), m.Host, m.Source, m.Incident, m.Reason, m.Observed, m.Limitation, m.Check)
	if err != nil {
		return err
	}
	if err = w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
