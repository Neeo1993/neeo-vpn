// Package tvpair transfers one subscription or local server to a nearby TV. The invitation
// is shown locally. It contains a fresh TLS trust anchor and a bearer secret.
package tvpair

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

const maxURL = 8192
const prefix = "neeo-tv:1:"

var ErrTransfer = errors.New("transfer unavailable")

type Receiver struct {
	Code      string
	mu        sync.Mutex
	url       string
	secret    string
	ln        net.Listener
	server    *http.Server
	received  chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func Host(raw string) string {
	if len(raw) > maxURL || !utf8.ValidString(raw) || strings.ContainsAny(raw, "\r\n\t ") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil {
		return ""
	}
	return u.Host
}

// Describe returns only a subscription host or a protocol label. Never
// expose an imported server's userinfo, fragment, query or parser errors.
func Describe(raw string) (label string, manual bool) {
	if host := Host(raw); host != "" {
		return host, false
	}
	if len(raw) == 0 || len(raw) > maxURL || !utf8.ValidString(raw) ||
		strings.ContainsAny(raw, "\r\n\t\x00") || strings.TrimSpace(raw) != raw {
		return "", false
	}
	n, err := subparser.ParseNodeURI(raw)
	if err != nil || n.Server == "" || n.Port == 0 {
		return "", false
	}
	if n.Protocol == subparser.ProtocolNaive {
		return "NaiveProxy", true
	}
	return strings.ToUpper(string(n.Protocol)), true
}

func (r *Receiver) Received() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.url
}

func (r *Receiver) WaitReceived() <-chan struct{} { return r.received }
func (r *Receiver) Done() <-chan struct{}         { return r.done }

// CloseListener stops accepting new LAN connections while allowing any
// in-flight response to finish and keeping Received() readable.
func (r *Receiver) CloseListener() {
	if r.ln != nil {
		_ = r.ln.Close()
	}
}

func (r *Receiver) Close() {
	r.closeOnce.Do(func() {
		r.CloseListener()
		r.server.Close()
		close(r.done)
	})
}

func Listen(ip string) (*Receiver, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() || !addr.IsPrivate() {
		return nil, ErrTransfer
	}
	return listen(addr)
}

func listen(addr netip.Addr) (*Receiver, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	// A TV clock can be inaccurate. The receiver lifetime is enforced separately.
	cert := &x509.Certificate{NotBefore: time.Unix(0, 0), NotAfter: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC), IPAddresses: []net.IP{addr.AsSlice()}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort(addr.String(), "0"))
	if err != nil {
		return nil, err
	}
	r := &Receiver{secret: rand.Text(), received: make(chan struct{}), done: make(chan struct{})}
	r.Code = prefix + ln.Addr().String() + ":" + r.secret + ":" + base64.RawURLEncoding.EncodeToString(der)
	r.server = &http.Server{Handler: http.HandlerFunc(r.receive), ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second,
		MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0)}
	r.server.SetKeepAlivesEnabled(false)
	secure := tls.NewListener(ln, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	r.ln = secure
	go r.server.Serve(secure)
	return r, nil
}

func (r *Receiver) receive(w http.ResponseWriter, req *http.Request) {
	if req.Method != "POST" || req.RequestURI != "/subscription" || req.ContentLength < 1 || req.ContentLength > maxURL ||
		subtle.ConstantTimeCompare([]byte(req.Header.Get("Authorization")), []byte("Bearer "+r.secret)) != 1 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	b, err := io.ReadAll(io.LimitReader(req.Body, maxURL+1))
	label, _ := Describe(string(b))
	if err != nil || label == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.url != "" {
		w.WriteHeader(http.StatusConflict)
		return
	}
	r.url = string(b)
	close(r.received)
	w.WriteHeader(http.StatusNoContent)
}

func Send(ctx context.Context, code, raw string) error {
	return send(ctx, code, raw, false)
}

func send(ctx context.Context, code, raw string, localTest bool) error {
	label, _ := Describe(raw)
	if !strings.HasPrefix(code, prefix) || len(code) > 1024 || label == "" {
		return ErrTransfer
	}
	fields := strings.Split(code[len(prefix):], ":")
	if len(fields) != 4 || len(fields[2]) != 26 {
		return ErrTransfer
	}
	addr, err := netip.ParseAddrPort(fields[0] + ":" + fields[1])
	if err != nil || !addr.Addr().Is4() || !(addr.Addr().IsPrivate() || localTest && addr.Addr().IsLoopback()) || addr.Port() == 0 {
		return ErrTransfer
	}
	der, err := base64.RawURLEncoding.DecodeString(fields[3])
	if err != nil {
		return ErrTransfer
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || cert.IsCA || cert.VerifyHostname(addr.Addr().String()) != nil {
		return ErrTransfer
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+addr.String()+"/subscription", strings.NewReader(raw))
	if err != nil {
		return ErrTransfer
	}
	req.Header.Set("Authorization", "Bearer "+fields[2])
	resp, err := client.Do(req)
	if err != nil {
		return ErrTransfer
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return ErrTransfer
	}
	return nil
}
