package antidpi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"maps"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"
)

// A Session is scoped to one running proxy (or one subscription refresh).
// "direct" always means the same VPN server with ordinary TLS, never a
// change to the routing policy or a direct connection to an application site.
type Session struct {
	c          *Controller
	id         string
	vpn        bool
	fallback   chan struct{}
	mu         sync.Mutex
	network    string
	generation uint64
	state      TransportStatus
}

type TransportStatus struct {
	Mode        string `json:"mode"`
	Confirmed   bool   `json:"confirmed"`
	Attempts    [3]int `json:"attempts"`
	Failures    [3]int `json:"failures"`
	LastFailure string `json:"last_failure,omitempty"`
}

func (c *Controller) Automatic(vpn bool, id string) *Session {
	if c == nil {
		return nil
	}
	s := &Session{c: c, id: id, vpn: vpn, fallback: make(chan struct{}, 1)}
	if !s.policy().enabled {
		return nil
	}
	return s
}

type policy struct {
	network    string
	generation uint64
	preferred  string
	pinned     string
	enabled    bool
}

func (s *Session) policy() policy {
	c := s.c
	c.mu.Lock()
	defer c.mu.Unlock()
	cfg := c.data.Config
	pin := cfg.Sources[s.id]
	if s.vpn {
		pin = cfg.VPN[s.id]
	}
	active := !c.closed && c.state.Error != "corrupt" && cfg.Assist
	pinned := ""
	if active && !cfg.Managed && pin != "" {
		pinned = pin
	}
	return policy{c.net, c.state.Generation, c.data.Networks[c.net]["verified:"+s.id].Choice, pinned,
		active && cfg.Auto && (cfg.Managed || pin == "")}
}

func (s *Session) Status() TransportStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.state
	if state.Mode == "" {
		state.Mode = "direct"
	}
	return state
}

func (s *Session) current(p policy) TransportStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.network != p.network || s.generation != p.generation || s.state.Mode == "" {
		mode := "direct"
		if !p.enabled && p.pinned != "" {
			mode = p.pinned
		}
		s.state = TransportStatus{Mode: mode}
		s.network = p.network
		s.generation = p.generation
	}
	return s.state
}

func modeIndex(mode string) int {
	switch mode {
	case "record":
		return 1
	case "packet":
		return 2
	}
	return 0
}

// Report categories only. Never copy a backend error into a diagnostic.
func FailureCategory(err error) string {
	if err == nil {
		return ""
	}
	var cert *tls.CertificateVerificationError
	var invalid x509.CertificateInvalidError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var dns *net.DNSError
	var ne net.Error
	msg := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.As(err, &cert) || errors.As(err, &invalid) || errors.As(err, &unknown) || errors.As(err, &hostname) || strings.Contains(msg, "certificate") || strings.Contains(msg, "x509:"):
		return "certificate"
	case errors.As(err, &dns):
		return "dns"
	case strings.Contains(msg, "unauthorized") || strings.Contains(msg, "authentication") || strings.Contains(msg, "forbidden") || strings.Contains(msg, "invalid") || strings.Contains(msg, "rejected"):
		return "rejected"
	// Winsock codes differ from Go's synthetic POSIX errno constants.
	// Numeric classification also works on localized Windows installations.
	case errors.Is(err, syscall.Errno(10060)) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() || strings.Contains(msg, "handshake timeout"):
		return "timeout"
	case errors.Is(err, syscall.Errno(10053)) || errors.Is(err, syscall.Errno(10054)) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE) || strings.Contains(msg, "connection reset") || strings.Contains(msg, "forcibly closed"):
		return "reset"
	default:
		return "other"
	}
}

// Try only retries establishment. The caller must stop retrying once any
// application data could have been sent. A returned connection is NOT success
// evidence: some protocols defer authentication until their first write.
func (s *Session) Try(ctx context.Context, dial func(string) error) (func(), error) {
	p := s.policy()
	first := s.current(p).Mode
	if !p.enabled {
		first = "direct"
		if p.pinned != "" {
			first = p.pinned
		}
	}
	order := []string{first}
	if first != "direct" {
		order = append(order, "direct")
	}
	if p.preferred == "packet" && first == "direct" {
		order = append(order, "packet", "record")
	} else {
		for _, v := range []string{"record", "packet"} {
			if v != first {
				order = append(order, v)
			}
		}
	}
	var last error
	for i, v := range order {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if i == 1 {
			// Coalesce bursts of failed dials. A parallel successful connection
			// can establish the choice before this caller tries another strategy.
			select {
			case s.fallback <- struct{}{}:
				defer func() { <-s.fallback }()
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			current := s.Status()
			if first == "direct" && current.Confirmed && current.Mode != first && current.Mode != v {
				for j := i + 1; j < len(order); j++ {
					if order[j] == current.Mode {
						order[j], order[i] = v, current.Mode
						v = current.Mode
						break
					}
				}
			}
		}
		if i > 0 {
			now := s.policy()
			if !now.enabled || p.generation != now.generation || p.network != now.network {
				return nil, last
			}
		}
		s.mu.Lock()
		s.state.Attempts[modeIndex(v)]++
		s.mu.Unlock()
		last = dial(v)
		if last == nil {
			return func() { s.confirm(p, v) }, nil
		}
		reason := FailureCategory(last)
		s.mu.Lock()
		s.state.Failures[modeIndex(v)]++
		s.state.LastFailure = reason
		if (reason == "reset" || reason == "timeout") && s.state.Mode == v && s.generation == p.generation && s.network == p.network {
			s.state.Mode = "direct"
			s.state.Confirmed = false
		}
		s.mu.Unlock()
		if !p.enabled || reason != "reset" && reason != "timeout" {
			break
		}
	}
	return nil, last
}

func (s *Session) confirm(p policy, v string) {
	// Make the normal data path cheap after the first successful read.
	s.mu.Lock()
	if s.generation != p.generation || s.network != p.network || s.state.Confirmed && s.state.Mode == v {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	if !p.enabled || p.network != "" && s.c.network() != p.network {
		return
	}
	c := s.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.net != p.network || c.state.Generation != p.generation {
		return
	}
	s.mu.Lock()
	if s.generation != p.generation || s.network != p.network || s.state.Confirmed && s.state.Mode == "direct" && v != "direct" {
		s.mu.Unlock()
		return
	}
	s.state.Mode = v
	s.state.Confirmed = true
	s.mu.Unlock()
	c.state.Version++
	if c.net == "" {
		return
	}
	key := "verified:" + s.id
	old := c.data.Networks[c.net]
	if old[key].Choice == v {
		return
	}
	networks, next := c.copyNetwork(c.net)
	next[key] = Result{Choice: v, At: time.Now()}
	// Bound historical node/source IDs even under frequently changing subscriptions.
	if len(next) > 288 {
		var oldest string
		for id, r := range next {
			if strings.HasPrefix(id, "verified:") && id != key && (oldest == "" || r.At.Before(next[oldest].At)) {
				oldest = id
			}
		}
		if oldest != "" {
			delete(next, oldest)
		}
	}
	data := stored{c.data.Config, networks}
	if c.persist(data) != nil {
		c.state.Error = "write"
		return
	}
	c.data = data
}

func (c *Controller) copyNetwork(key string) (map[string]map[string]Result, map[string]Result) {
	networks := maps.Clone(c.data.Networks)
	if _, ok := networks[key]; !ok && len(networks) >= 8 {
		var oldestKey string
		var oldestTime time.Time
		for k, rs := range networks {
			var latest time.Time
			for _, r := range rs {
				if r.At.After(latest) {
					latest = r.At
				}
			}
			if oldestKey == "" || latest.Before(oldestTime) {
				oldestKey = k
				oldestTime = latest
			}
		}
		if oldestKey != "" {
			delete(networks, oldestKey)
		}
	}
	next := maps.Clone(networks[key])
	if next == nil {
		next = map[string]Result{}
	}
	networks[key] = next
	return networks, next
}
