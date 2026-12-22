package antidpi

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"time"
)

// Android uses the application's own VpnService. Its sockets are excluded
// from the local TUN, so probes apply exactly one candidate per connection.
type mobilePlatform struct {
	features DeviceFeatures
	tcp      []string
	presets  []byePreset
	key      atomic.Pointer[string]
	wake     chan struct{}
	check    func(context.Context, string, string, bool) Probe
}

func NewMobile(ctx context.Context, dir string) *Controller {
	p := &mobilePlatform{wake: make(chan struct{}, 1), check: probeMobileWeb}
	p.configure(checkDevice())
	return open(ctx, dir, p)
}

func (p *mobilePlatform) network() string {
	if k := p.key.Load(); k != nil {
		return *k
	}
	return ""
}

func (c *Controller) MobileNetwork(link string) {
	if c == nil {
		return
	}
	p, ok := c.platform.(*mobilePlatform)
	if !ok {
		return
	}
	key := ""
	if link != "" {
		key = fmt.Sprintf("%x", sha256.Sum256([]byte(link)))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || key == p.network() {
		return
	}
	p.key.Store(&key)
	if c.videoSession != nil {
		c.videoSession.clear()
	}
	c.rotateTelegram("network_changed")
	c.cancelTest()
	c.net = key
	c.event("network_changed", "", "", 0, 0)
	c.state.Revision++
	c.state.Generation++
	c.state.Version++
	if c.state.Error == "network" {
		c.state.Error = ""
	}
	// Wait for address and DNS events from the same handover to settle.
	c.next = time.Now().Add(2 * time.Second)
	c.rescheduleMobile()
}

func (c *Controller) rescheduleMobile() {
	if p, ok := c.platform.(*mobilePlatform); ok {
		select {
		case p.wake <- struct{}{}:
		default:
		}
	}
}

// Android provides network callbacks. Do not poll interfaces or wake up
// repeatedly while the local engine is off.
func (c *Controller) watchMobile(ctx context.Context, p *mobilePlatform) {
	for {
		c.mu.Lock()
		var tick <-chan time.Time
		if !c.closed && c.state.Running && c.data.Config.Auto && c.net != "" {
			if time.Now().Before(c.next) {
				tick = time.After(time.Until(c.next))
			} else if c.cancel == nil {
				c.startTest("", false)
				c.next = time.Now().Add(time.Hour)
				tick = time.After(time.Hour)
			} else {
				tick = time.After(time.Minute)
			}
		}
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-p.wake:
		case <-tick:
		}
	}
}

func (*mobilePlatform) launch([]string) (process, error) { return nil, errors.New("unsupported") }
func (*mobilePlatform) video(context.Context, int) Probe { return Probe{Failure: "unsupported"} }

func (c *Controller) catalog(quic bool) []string {
	if !c.mobile {
		return catalog(quic)
	}
	if quic {
		return mobileQUIC
	}
	return c.platform.(*mobilePlatform).tcp
}

func (c *Controller) initial(id string) string {
	if c.mobile && !isQUIC(id) {
		return "record"
	}
	return defaultStrategy(id)
}

// LocalStrategy and LocalQUIC are consulted for new flows. Existing streams
// keep their original connection when a measurement or a user edit lands.
func (c *Controller) LocalStrategy(host string) string { return c.localMode(host, false) }
func (c *Controller) LocalQUIC(host string) string     { return c.localMode(host, true) }
func (c *Controller) localMode(host string, quic bool) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.mobile || !c.state.Running || host == "" {
		return "direct"
	}
	for _, s := range c.data.Config.Services {
		if !s.Enabled {
			continue
		}
		for _, r := range s.Resources {
			if host != r.Host && !(r.Suffix && strings.HasSuffix(host, "."+r.Host)) {
				continue
			}
			s = transportService(s, quic)
			if !c.data.Config.Managed && s.Strategy != "" && c.available(s.Strategy) {
				return s.Strategy
			}
			if c.net != "" && c.net == c.network() {
				if v := c.data.Networks[c.net][s.ID].Choice; v != "" {
					return v
				}
			}
			return c.initial(s.ID)
		}
	}
	return "direct"
}

func (p *mobilePlatform) probe(parent context.Context, index int, host string, quic bool) Probe {
	modes := p.tcp
	if quic {
		modes = mobileQUIC
	}
	if index < 0 || index >= len(modes) {
		return Probe{Failure: "unsupported"}
	}
	h, err := Domain(host)
	if err != nil {
		return Probe{Failure: "request"}
	}
	return p.check(parent, h, modes[index], quic)
}

func probeMobileWeb(parent context.Context, h, mode string, quic bool) Probe {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	start := time.Now()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
	if err != nil {
		return Probe{Failure: "dns"}
	}
	return probeAddresses(ctx, start, ips, func(attempt context.Context, address string) Probe {
		if quic {
			return mobileHTTP3(attempt, h, address, mode, nil)
		}
		return mobileRequest(attempt, h, address, mode)
	})
}

func mobileRequest(ctx context.Context, host, address, mode string) Probe {
	var stage atomic.Int32
	var dialError atomic.Pointer[string]
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		TLSHandshakeStart: func() { stage.Store(1) },
		GotConn:           func(httptrace.GotConnInfo) { stage.Store(2) },
	})
	tr := &http.Transport{DisableKeepAlives: true, ForceAttemptHTTP2: true, MaxResponseHeaderBytes: 32768,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
			if err != nil {
				reason := dialFailure(err)
				dialError.Store(&reason)
				return nil, err
			}
			return mobileSplit(ctx, wrap(ctx, conn, mode), mode, true), nil
		}}
	defer tr.CloseIdleConnections()
	result := ProbeResponse(ctx, host, tr, false, &stage)
	if reason := dialError.Load(); reason != nil && result.Stage == "tcp" {
		result.Failure = *reason
	}
	return result
}
