package antidpi

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

// Keep the operator-supplied list intact (including the nested /24).
// These are passive destination selectors, never HTTP probe endpoints.
var telegramNetworks = []netip.Prefix{
	netip.MustParsePrefix("91.105.192.0/23"),
	netip.MustParsePrefix("91.108.4.0/22"),
	netip.MustParsePrefix("91.108.8.0/22"),
	netip.MustParsePrefix("91.108.12.0/22"),
	netip.MustParsePrefix("91.108.16.0/22"),
	netip.MustParsePrefix("91.108.20.0/22"),
	netip.MustParsePrefix("91.108.56.0/22"),
	netip.MustParsePrefix("95.161.64.0/20"),
	netip.MustParsePrefix("149.154.160.0/20"),
	netip.MustParsePrefix("149.154.167.0/24"),
	netip.MustParsePrefix("185.76.151.0/24"),
	netip.MustParsePrefix("2001:b28:f23d::/48"),
	netip.MustParsePrefix("2001:b28:f23f::/48"),
	netip.MustParsePrefix("2001:67c:4e8::/48"),
	netip.MustParsePrefix("2001:b28:f23c::/48"),
	netip.MustParsePrefix("2a0a:f280::/32"),
}

var telegramByName = func() map[string]netip.Prefix {
	m := make(map[string]netip.Prefix)
	for _, p := range telegramNetworks {
		m[p.String()] = p
	}
	return m
}()

func withTelegramNetworks(resources []Resource) []Resource {
	for _, p := range telegramNetworks {
		name := p.String()
		if !slices.ContainsFunc(resources, func(r Resource) bool { return r.Host == name }) {
			resources = append(resources, Resource{Host: name})
		}
	}
	return resources
}

// Telegram Web's automated HTTPS choice does not measure native TCP.
// Respect explicit direct pins and manual choices for this network.
func telegramResources(cfg Config, results map[string]Result) []Resource {
	for _, s := range cfg.Services {
		if s.ID != "telegram" || !s.Enabled {
			continue
		}
		r := results[s.ID]
		if !cfg.Managed && (s.Strategy == "direct" || s.Strategy == "" && r.Manual && r.Choice == "direct") {
			return nil
		}
		return s.Resources
	}
	return nil
}

func (c *Controller) TelegramDestination(ip netip.Addr) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	matched, _ := c.telegramRangeLocked(ip)
	return matched
}

func (c *Controller) telegramRangeLocked(ip netip.Addr) (matched, enabled bool) {
	if !c.mobile || !c.state.Running {
		return false, false
	}
	for _, r := range telegramResources(c.data.Config, c.data.Networks[c.net]) {
		if p, ok := telegramByName[r.Host]; ok {
			enabled = true
			if p.Contains(ip.Unmap()) {
				matched = true
				break
			}
		}
	}
	return matched, enabled
}

// Bind counters before asking Android for the owner. Only extra diagnostic
// lookups are sampled. A candidate for the existing rule always gets through.
func (c *Controller) TelegramScope(ip netip.Addr, candidate bool) (bool, TelegramObserver) {
	c.mu.Lock()
	defer c.mu.Unlock()
	matched, enabled := c.telegramRangeLocked(ip)
	if !enabled {
		return false, nil
	}
	if !(matched && candidate) && !c.telegramLimit.Allow() {
		if !c.telegram.Limited {
			c.telegram.Limited = true
			c.state.TelegramVersion++
		}
		return false, nil
	}
	return matched, c.telegramObserverLocked(ip)
}

// Only the first write on an app-owned connection to an enabled prefix.
// The bytes may be opaque MTProto. Never apply TLS rewriting or fake data.
func TelegramTCP(ctx context.Context, c net.Conn, observe TelegramObserver) net.Conn {
	return &telegramConn{Conn: &splitConn{Conn: c, ctx: ctx, mode: "telegram-tcp"}, observe: observe}
}

type telegramConn struct {
	net.Conn
	once    sync.Once
	observe TelegramObserver
}

func (c *telegramConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.once.Do(func() { c.observe(TelegramReceived, nil) })
	}
	return n, err
}

func telegramProfile(args []string, cfg Config, results map[string]Result) []string {
	var ranges []string
	for _, r := range telegramResources(cfg, results) {
		if _, ok := telegramByName[r.Host]; ok {
			ranges = append(ranges, r.Host)
		}
	}
	if len(ranges) == 0 {
		return args
	}
	args[0] += ",80,5222"
	return append(args, "--applist=tgdata:Telegram.exe", "--filter-applist=tgdata", "--filter-tcp=80,443,5222",
		"--ipset-ip="+strings.Join(ranges, ","), "--out-range=-d1", "--payload=all", "--lua-desync=multisplit:pos=1:payload=all", "--new")
}
