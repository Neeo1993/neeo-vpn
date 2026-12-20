package antidpi

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// A one-shot comparison of real, app-owned connections, never an address
// supplied by a caller. The private candidates live only for this run.
type RouteDial func(context.Context, netip.AddrPort) (net.Conn, error)
type RouteHooks struct {
	// Negative fd reads the active physical network. Otherwise bind this
	// socket to that network and return its opaque identity for comparison.
	Network func(fd int) string
	Protect func(fd int) bool
	direct  RouteDial // tests supply in-memory dialers
	bound   RouteDial
}

type RouteSample struct {
	OK      bool   `json:"ok"`
	MS      int64  `json:"ms"`
	Failure string `json:"failure,omitempty"`
	Errno   int    `json:"errno,omitempty"`
	Protect string `json:"protect,omitempty"`
	Bind    string `json:"bind,omitempty"`
}

type RouteRow struct {
	Target  int          `json:"target"`
	Family  string       `json:"family"`
	App     RouteSample  `json:"app"`
	Direct  RouteSample  `json:"direct"`
	Bound   RouteSample  `json:"bound"`
	Engine  RouteSample  `json:"engine"`
	Off     *RouteSample `json:"off,omitempty"`
	Verdict string       `json:"verdict,omitempty"`
}

type RouteReport struct {
	ID      uint64     `json:"id"`
	At      int64      `json:"at_ms"`
	Network string     `json:"network"`
	Phase   string     `json:"phase"`
	Rows    []RouteRow `json:"rows,omitempty"`
}

type routeTarget struct {
	addr   netip.AddrPort
	engine RouteDial
	app    RouteSample
}
type routeRun struct {
	ctx     context.Context
	cancel  context.CancelFunc
	network string
	hooks   RouteHooks
	found   chan routeTarget
	seen    [2]bool
	targets []netip.AddrPort
}

func (c *Controller) BeginRouteCheck(parent context.Context, h RouteHooks) error {
	if h.Network == nil || h.Protect == nil {
		return errors.New("unsupported")
	}
	network := h.Network(-1)
	kind, key, ok := strings.Cut(network, ":")
	if !ok || key == "" || !slices.Contains([]string{"wifi", "cellular", "ethernet", "other"}, kind) {
		return errors.New("network")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || !c.mobile || !c.state.Running || !c.state.Local || c.net == "" || c.route != nil {
		return errors.New("busy")
	}
	if !slices.ContainsFunc(telegramResources(c.data.Config, c.data.Networks[c.net]), func(r Resource) bool { _, ok := telegramByName[r.Host]; return ok }) {
		return errors.New("routeDisabled")
	}
	ctx, cancel := context.WithTimeout(parent, 4*time.Minute)
	r := &routeRun{ctx: ctx, cancel: cancel, network: network, hooks: h, found: make(chan routeTarget, 2)}
	c.route = r
	c.routeID++
	c.state.Route = &RouteReport{ID: c.routeID, At: time.Now().UnixMilli(), Network: kind, Phase: "waiting"}
	go c.collectRoutes(r)
	return nil
}

// Reports handed to the UI are immutable. Never store a socket, address,
// network handle, package name or a raw error in the public snapshot.
func (c *Controller) setRouteLocked(phase string, rows []RouteRow) {
	next := *c.state.Route
	next.Phase = phase
	if rows != nil {
		next.Rows = rows
	}
	c.state.Route = &next
}

func (c *Controller) endRouteLocked(phase string) {
	if c.route == nil {
		return
	}
	c.route.cancel()
	c.route = nil
	c.setRouteLocked(phase, nil)
}

func (c *Controller) CancelRoute(id uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.route == nil || c.state.Route.ID != id {
		return errors.New("stale")
	}
	c.endRouteLocked("cancelled")
	return nil
}

// Called only for a native Telegram dial after Android owner matching.
// Capture the result of the application's own attempt, including failures.
func (c *Controller) ObserveRoute(addr netip.AddrPort, dial RouteDial) func(error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.route
	if r == nil || c.state.Route.Phase != "waiting" || dial == nil || !PublicProbeIP(addr.Addr()) || addr.Addr().Zone() != "" {
		return nil
	}
	if addr.Port() != 443 && addr.Port() != 80 && addr.Port() != 5222 {
		return nil
	}
	if match, _ := c.telegramRangeLocked(addr.Addr()); !match {
		return nil
	}
	i := 0
	if addr.Addr().Unmap().Is6() {
		i = 1
	}
	if r.seen[i] {
		return nil
	}
	start := time.Now()
	epoch := c.telegramEpoch
	return func(err error) {
		sample := routeSample(start, err)
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.route != r || epoch != c.telegramEpoch || c.state.Route.Phase != "waiting" || r.seen[i] || errors.Is(err, context.Canceled) {
			return
		}
		r.seen[i] = true
		r.found <- routeTarget{addr, dial, sample}
	}
}

func routeSample(start time.Time, err error) RouteSample {
	s := RouteSample{OK: err == nil, MS: max(1, time.Since(start).Milliseconds()), Failure: dialFailure(err)}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		s.Errno = int(errno)
	}
	return s
}

func directRoute(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", a.String())
}

func (r *routeRun) check(a netip.AddrPort, dial RouteDial, bind bool) RouteSample {
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	var protect, binding string
	if bind {
		d := &net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
			var failure error
			err := raw.Control(func(fd uintptr) {
				protect = "failed"
				if !r.hooks.Protect(int(fd)) {
					failure = errors.New("protect")
					return
				}
				protect = "ok"
				binding = "failed"
				if r.hooks.Network(int(fd)) != r.network {
					failure = errors.New("bind")
					return
				}
				binding = "ok"
			})
			if err != nil {
				return err
			}
			return failure
		}}
		dial = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", a.String())
		}
		if r.hooks.bound != nil {
			dial = r.hooks.bound
		}
	}
	if dial == nil {
		dial = directRoute
	}
	start := time.Now()
	conn, err := dial(ctx, a)
	s := routeSample(start, err)
	if conn != nil {
		_ = conn.Close()
	}
	s.Protect, s.Bind = protect, binding
	if protect == "failed" {
		s.Failure = "protect"
	} else if binding == "failed" {
		s.Failure = "bind"
	}
	return s
}

func (c *Controller) collectRoutes(r *routeRun) {
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.route == r && r.ctx.Err() != nil {
			c.endRouteLocked("expired")
		}
	}()
	timer := time.NewTimer(60 * time.Second)
	defer timer.Stop()
	var targets []routeTarget
collect:
	for len(targets) < 2 {
		select {
		case <-r.ctx.Done():
			return
		case target := <-r.found:
			targets = append(targets, target)
			timer.Reset(4 * time.Second)
		case <-timer.C:
			break collect
		}
	}
	c.mu.Lock()
	if c.route != r {
		c.mu.Unlock()
		return
	}
	if len(targets) == 0 {
		c.endRouteLocked("empty")
		c.mu.Unlock()
		return
	}
	c.setRouteLocked("checking", nil)
	c.mu.Unlock()
	if !c.sameRouteNetwork(r) {
		return
	}
	rows := make([]RouteRow, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		row := &rows[i]
		row.Target = i + 1
		row.Family = "IPv4"
		if t.addr.Addr().Unmap().Is6() {
			row.Family = "IPv6"
		}
		row.App = t.app
		wg.Go(func() { row.Direct = r.check(t.addr, r.hooks.direct, false) })
		wg.Go(func() { row.Bound = r.check(t.addr, nil, true) })
		wg.Go(func() { row.Engine = r.check(t.addr, t.engine, false) })
	}
	wg.Wait()
	if !c.sameRouteNetwork(r) {
		return
	}
	c.mu.Lock()
	if c.route != r {
		c.mu.Unlock()
		return
	}
	for _, t := range targets {
		r.targets = append(r.targets, t.addr)
	}
	c.setRouteLocked("ready", rows)
	c.mu.Unlock()
	<-r.ctx.Done()
}

func (c *Controller) sameRouteNetwork(r *routeRun) bool {
	if r.ctx.Err() != nil {
		return false
	}
	same := r.hooks.Network(-1) == r.network
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.route != r {
		return false
	}
	if !same {
		c.endRouteLocked("changed")
	}
	return same
}

// Only the confirmed transition can carry the ephemeral targets across Stop.
func (c *Controller) ConfirmRoute(id uint64) error {
	c.mu.Lock()
	r := c.route
	if r == nil || c.state.Route.ID != id || c.state.Route.Phase != "ready" {
		c.mu.Unlock()
		return errors.New("stale")
	}
	c.mu.Unlock()
	// Do not disconnect a new session if a handover occurred while the
	// confirmation dialog was open, even if the system callback is delayed.
	if !c.sameRouteNetwork(r) {
		return errors.New("network")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.route != r || c.state.Route.Phase != "ready" || !c.state.Local || !c.state.Running || r.ctx.Err() != nil {
		return errors.New("stale")
	}
	c.setRouteLocked("stopping", nil)
	return nil
}

func (c *Controller) FinishRouteStop(id uint64, success bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.route
	if r == nil || c.state.Route.ID != id || c.state.Route.Phase != "stopping" {
		return
	}
	if !success || c.state.Running {
		c.endRouteLocked("interrupted")
		return
	}
	c.setRouteLocked("baseline", nil)
	rows := slices.Clone(c.state.Route.Rows)
	go func() {
		if !c.sameRouteNetwork(r) {
			return
		}
		var wg sync.WaitGroup
		for i, a := range r.targets {
			wg.Go(func() {
				off := r.check(a, r.hooks.direct, false)
				rows[i].Off = &off
				rows[i].Verdict = routeVerdict(rows[i])
			})
		}
		wg.Wait()
		if !c.sameRouteNetwork(r) {
			return
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.route == r {
			c.setRouteLocked("done", rows)
			r.cancel()
			c.route = nil
		}
	}()
}

func routeVerdict(v RouteRow) string {
	if v.Off == nil || v.Bound.Protect == "failed" || v.Bound.Bind == "failed" {
		return "incomplete"
	}
	for _, sample := range []RouteSample{*v.Off, v.Direct, v.Bound, v.Engine, v.App} {
		switch sample.Failure {
		case "denied", "cancelled", "other", "protect", "bind":
			return "incomplete"
		}
	}
	if v.App.OK && !(v.Off.OK && v.Direct.OK && v.Bound.OK && v.Engine.OK) {
		return "mixed"
	}
	switch {
	case v.Off.OK && v.Direct.OK && v.Bound.OK && !v.Engine.OK:
		return "engine"
	case v.Off.OK && !v.Direct.OK && v.Bound.OK && !v.Engine.OK:
		return "interface"
	case v.Off.OK && !v.Direct.OK && !v.Bound.OK && !v.Engine.OK:
		return "tun"
	case v.Off.OK && v.Direct.OK && v.Bound.OK && v.Engine.OK:
		if v.App.OK {
			return "connected"
		}
		return "app"
	case !v.Off.OK && !v.Direct.OK && !v.Bound.OK && !v.Engine.OK && !v.App.OK:
		return "unreachable"
	default:
		return "mixed"
	}
}
