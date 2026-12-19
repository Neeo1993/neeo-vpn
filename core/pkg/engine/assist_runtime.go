//go:build with_core_runtime

package engine

import (
	"context"
	"net"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// The registry is private to this instance. Route rules, the outbound tag,
// server, credentials, TLS verification and transport stay the same.
func installAssist(ctx context.Context) {
	binding, _ := ctx.Value(assistKey{}).(assistBinding)
	session := binding.policy
	if session == nil {
		return
	}
	registry, ok := service.FromContext[adapter.OutboundRegistry](ctx).(*outbound.Registry)
	if !ok {
		return
	}
	outbound.Register(registry, C.TypeVLESS, withFallback(session, vless.NewOutbound))
	outbound.Register(registry, C.TypeVMess, withFallback(session, vmess.NewOutbound))
	outbound.Register(registry, C.TypeTrojan, withFallback(session, trojan.NewOutbound))
}

type assistedOutbound struct {
	adapter.Outbound
	ctx      context.Context
	session  dialPolicy
	variants map[string]adapter.Outbound
}

func withFallback[T any](session dialPolicy, create outbound.ConstructorFunc[T]) outbound.ConstructorFunc[T] {
	return func(ctx context.Context, r adapter.Router, l log.ContextLogger, tag string, opts T) (adapter.Outbound, error) {
		normal, err := create(ctx, r, l, tag, opts)
		if err != nil || tag != "proxy" {
			return normal, err
		}
		options, ok := any(&opts).(option.OutboundTLSOptionsWrapper)
		if !ok || options.TakeOutboundTLSOptions() == nil || !options.TakeOutboundTLSOptions().Enabled {
			return normal, nil
		}
		base := *options.TakeOutboundTLSOptions()
		a := &assistedOutbound{Outbound: normal, ctx: ctx, session: session, variants: map[string]adapter.Outbound{"direct": normal}}
		for _, mode := range []string{"record", "packet"} {
			tls := base
			tls.RecordFragment = mode == "record"
			tls.Fragment = mode == "packet"
			options.ReplaceOutboundTLSOptions(&tls)
			variant, e := create(ctx, r, l, tag, opts)
			// Optional adapters may not prevent normal VPN startup.
			if e == nil {
				a.variants[mode] = variant
			}
		}
		return a, nil
	}
}

func (a *assistedOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	for _, v := range a.variants {
		if l, ok := v.(adapter.Lifecycle); ok {
			if err := l.Start(stage, scope); err != nil {
				return err
			}
		}
	}
	return nil
}
func (a *assistedOutbound) MultiplexEnabled() bool {
	m, ok := a.Outbound.(adapter.OutboundWithMultiplex)
	return ok && m.MultiplexEnabled()
}
func (a *assistedOutbound) InterfaceUpdated(ctx context.Context) {
	for _, v := range a.variants {
		if l, ok := v.(adapter.InterfaceUpdateListener); ok {
			l.InterfaceUpdated(ctx)
		}
	}
}
func (a *assistedOutbound) SetKeepIdleConnections(keep bool) {
	for _, v := range a.variants {
		if l, ok := v.(adapter.IdleConnectionKeeper); ok {
			l.SetKeepIdleConnections(keep)
		}
	}
}
func (a *assistedOutbound) CloseIdleConnections() {
	for _, v := range a.variants {
		if l, ok := v.(adapter.IdleConnectionKeeper); ok {
			l.CloseIdleConnections()
		}
	}
}

func (a *assistedOutbound) establish(ctx context.Context, open func(adapter.Outbound) error) (func(), error) {
	var last error = net.ErrClosed
	confirm, err := a.session.Try(ctx, func(mode string) error {
		if a.ctx.Err() != nil {
			return a.ctx.Err()
		}
		if v := a.variants[mode]; v != nil {
			last = open(v)
		}
		return last
	})
	if err != nil {
		return nil, err
	}
	return sync.OnceFunc(func() {
		if a.ctx.Err() == nil {
			confirm()
		}
	}), nil
}
func (a *assistedOutbound) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	var conn net.Conn
	confirm, err := a.establish(ctx, func(v adapter.Outbound) error {
		var e error
		conn, e = v.DialContext(ctx, network, dst)
		if e != nil && conn != nil {
			conn.Close()
		}
		return e
	})
	if err != nil {
		return nil, err
	}
	// sing-box unwraps counters in its optimized copy path. Do not mask
	// early-handshake / zero-copy interfaces with an ordinary net.Conn.
	return bufio.NewCounterConn(conn, []N.CountFunc{func(n int64) {
		if n > 0 {
			confirm()
		}
	}}, nil), nil
}

type observedPacket struct {
	net.PacketConn
	confirm func()
}

func (p *observedPacket) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := p.PacketConn.ReadFrom(b)
	if n > 0 {
		p.confirm()
	}
	return n, addr, err
}

func (a *assistedOutbound) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	var conn net.PacketConn
	confirm, err := a.establish(ctx, func(v adapter.Outbound) error {
		var e error
		conn, e = v.ListenPacket(ctx, dst)
		if e != nil && conn != nil {
			conn.Close()
		}
		return e
	})
	if err != nil {
		return nil, err
	}
	return &observedPacket{conn, confirm}, nil
}
