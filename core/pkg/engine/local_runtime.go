//go:build with_core_runtime

package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// Override only the local plan's private registry. Keep the standard direct
// dialer (including Android socket protection), UDP and ICMP implementation.
func installLocal(ctx context.Context) error {
	policy, ok := ctx.Value(localKey{}).(localPolicy)
	if !ok {
		return nil
	}
	registry, ok := service.FromContext[adapter.OutboundRegistry](ctx).(*outbound.Registry)
	if !ok {
		return fmt.Errorf("local outbound registry unavailable")
	}
	outbound.Register(registry, C.TypeDirect, func(ctx context.Context, r adapter.Router, l log.ContextLogger, tag string, opts option.DirectOutboundOptions) (adapter.Outbound, error) {
		raw, err := direct.NewOutbound(ctx, r, l, tag, opts)
		if err != nil {
			return nil, err
		}
		base, ok := raw.(*direct.Outbound)
		manager := service.FromContext[adapter.ConnectionManager](ctx)
		if !ok || manager == nil {
			return nil, fmt.Errorf("local direct transport unavailable")
		}
		finder, _ := service.FromContext[adapter.PlatformInterface](ctx).(voiceOwnerFinder)
		return &localOutbound{base, manager, policy, finder}, nil
	})
	return nil
}

type localOutbound struct {
	*direct.Outbound
	manager adapter.ConnectionManager
	policy  localPolicy
	finder  voiceOwnerFinder
}

type voiceOwnerFinder interface {
	VoiceOwner(*adapter.FindConnectionOwnerRequest) string
}

// Direct sockets still come from sing-box and retain VpnService.protect.
// Use this narrow dialer only when a connection needs first-write handling.
type localDialer struct {
	N.Dialer
	mode     string
	owner    func() string
	telegram antidpi.TelegramObserver
	route    func(netip.AddrPort, antidpi.RouteDial) func(error)
}

func (d localDialer) DialContext(ctx context.Context, network string, addr M.Socksaddr) (net.Conn, error) {
	var complete func(error)
	if d.telegram != nil && d.route != nil && addr.IsIP() {
		direct := d.Dialer
		complete = d.route(netip.AddrPortFrom(addr.Addr.Unmap(), addr.Port), func(check context.Context, target netip.AddrPort) (net.Conn, error) {
			return direct.DialContext(check, "tcp", M.SocksaddrFromNetIP(target))
		})
	}
	conn, err := d.Dialer.DialContext(ctx, network, addr)
	if complete != nil {
		complete(err)
	}
	if d.telegram != nil {
		if err != nil {
			d.telegram(antidpi.TelegramFailed, err)
		} else {
			d.telegram(antidpi.TelegramConnected, nil)
		}
	}
	if err != nil {
		return nil, err
	}
	if d.telegram != nil {
		return antidpi.TelegramTCP(ctx, conn, d.telegram), nil
	}
	return antidpi.MobileSplit(ctx, conn, d.mode), nil
}

func (d localDialer) ListenPacket(ctx context.Context, addr M.Socksaddr) (net.PacketConn, error) {
	pc, err := d.Dialer.ListenPacket(ctx, addr)
	if err != nil {
		return nil, err
	}
	return antidpi.MobilePackets(pc, *addr.UDPAddr(), d.mode, d.owner), nil
}

func (o *localOutbound) NewConnection(ctx context.Context, conn net.Conn, m adapter.InboundContext, close N.CloseHandlerFunc) {
	var dialer N.Dialer = o.Outbound
	if m.Protocol == C.ProtocolTLS && m.Domain != "" {
		mode := "direct"
		if m.Destination.Port == 443 {
			mode = o.policy.tls(m.Domain)
		}
		host := strings.ToLower(strings.TrimSuffix(m.Domain, "."))
		if (host == "discord.media" || strings.HasSuffix(host, ".discord.media")) && o.policy.voice("discord") {
			switch m.Destination.Port {
			case 443, 2053, 2083, 2087, 2096, 8443:
				mode = "mobile-tls-general"
			}
		}
		m.TLSFragment = mode == "packet" || mode == "combined"
		m.TLSRecordFragment = mode == "record" || mode == "combined"
		if antidpi.IsMobileSplit(mode) {
			dialer = localDialer{Dialer: o.Outbound, mode: mode}
		}
	}
	if observe := o.telegramFlow(m, false); observe != nil {
		// This narrow app+address rule does not infer a login from a dial.
		dialer = localDialer{Dialer: o.Outbound, mode: "direct", telegram: observe, route: o.policy.route}
	}
	o.manager.NewConnection(ctx, dialer, conn, m, close)
}

// Observe public flows before applying the native TCP rule. Each flow has
// one outcome. Outside configured ranges only a known Telegram owner counts.
// A nil callback always leaves the existing transport and voice policy intact.
func (o *localOutbound) telegramFlow(m adapter.InboundContext, udp bool) antidpi.TelegramObserver {
	src, dst := m.Source, m.Destination
	if o.policy.telegram == nil || !dst.IsIP() || !antidpi.PublicProbeIP(dst.Addr) {
		return nil
	}
	web := m.Protocol == C.ProtocolTLS || m.Protocol == C.ProtocolHTTP
	port := dst.Port == 443 || dst.Port == 80 || dst.Port == 5222
	matched, observe := o.policy.telegram(dst.Addr, !udp && !web && port)
	if observe == nil {
		return nil
	}
	var name string
	if o.finder != nil && src.IsIP() {
		req := &adapter.FindConnectionOwnerRequest{
			IpProtocol: 6, SourceAddress: src.Addr.String(), SourcePort: int32(src.Port),
			DestinationAddress: dst.Addr.String(), DestinationPort: int32(dst.Port),
		}
		if udp {
			req.IpProtocol = 17
		}
		name = o.finder.VoiceOwner(req)
	}
	switch name {
	case "org.telegram.messenger", "org.telegram.messenger.web", "org.telegram.messenger.beta":
		switch {
		case udp:
			observe(antidpi.TelegramUDP, nil)
		case web:
			observe(antidpi.TelegramWeb, nil)
		case !matched:
			observe(antidpi.TelegramOutside, nil)
		case !port:
			observe(antidpi.TelegramPort, nil)
		default:
			observe(antidpi.TelegramMatched, nil)
			return observe
		}
	case "":
		if matched {
			observe(antidpi.TelegramUnknownOwner, nil)
		}
	default:
		if matched {
			observe(antidpi.TelegramOtherOwner, nil)
		}
	}
	return nil
}

func (o *localOutbound) voiceOwner(src, dst M.Socksaddr) string {
	name := o.finder.VoiceOwner(&adapter.FindConnectionOwnerRequest{
		IpProtocol: 17, SourceAddress: src.Addr.String(), SourcePort: int32(src.Port),
		DestinationAddress: dst.Addr.String(), DestinationPort: int32(dst.Port),
	})
	switch name {
	case "com.discord", "com.discord.ptb", "com.discord.canary":
		if o.policy.voice("discord") {
			return "discord"
		}
	case "org.telegram.messenger", "org.telegram.messenger.web", "org.telegram.messenger.beta":
		if o.policy.voice("telegram") {
			return "telegram"
		}
	}
	return ""
}

func (o *localOutbound) NewPacketConnection(ctx context.Context, conn N.PacketConn, m adapter.InboundContext, close N.CloseHandlerFunc) {
	var dialer N.Dialer = o.Outbound
	o.telegramFlow(m, true)
	dst, src := m.Destination, m.Source
	if dst.IsIP() && antidpi.PublicProbeIP(dst.Addr) && !m.UDPConnect {
		mode := "direct"
		var owner func() string
		if m.Protocol == C.ProtocolQUIC {
			if dst.Port == 443 && m.Domain != "" {
				mode = o.policy.quic(m.Domain)
			}
		} else if o.finder != nil && src.IsIP() && (dst.Port >= 1024 || dst.Port == 443 || dst.Port == 80) && (o.policy.voice("discord") || o.policy.voice("telegram")) {
			owner = func() string { return o.voiceOwner(src, dst) }
		}
		if mode != "direct" || owner != nil {
			dialer = localDialer{Dialer: o.Outbound, mode: mode, owner: owner}
		}
	}
	o.manager.NewPacketConnection(ctx, dialer, conn, m, close)
}
