//go:build with_core_runtime

package engine

import (
	"context"
	"fmt"
	"net"
	"strings"
	"syscall"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing/common/bufio"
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
	videoDial func(error)
	mode      string
	owner     func() string
	telegram  antidpi.TelegramObserver
}

func (d localDialer) DialContext(ctx context.Context, network string, addr M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, addr)
	if d.videoDial != nil {
		d.videoDial(err)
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

func videoDestination(m adapter.InboundContext) bool {
	if m.Destination.Port != 443 {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(m.Domain), ".")
	return host == "googlevideo.com" || strings.HasSuffix(host, ".googlevideo.com")
}

func (o *localOutbound) NewConnection(ctx context.Context, conn net.Conn, m adapter.InboundContext, close N.CloseHandlerFunc) {
	var dialer N.Dialer = o.Outbound
	if m.Protocol == C.ProtocolTLS && m.Domain != "" {
		var videoDial func(error)
		mode := "direct"
		if m.Destination.Port == 443 {
			mode = o.policy.tls(m.Domain)
			if o.policy.video != nil && videoDestination(m) {
				var count func(int64)
				mode, count, _ = o.policy.video.OpenFlow(false, mode)
				videoDial = o.policy.video.DialObserver()
				conn = bufio.NewCounterConn(conn, nil, []N.CountFunc{count})
			}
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
		if videoDial != nil || antidpi.IsMobileSplit(mode) {
			dialer = localDialer{Dialer: o.Outbound, mode: mode, videoDial: videoDial}
		}
	}
	if observe := o.telegramFlow(m); observe != nil {
		// This narrow app+address rule does not infer a login from a dial.
		dialer = localDialer{Dialer: o.Outbound, mode: "direct", telegram: observe}
	}
	o.manager.NewConnection(ctx, dialer, conn, m, close)
}

// Ask Android for the owner only after the transport and address match.
func (o *localOutbound) telegramFlow(m adapter.InboundContext) antidpi.TelegramObserver {
	src, dst := m.Source, m.Destination
	if o.policy.telegram == nil || o.finder == nil || !src.IsIP() || !dst.IsIP() ||
		m.Protocol == C.ProtocolTLS || m.Protocol == C.ProtocolHTTP ||
		(dst.Port != 443 && dst.Port != 80 && dst.Port != 5222) || !antidpi.PublicProbeIP(dst.Addr) {
		return nil
	}
	observe := o.policy.telegram(dst.Addr)
	if observe == nil {
		return nil
	}
	name := o.finder.VoiceOwner(&adapter.FindConnectionOwnerRequest{
		IpProtocol: 6, SourceAddress: src.Addr.String(), SourcePort: int32(src.Port),
		DestinationAddress: dst.Addr.String(), DestinationPort: int32(dst.Port),
	})
	switch name {
	case "org.telegram.messenger", "org.telegram.messenger.web", "org.telegram.messenger.beta":
		observe(antidpi.TelegramMatched, nil)
		return observe
	case "":
		observe(antidpi.TelegramUnknownOwner, nil)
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
	dst, src := m.Destination, m.Source
	if dst.IsIP() && antidpi.PublicProbeIP(dst.Addr) && !m.UDPConnect {
		mode := "direct"
		var owner func() string
		if m.Protocol == C.ProtocolQUIC {
			if dst.Port == 443 && m.Domain != "" {
				mode = o.policy.quic(m.Domain)
				if o.policy.video != nil && videoDestination(m) {
					var count func(int64)
					var reject bool
					mode, count, reject = o.policy.video.OpenFlow(true, mode)
					if reject {
						N.CloseOnHandshakeFailure(conn, close, syscall.ECONNREFUSED)
						return
					}
					conn = bufio.NewCounterPacketConn(conn, nil, []N.CountFunc{count})
				}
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
