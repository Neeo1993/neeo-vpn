//go:build with_core_runtime

package engine

import (
	"context"
	"fmt"
	"net"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// Override only the local plan's private registry. Keep the standard direct
// dialer (including Android socket protection), UDP and ICMP implementation.
func installLocal(ctx context.Context) error {
	choose, ok := ctx.Value(localKey{}).(func(string) string)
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
		return &localOutbound{base, manager, choose}, nil
	})
	return nil
}

type localOutbound struct {
	*direct.Outbound
	manager adapter.ConnectionManager
	choose  func(string) string
}

func (o *localOutbound) NewConnection(ctx context.Context, conn net.Conn, m adapter.InboundContext, close N.CloseHandlerFunc) {
	if m.Protocol == C.ProtocolTLS && m.Destination.Port == 443 && m.Domain != "" {
		strategy := o.choose(m.Domain)
		m.TLSFragment = strategy == "packet" || strategy == "combined"
		m.TLSRecordFragment = strategy == "record" || strategy == "combined"
	}
	o.manager.NewConnection(ctx, o.Outbound, conn, m, close)
}
