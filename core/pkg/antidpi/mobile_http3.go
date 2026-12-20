package antidpi

import (
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"

	quic "github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
)

// Probe only the previously validated address. The socket belongs to
// this probe, including on timeout. No redirects, TCP fallback or Alt-Svc.
func mobileHTTP3(ctx context.Context, h, address, mode string, roots *tls.Config) Probe {
	target, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return Probe{Failure: "dns"}
	}
	family := "udp4"
	if target.IP.To4() == nil {
		family = "udp6"
	}
	pc, err := net.ListenUDP(family, nil)
	if err != nil {
		return Probe{Failure: ProbeFailure("quic", err), Stage: "quic"}
	}
	defer pc.Close()
	socket := mobilePacketSocket(pc, *target, mode, nil, true)
	var stage atomic.Int32
	stage.Store(3)
	tr := &http3.Transport{TLSClientConfig: roots, MaxResponseHeaderBytes: 32768,
		Dial: func(ctx context.Context, _ string, conf *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			conn, err := quic.Dial(ctx, socket, target, conf, cfg)
			if err == nil {
				stage.Store(2)
			}
			return conn, err
		}}
	defer tr.Close()
	return ProbeResponse(ctx, h, tr, true, &stage)
}
