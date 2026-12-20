package antidpi

import (
	"context"
	_ "embed"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tf "github.com/sagernet/sing-box/common/tlsfragment"
	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/net/publicsuffix"
)

// These are the data files from Flowseal 2.0.0, from the archive pinned in tools/antidpi.py.
// See flowseal-LICENSE.txt. No executable, script or downloaded profile is used.
//
//go:embed flowseal/quic_initial_www_google_com.dat
var quicGeneral []byte

//go:embed flowseal/quic_initial_www_google_com_2.dat
var quicAlt2 []byte

//go:embed flowseal/quic_initial_www_google_com_3.dat
var quicAlt3 []byte

//go:embed flowseal/ACTIVE_DISCORD_UDP.dat
var discordVoice []byte

// TCP is a socket-level adaptation. Only split positions are portable.
// The UDP profiles send the static prefix once per flow, then the original
// datagram once. No user payload is stored, modified or replayed.
var mobileFlow = []flowPreset{
	{"mobile-tls-general", "TLS", []string{"general"}, []string{"multisplit:pos=1"}},
	{"mobile-tls-alt2", "TLS", []string{"ALT2"}, []string{"multisplit:pos=2"}},
	{"mobile-tls-alt4", "YouTube", []string{"ALT4"}, []string{"multisplit:pos=1,sld,sld+3,endhost-1"}},
	{"flow-quic-general", "QUIC", []string{"general"}, []string{"quic_google × 6"}},
	{"flow-quic-alt", "QUIC", []string{"ALT"}, []string{"quic_google2 × 4", "quic_google3 × 1"}},
}

func mobileCatalog(quic bool) []string {
	modes := []string{"direct"}
	if !quic {
		modes = append(modes, "record", "packet", "combined")
	}
	for _, p := range mobileFlow {
		if (p.Group == "QUIC") == quic {
			modes = append(modes, p.ID)
		}
	}
	for _, p := range byePresets {
		if (p.Count > 0) == quic {
			modes = append(modes, p.ID)
		}
	}
	return modes
}

var mobileStrategies = mobileCatalog(false)
var mobileQUIC = mobileCatalog(true)

func IsMobileSplit(mode string) bool {
	if _, ok := optionalMode(mode); ok {
		return true
	}
	return (strings.HasPrefix(mode, "mobile-tls-") || strings.HasPrefix(mode, "bye-")) && slices.Contains(mobileStrategies, mode)
}

func MobileSplit(ctx context.Context, conn net.Conn, mode string) net.Conn {
	return mobileSplit(ctx, conn, mode, false)
}

func mobileSplit(ctx context.Context, conn net.Conn, mode string, probe bool) net.Conn {
	if !IsMobileSplit(mode) {
		return conn
	}
	return &splitConn{Conn: conn, ctx: ctx, mode: mode, probe: probe}
}

type splitConn struct {
	net.Conn
	ctx     context.Context
	mode    string
	mu      sync.Mutex
	started atomic.Bool
	probe   bool
}

func (c *splitConn) Upstream() any           { return c.Conn }
func (c *splitConn) ReaderReplaceable() bool { return true }
func (c *splitConn) WriterReplaceable() bool { return c.started.Load() }
func (c *splitConn) CloseWrite() error {
	if wc, ok := common.Cast[N.WriteCloser](c.Conn); ok {
		return wc.CloseWrite()
	}
	return c.Conn.Close()
}

func splitPositions(b []byte, mode string) []int {
	if mode == "telegram-tcp" && len(b) > 1 {
		return []int{1}
	}
	if len(b) < 6 || b[0] != 22 || b[1] != 3 || b[5] != 1 {
		return nil
	}
	switch mode {
	case "mobile-tls-general":
		return []int{1}
	case "mobile-tls-alt2":
		return []int{2}
	case "mobile-tls-alt4":
		positions := []int{1}
		name := tf.IndexTLSServerName(b)
		if name == nil {
			return positions
		}
		domain, err := publicsuffix.EffectiveTLDPlusOne(name.ServerName)
		if err != nil {
			return positions
		}
		end := name.Index + len(name.ServerName)
		start := end - len(domain)
		for _, at := range []int{start, start + 3, end - 1} {
			if at > positions[len(positions)-1] && at < len(b) {
				positions = append(positions, at)
			}
		}
		return positions
	}
	return nil
}

func (c *splitConn) Write(b []byte) (int, error) {
	if c.started.Load() || len(b) == 0 {
		return c.Conn.Write(b)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.started.Load() || len(b) == 0 {
		return c.Conn.Write(b)
	}
	c.started.Store(true)
	if p, ok := byeMode(c.mode); ok {
		return c.writeBye(b, p)
	}
	n := 0
	for _, end := range splitPositions(b, c.mode) {
		count, err := c.Conn.Write(b[n:end])
		n += count
		if err != nil {
			return n, err
		}
		if n != end {
			return n, io.ErrShortWrite
		}
		select {
		case <-c.ctx.Done():
			return n, c.ctx.Err()
		case <-time.After(8 * time.Millisecond):
		}
	}
	count, err := c.Conn.Write(b[n:])
	return n + count, err
}

func (c *Controller) VoiceEnabled(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mobile && c.state.Running && c.data.Config.Voice && slices.ContainsFunc(c.data.Config.Services, func(s Service) bool { return s.Enabled && s.ID == id })
}

// Scope voice signaling to an identified application and a matching message.
// Binding requests only. RTP, TURN data, responses and audio are untouched.
func voiceSignal(b []byte, port uint16) (discord, telegram bool) {
	dcPort := port >= 19294 && port <= 19344 || port >= 50000 && port <= 50100
	if len(b) == 74 && dcPort && binary.BigEndian.Uint32(b) == 0x00010046 {
		for _, v := range b[8:] {
			if v != 0 {
				return false, false
			}
		}
		return true, false
	}
	if len(b) >= 20 && len(b)%4 == 0 && binary.BigEndian.Uint16(b) == 1 && int(binary.BigEndian.Uint16(b[2:])) == len(b)-20 && binary.BigEndian.Uint32(b[4:]) == 0x2112a442 {
		return dcPort, true
	}
	return false, false
}

func initialPacket(b []byte) bool {
	if len(b) < 1200 {
		return false
	}
	switch binary.BigEndian.Uint32(b[1:]) {
	case 1:
		return b[0]&0xf0 == 0xc0
	case 0x6b3343cf:
		return b[0]&0xf0 == 0xd0
	}
	return false
}

// Only the first matching outgoing datagram of the selected destination qualifies.
// This wrapper is shared by the real local route and the HTTP/3 test client.
type mobilePackets struct {
	net.PacketConn
	target     net.UDPAddr
	targetAddr netip.AddrPort
	mode       string
	owner      func() string
	mu         sync.Mutex
	done       atomic.Bool
	seen       int
	prefixErr  error
	probe      bool
}

func (p *mobilePackets) Upstream() any           { return p.PacketConn }
func (p *mobilePackets) ReaderReplaceable() bool { return true }
func (p *mobilePackets) WriterReplaceable() bool { return p.done.Load() }

func MobilePackets(pc net.PacketConn, target net.UDPAddr, mode string, owner func() string) net.PacketConn {
	return mobilePacketSocket(pc, target, mode, owner, false)
}
func mobilePacketSocket(pc net.PacketConn, target net.UDPAddr, mode string, owner func() string, probe bool) net.PacketConn {
	if mode == "direct" && owner == nil {
		return pc
	}
	ap := target.AddrPort()
	if ap.IsValid() {
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return &mobilePackets{PacketConn: pc, target: target, targetAddr: ap, mode: mode, owner: owner, probe: probe}
}

func sameUDPTarget(a net.Addr, want netip.AddrPort, fallback string) bool {
	if want.IsValid() {
		if ua, ok := a.(*net.UDPAddr); ok {
			if ap := ua.AddrPort(); ap.IsValid() {
				return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()) == want
			}
		}
		if ap, err := netip.ParseAddrPort(a.String()); err == nil {
			return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()) == want
		}
	}
	return a.String() == fallback
}

func (p *mobilePackets) WriteTo(b []byte, addr net.Addr) (int, error) {
	if !p.done.Load() {
		p.mu.Lock()
		if !p.done.Load() {
			p.seen++
			if sameUDPTarget(addr, p.targetAddr, p.target.String()) {
				send := func(data []byte, n int) {
					for i := 0; i < n; i++ {
						if _, err := p.PacketConn.WriteTo(data, addr); err != nil {
							return
						}
					}
				}
				if initialPacket(b) {
					p.done.Store(true)
					if preset, ok := byeMode(p.mode); ok && preset.Count > 0 {
						p.prefixErr = withHopLimit(p.PacketConn, p.target.IP, preset.TTL, func() error {
							var prefix [64]byte
							for i := 0; i < preset.Count; i++ {
								if _, err := p.PacketConn.WriteTo(prefix[:], addr); err != nil {
									return err
								}
							}
							return nil
						})
					} else {
						switch p.mode {
						case "flow-quic-general":
							send(quicGeneral, 6)
						case "flow-quic-alt":
							send(quicAlt2, 4)
							send(quicAlt3, 1)
						}
					}
				} else if p.owner != nil {
					dc, tg := voiceSignal(b, uint16(p.target.Port))
					if dc || tg {
						p.done.Store(true)
						switch p.owner() {
						case "discord":
							if dc {
								send(discordVoice, 6)
							}
						case "telegram":
							if tg {
								send(make([]byte, 16), 2)
							}
						}
					}
				}
			}
			if p.seen >= 8 {
				p.done.Store(true)
			}
		}
		prefixErr := p.prefixErr
		p.mu.Unlock()
		if p.probe && prefixErr != nil {
			return 0, prefixErr
		}
	}
	return p.PacketConn.WriteTo(b, addr)
}
