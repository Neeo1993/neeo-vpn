package pinger

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

// Mode identifies the latency measurement strategy.
type Mode string

const (
	ModeTCP     Mode = "tcp"
	ModeICMP    Mode = "icmp"
	ModeConnect Mode = "connect"
)

// Result holds the ping measurement for a single server node.
type Result struct {
	NodeID  string `json:"node_id"`
	Mode    Mode   `json:"mode"`
	DelayMs int    `json:"delay_ms"` // -1 on error
	Error   string `json:"error,omitempty"`
}

// PingAll tests all provided nodes concurrently using the requested mode (tcp, icmp, connect).
func PingAll(ctx context.Context, nodes []*subparser.Node, mode Mode, concurrency int) []Result {
	if concurrency <= 0 {
		concurrency = 6
	}
	if mode == "" {
		mode = ModeTCP
	}
	results := make([]Result, len(nodes))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for i, n := range nodes {
		if n == nil {
			continue
		}
		wg.Add(1)
		go func(idx int, node *subparser.Node) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = Result{NodeID: node.ID, Mode: mode, DelayMs: -1, Error: "cancelled"}
				return
			}
			results[idx] = PingNode(ctx, node, mode)
		}(i, n)
	}
	wg.Wait()
	return results
}

// PingNode measures latency to a single node using TCP, ICMP, or TLS/CONNECT handshake.
func PingNode(ctx context.Context, node *subparser.Node, mode Mode) Result {
	res := Result{NodeID: node.ID, Mode: mode, DelayMs: -1}
	if node == nil || node.Server == "" {
		res.Error = "invalid node"
		return res
	}

	timeout := 4 * time.Second
	switch mode {
	case ModeICMP:
		ms, err := pingICMP(ctx, node.Server)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.DelayMs = ms
		return res

	case ModeConnect:
		ms, err := pingConnect(ctx, node, timeout)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.DelayMs = ms
		return res

	default: // ModeTCP
		addr := net.JoinHostPort(node.Server, strconv.Itoa(int(node.Port)))
		start := time.Now()
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			// Fallback to UDP reachability check for QUIC-only protocols like Hysteria2/TUIC
			if node.Protocol == subparser.ProtocolHysteria2 || node.Protocol == subparser.ProtocolTUIC || node.Protocol == subparser.ProtocolWireGuard {
				if ms, ierr := pingICMP(ctx, node.Server); ierr == nil {
					res.DelayMs = ms
					return res
				}
			}
			res.Error = err.Error()
			return res
		}
		_ = conn.Close()
		res.DelayMs = max1(int(time.Since(start).Milliseconds()))
		return res
	}
}

func pingConnect(ctx context.Context, node *subparser.Node, timeout time.Duration) (int, error) {
	addr := net.JoinHostPort(node.Server, strconv.Itoa(int(node.Port)))
	start := time.Now()

	// For QUIC-only nodes (Hysteria2 / TUIC / Naive QUIC), measure TLS over TCP:443 or ICMP as fallback.
	if node.Protocol == subparser.ProtocolHysteria2 || node.Protocol == subparser.ProtocolTUIC ||
		(node.Protocol == subparser.ProtocolNaive && node.Naive != nil && node.Naive.Network == "quic") {
		d := net.Dialer{Timeout: timeout}
		sni := node.TLS.ServerName
		if sni == "" {
			sni = node.Server
		}
		tlsCfg := &tls.Config{ServerName: sni, InsecureSkipVerify: true}
		conn, err := tls.DialWithDialer(&d, "tcp", net.JoinHostPort(node.Server, "443"), tlsCfg)
		if err == nil {
			_ = conn.Close()
			return max1(int(time.Since(start).Milliseconds())), nil
		}
		return pingICMP(ctx, node.Server)
	}

	d := net.Dialer{Timeout: timeout}
	if node.TLS.Enabled || node.Protocol == subparser.ProtocolNaive || node.Protocol == subparser.ProtocolTrojan {
		sni := node.TLS.ServerName
		if sni == "" {
			sni = node.Server
		}
		tlsCfg := &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
		}
		if len(node.TLS.ALPN) > 0 {
			tlsCfg.NextProtos = node.TLS.ALPN
		}
		conn, err := tls.DialWithDialer(&d, "tcp", addr, tlsCfg)
		if err != nil {
			return -1, err
		}
		_ = conn.Close()
		return max1(int(time.Since(start).Milliseconds())), nil
	}

	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return -1, err
	}
	_ = conn.Close()
	return max1(int(time.Since(start).Milliseconds())), nil
}

var icmpTimeRegex = regexp.MustCompile(`(?i)(?:time|время|zeit|temps)\s*[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*(?:ms|мс)`)

func pingICMP(ctx context.Context, host string) (int, error) {
	pingCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(pingCtx, "ping", "-n", "1", "-w", "2500", host)
	} else {
		cmd = exec.CommandContext(pingCtx, "ping", "-c", "1", "-W", "2", host)
	}
	start := time.Now()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return -1, fmt.Errorf("icmp unreachable")
	}
	if m := icmpTimeRegex.FindStringSubmatch(string(out)); len(m) == 2 {
		if f, perr := strconv.ParseFloat(m[1], 64); perr == nil {
			return max1(int(f + 0.5)), nil
		}
	}
	return max1(int(time.Since(start).Milliseconds())), nil
}

func max1(v int) int {
	if v < 1 {
		return 1
	}
	return v
}
