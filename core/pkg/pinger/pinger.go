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
	"strings"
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
// Hostnames are pre-resolved once before timing so DNS latency and IPv6 fallback delays do not
// artificially inflate measured TCP/TLS round-trip times.
func PingAll(ctx context.Context, nodes []*subparser.Node, mode Mode, concurrency int) []Result {
	return PingStream(ctx, nodes, mode, concurrency, nil)
}

// PingStream emits completed probes serially, retaining input order for
// callers of the original batch API. DNS and dial workers have separate limits.
func PingStream(ctx context.Context, nodes []*subparser.Node, mode Mode, concurrency int, emit func(Result)) []Result {
	return runProbes(ctx, nodes, mode, concurrency, emit, resolveHostIP, pingNodeWithResolvedIP)
}

func runProbes(ctx context.Context, nodes []*subparser.Node, mode Mode, concurrency int, emit func(Result),
	resolve func(context.Context, string) string, probe func(context.Context, *subparser.Node, Mode, string) Result) []Result {
	if concurrency <= 0 {
		concurrency = 6
	}
	concurrency = min(concurrency, 32, len(nodes))
	if mode == "" {
		mode = ModeTCP
	}
	results := make([]Result, len(nodes))
	hosts := make(map[string][]int)
	var order []string
	for i, n := range nodes {
		if n == nil {
			results[i] = Result{Mode: mode, DelayMs: -1, Error: "invalid node"}
			continue
		}
		host := strings.TrimSpace(n.Server)
		if len(hosts[host]) == 0 {
			order = append(order, host)
		}
		hosts[host] = append(hosts[host], i)
		results[i] = Result{NodeID: n.ID, Mode: mode, DelayMs: -1, Error: "cancelled"}
	}
	type task struct {
		index int
		ip    string
	}
	jobs := make(chan string, len(order))
	for _, h := range order {
		jobs <- h
	}
	close(jobs)
	ready := make(chan task, concurrency)
	done := make(chan int, concurrency)
	var dns, workers sync.WaitGroup
	for range min(len(order), 16) {
		dns.Go(func() {
			for host := range jobs {
				if ctx.Err() != nil {
					return
				}
				ip := resolve(ctx, host)
				for _, i := range hosts[host] {
					select {
					case ready <- task{i, ip}:
					case <-ctx.Done():
						return
					}
				}
			}
		})
	}
	go func() { dns.Wait(); close(ready) }()
	for range concurrency {
		workers.Go(func() {
			for job := range ready {
				if ctx.Err() != nil {
					return
				}
				i := job.index
				if job.ip == "" {
					results[i].Error = "не удалось определить IP-адрес"
				} else {
					results[i] = probe(ctx, nodes[i], mode, job.ip)
				}
				done <- i
			}
		})
	}
	go func() { workers.Wait(); close(done) }()
	for i := range done {
		if emit != nil && ctx.Err() == nil {
			emit(results[i])
		}
	}
	dns.Wait()
	return results
}

// PingNode measures latency to a single node using TCP, ICMP, or TLS/CONNECT handshake.
func PingNode(ctx context.Context, node *subparser.Node, mode Mode) Result {
	if node == nil || node.Server == "" {
		return Result{Mode: mode, DelayMs: -1, Error: "invalid node"}
	}
	ip := resolveHostIP(ctx, node.Server)
	return pingNodeWithResolvedIP(ctx, node, mode, ip)
}

// resolveHostIP resolves host to a concrete IP address (preferring IPv4 to avoid Happy Eyeballs
// IPv6 timeout inflation on mobile/ISP networks). Returns "" if resolution fails.
func resolveHostIP(ctx context.Context, host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	rCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	if ips, err := net.DefaultResolver.LookupIP(rCtx, "ip4", host); err == nil && len(ips) > 0 {
		return ips[0].String()
	}
	if ips, err := net.DefaultResolver.LookupIP(rCtx, "ip6", host); err == nil && len(ips) > 0 {
		return ips[0].String()
	}
	return ""
}

func dialNetworkForIP(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed != nil && parsed.To4() != nil {
		return "tcp4"
	}
	if parsed != nil {
		return "tcp6"
	}
	return "tcp"
}

func pingNodeWithResolvedIP(ctx context.Context, node *subparser.Node, mode Mode, resolvedIP string) Result {
	res := Result{Mode: mode, DelayMs: -1}
	if node == nil || node.Server == "" {
		res.Error = "invalid node"
		return res
	}

	res.NodeID = node.ID
	targetHost := resolvedIP
	if targetHost == "" {
		res.Error = "не удалось определить IP-адрес"
		return res
	}
	timeout := 4 * time.Second

	switch mode {
	case ModeICMP:
		ms, err := pingICMP(ctx, targetHost)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.DelayMs = ms
		return res

	case ModeConnect:
		ms, err := pingConnect(ctx, node, targetHost, timeout)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.DelayMs = ms
		return res

	default: // ModeTCP
		// UDP/QUIC-only protocols do not accept TCP on their tunnel port; probe via ICMP directly
		// instead of waiting for a 4-second TCP dial timeout before falling back.
		if node.Protocol == subparser.ProtocolHysteria2 || node.Protocol == subparser.ProtocolTUIC || node.Protocol == subparser.ProtocolWireGuard {
			ms, ierr := pingICMP(ctx, targetHost)
			if ierr != nil {
				res.Error = ierr.Error()
				return res
			}
			res.DelayMs = ms
			return res
		}
		addr := net.JoinHostPort(targetHost, strconv.Itoa(int(node.Port)))
		netProto := dialNetworkForIP(targetHost)
		d := net.Dialer{Timeout: timeout, FallbackDelay: -1}
		start := time.Now()
		conn, err := d.DialContext(ctx, netProto, addr)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		elapsed := max1(int(time.Since(start).Milliseconds()))
		_ = conn.Close()
		res.DelayMs = elapsed
		return res
	}
}

func pingConnect(ctx context.Context, node *subparser.Node, targetHost string, timeout time.Duration) (int, error) {
	addr := net.JoinHostPort(targetHost, strconv.Itoa(int(node.Port)))
	netProto := dialNetworkForIP(targetHost)
	d := net.Dialer{Timeout: timeout, FallbackDelay: -1}

	// For QUIC-only nodes (Hysteria2 / TUIC / Naive QUIC), measure TLS over TCP:443 (short timeout) or ICMP as fallback.
	if node.Protocol == subparser.ProtocolHysteria2 || node.Protocol == subparser.ProtocolTUIC ||
		(node.Protocol == subparser.ProtocolNaive && node.Naive != nil && node.Naive.Network == "quic") {
		sni := node.TLS.ServerName
		if sni == "" {
			sni = node.Server
		}
		tlsCfg := &tls.Config{ServerName: sni, InsecureSkipVerify: true}
		probeTimeout := 1500 * time.Millisecond
		probeDialer := net.Dialer{Timeout: probeTimeout, FallbackDelay: -1}
		start := time.Now()
		rawConn, err := probeDialer.DialContext(ctx, netProto, net.JoinHostPort(targetHost, "443"))
		if err == nil {
			tlsConn := tls.Client(rawConn, tlsCfg)
			_ = tlsConn.SetDeadline(time.Now().Add(probeTimeout))
			if hErr := tlsConn.HandshakeContext(ctx); hErr == nil {
				elapsed := max1(int(time.Since(start).Milliseconds()))
				_ = tlsConn.Close()
				return elapsed, nil
			}
			_ = tlsConn.Close()
		}
		return pingICMP(ctx, targetHost)
	}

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
		start := time.Now()
		rawConn, err := d.DialContext(ctx, netProto, addr)
		if err != nil {
			return -1, err
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		_ = tlsConn.SetDeadline(time.Now().Add(timeout))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = tlsConn.Close()
			return -1, err
		}
		elapsed := max1(int(time.Since(start).Milliseconds()))
		_ = tlsConn.Close()
		return elapsed, nil
	}

	start := time.Now()
	conn, err := d.DialContext(ctx, netProto, addr)
	if err != nil {
		return -1, err
	}
	elapsed := max1(int(time.Since(start).Milliseconds()))
	_ = conn.Close()
	return elapsed, nil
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
