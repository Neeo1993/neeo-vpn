package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/compiler"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/killswitch"
)

type assistKey struct{}
type dialPolicy interface {
	Try(context.Context, func(string) error) (func(), error)
}
type assistBinding struct{ policy dialPolicy }

// WithAssist scopes automatic fallback to this plan, including a restore
// after another plan failed to start. It never enters the JSON config.
func WithAssist(ctx context.Context, s *antidpi.Session) context.Context {
	var binding assistBinding
	if s != nil {
		binding.policy = s
	}
	return context.WithValue(ctx, assistKey{}, binding)
}

// State represents the lifecycle state of the VPN tunnel.
type State string

const (
	StateDisconnected  State = "disconnected"
	StateConnecting    State = "connecting"
	StateConnected     State = "connected"
	StateReloading     State = "reloading"
	StateDisconnecting State = "disconnecting"
	StateError         State = "error"
)

// StatusSnapshot is a read-only view of the current engine status.
type StatusSnapshot struct {
	State              State     `json:"state"`
	ActiveNodeID       string    `json:"active_node_id,omitempty"`
	ActiveNodeSourceID string    `json:"active_node_source_id,omitempty"`
	RoutingMode        string    `json:"routing_mode,omitempty"`
	ActiveConfigID     string    `json:"active_config_id,omitempty"`
	ActiveNodeName     string    `json:"active_node_name,omitempty"`
	ActiveConfName     string    `json:"active_conf_name,omitempty"`
	ActiveModules      []string  `json:"active_modules,omitempty"`
	XrayBridgeActive   bool      `json:"xray_bridge_active"`
	KillSwitchActive   bool      `json:"kill_switch_active"`
	ConnectedSince     time.Time `json:"connected_since,omitempty"`
	LastError          string    `json:"last_error,omitempty"`
}

// RuntimeBackend abstracts the concrete sing-box / xray-core instances so the
// orchestrator can be unit-tested without CGo/Wintun and swapped cleanly across OSes.
type RuntimeBackend interface {
	SetLogBus(bus *LogBus)
	StartXray(ctx context.Context, xrayConfigJSON []byte) error
	StopXray() error
	StartSingBox(ctx context.Context, singBoxConfigJSON []byte) error
	StopSingBox() error
}

// Orchestrator coordinates sing-box, optional in-process xray-core, LogBus, and OS Kill Switch.
type Orchestrator struct {
	local        bool
	mu           sync.Mutex
	backend      RuntimeBackend
	killSwitch   killswitch.Controller
	logBus       *LogBus
	status       StatusSnapshot
	lastSingBox  string
	lastAssist   assistBinding
	lastXrayJSON string
	lastPolicy   killswitch.Policy
}

// NewOrchestrator creates a new libcore Orchestrator.
func NewOrchestrator(backend RuntimeBackend, ks killswitch.Controller) *Orchestrator {
	if backend == nil {
		backend = NewDefaultBackend()
	}
	if ks == nil {
		ks = killswitch.NewController()
	}
	bus := NewLogBus(800)
	backend.SetLogBus(bus)
	return &Orchestrator{
		backend:    backend,
		killSwitch: ks,
		logBus:     bus,
		status:     StatusSnapshot{State: StateDisconnected},
	}
}

// Logs returns the shared LogBus capturing categorized Proxy, DNS, and System logs.
func (o *Orchestrator) Logs() *LogBus {
	return o.logBus
}

// SetPlatformInterface attaches an optional platform interface (e.g. Android VpnService bridge) to the backend.
func (o *Orchestrator) SetPlatformInterface(p any) {
	type setter interface{ SetPlatformInterface(any) }
	if s, ok := o.backend.(setter); ok {
		s.SetPlatformInterface(p)
	}
}

// SetSocketProtector registers a socket protector callback (e.g. Android VpnService.protect) on the backend.
func (o *Orchestrator) SetSocketProtector(fn func(fd int) error) {
	type setter interface{ SetSocketProtector(func(fd int) error) }
	if s, ok := o.backend.(setter); ok {
		s.SetSocketProtector(fn)
	}
}

// DebugReport returns a sanitized full diagnostic bundle (configs + logs) for troubleshooting.
func (o *Orchestrator) DebugReport() string {
	o.mu.Lock()
	st := o.status
	sb := o.lastSingBox
	xr := o.lastXrayJSON
	o.mu.Unlock()
	return o.logBus.FormatDebugReport(st, sb, xr)
}

// Status returns a snapshot of the current engine state.
func (o *Orchestrator) Status() StatusSnapshot {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.status
}

// Start validates the plan before stopping any active tunnel.
func (o *Orchestrator) Start(ctx context.Context, in compiler.CompileInput, enableKillSwitch bool) (StatusSnapshot, error) {
	return o.StartWithCommit(ctx, in, enableKillSwitch, nil)
}

type localKey struct{}
type localPolicy struct {
	video     *antidpi.VideoSession
	tls, quic func(string) string
	voice     func(string) bool
	telegram  func(netip.Addr) antidpi.TelegramObserver
}

// StartLocal reserves the backend without publishing a VPN server or plan.
// The runner owns local-mode status and stops this instance through Stop.
func (o *Orchestrator) StartLocal(ctx context.Context, c *antidpi.Controller, videoTransport string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if c == nil || o.local || (o.status.State != StateDisconnected && o.status.State != StateError) {
		return fmt.Errorf("busy")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := json.Marshal(compiler.AndroidLocalPlan(videoTransport == "tcp" && c.VideoEnabled()))
	if err != nil {
		return err
	}
	session := context.WithValue(context.WithoutCancel(ctx), localKey{}, localPolicy{video: c.BeginVideoSession(videoTransport), tls: c.LocalStrategy, quic: c.LocalQUIC, voice: c.VoiceEnabled, telegram: c.TelegramObserver})
	if err = o.backend.StartSingBox(session, raw); err != nil {
		return err
	}
	o.local = true
	o.status = StatusSnapshot{State: StateDisconnected}
	o.lastSingBox, o.lastXrayJSON, o.lastAssist = string(raw), "", assistBinding{}
	return nil
}

// StartWithCommit publishes the selection only after the backend has started.
// commit runs under the engine lock and must not call back into the orchestrator.
// If persistence fails, restore the previous tunnel just as for a failed start.
func (o *Orchestrator) StartWithCommit(ctx context.Context, in compiler.CompileInput, enableKillSwitch bool, commit func() error) (StatusSnapshot, error) {
	o.mu.Lock()
	defer o.mu.Unlock()

	if o.local {
		return o.status, fmt.Errorf("busy")
	}
	if in.RoutingMode == "" {
		in.RoutingMode = compiler.RoutingModeConfig
	}
	wasConnected := o.status.State == StateConnected
	prevStatus := o.status
	prevAssist := o.lastAssist
	prevSingBox := o.lastSingBox
	prevXrayJSON := o.lastXrayJSON

	if in.ActiveNode != nil && in.ActiveNode.RequiresXray {
		if in.XrayBridgePort == 0 {
			port, err := pickEphemeralLoopbackPort()
			if err != nil {
				if wasConnected {
					return o.status, fmt.Errorf("allocate xray bridge port: %w", err)
				}
				return o.failLocked(fmt.Errorf("allocate xray bridge port: %w", err))
			}
			in.XrayBridgePort = port
		}
		// M02: Always authenticate the local loopback SOCKS5 bridge with fresh per-session credentials.
		if in.XrayBridgeUser == "" && in.XrayBridgePass == "" {
			in.XrayBridgeUser = randomBridgeToken(12)
			in.XrayBridgePass = randomBridgeToken(24)
		}
	}

	// Validate compilation BEFORE stopping any active tunnel so config errors never drop a working VPN (M11).
	if _, err := compiler.Compile(in); err != nil {
		if wasConnected {
			o.logBus.Ingest("WARN", "service", fmt.Sprintf("config compilation failed while connected (keeping active tunnel): %v", err))
			return o.status, err
		}
		return o.failLocked(err)
	}

	if wasConnected {
		if err := o.stopLocked(); err != nil {
			return o.status, err
		}
	}

	// Resolve server IPs on the physical network (after stopping any previous TUN) so
	// route_exclude_address and Xray dialAddr never stall against a broken/old TUN.
	if in.ActiveNode != nil && in.ActiveNode.Server != "" && len(in.ServerIPs) == 0 {
		resolveCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		ips, err := net.DefaultResolver.LookupIPAddr(resolveCtx, in.ActiveNode.Server)
		cancel()
		if err == nil {
			for _, ip := range ips {
				in.ServerIPs = append(in.ServerIPs, ip.IP.String())
			}
			o.logBus.Ingest("INFO", "service", fmt.Sprintf("resolved VPN server %s -> %v (excluded from TUN)", in.ActiveNode.Server, in.ServerIPs))
		}
	}

	rollbackLocked := func(startErr error) (StatusSnapshot, error) {
		_ = o.backend.StopSingBox()
		_ = o.backend.StopXray()
		if o.killSwitch.IsEnabled() {
			_ = o.killSwitch.Disable()
		}
		if !wasConnected || prevSingBox == "" {
			return o.failLocked(startErr)
		}
		o.logBus.Ingest("WARN", "service", "new tunnel failed, restoring previous tunnel")
		// A cancelled refresh/request must not cancel the restored tunnel.
		restoreCtx := context.WithValue(context.WithoutCancel(ctx), assistKey{}, prevAssist)
		var restoreErr error
		if prevXrayJSON != "" {
			restoreErr = o.backend.StartXray(restoreCtx, []byte(prevXrayJSON))
		}
		if restoreErr == nil {
			restoreErr = o.backend.StartSingBox(restoreCtx, []byte(prevSingBox))
		}
		if restoreErr == nil && prevStatus.KillSwitchActive {
			restoreErr = o.killSwitch.Enable(o.lastPolicy)
		}
		if restoreErr != nil {
			_ = o.backend.StopSingBox()
			_ = o.backend.StopXray()
			return o.failLocked(fmt.Errorf("VPN отключён. Не удалось восстановить предыдущее подключение (%v). Ошибка переключения: %w", restoreErr, startErr))
		}
		o.lastSingBox, o.lastXrayJSON = prevSingBox, prevXrayJSON
		o.status = prevStatus
		o.logBus.Ingest("INFO", "service", "rollback to previous active tunnel succeeded")
		return o.status, fmt.Errorf("Предыдущее подключение восстановлено. Ошибка переключения: %w", startErr)
	}

	plan, err := compiler.Compile(in)
	if err != nil {
		return rollbackLocked(err)
	}

	var xrayJSON []byte
	if plan.RequiresXray {
		xrayJSON, err = json.MarshalIndent(plan.XrayConfig, "", "  ")
		if err != nil {
			return rollbackLocked(err)
		}
	}
	sbJSON, err := json.MarshalIndent(plan.SingBoxConfig, "", "  ")
	if err != nil {
		return rollbackLocked(err)
	}

	o.status.State = StateConnecting
	o.status.LastError = ""

	o.lastXrayJSON = ""
	if plan.RequiresXray {
		o.lastXrayJSON = string(xrayJSON)
		o.logBus.Ingest("INFO", "xray", fmt.Sprintf("starting in-process Xray-core bridge for %s (%s)", in.ActiveNode.Name, in.ActiveNode.Transport.Type))
		if err := o.backend.StartXray(context.WithoutCancel(ctx), xrayJSON); err != nil {
			return rollbackLocked(fmt.Errorf("start in-process xray: %w", err))
		}
	}

	o.lastSingBox = string(sbJSON)

	if err := o.backend.StartSingBox(context.WithoutCancel(ctx), sbJSON); err != nil {
		// On Windows, if a previous process was killed abruptly, Wintun can leave an orphaned
		// adapter name ("Cannot create a file when that file already exists | Element not found").
		// Retry once automatically with a fresh unique adapter name so the tunnel connects seamlessly.
		errMsg := strings.ToLower(err.Error())
		if strings.Contains(errMsg, "create adapter") || strings.Contains(errMsg, "file already exists") || strings.Contains(errMsg, "open existing adapter") {
			fallbackTun := fmt.Sprintf("NeeoTUN-%04x", time.Now().UnixNano()&0xFFFF)
			o.logBus.Ingest("WARN", "service", fmt.Sprintf("TUN adapter conflict (%v), retrying with %s", err, fallbackTun))
			in.TunInterfaceName = fallbackTun
			if retryPlan, cErr := compiler.Compile(in); cErr == nil {
				if retryJSON, mErr := json.MarshalIndent(retryPlan.SingBoxConfig, "", "  "); mErr == nil {
					o.lastSingBox = string(retryJSON)
					if retryErr := o.backend.StartSingBox(context.WithoutCancel(ctx), retryJSON); retryErr == nil {
						err = nil
					} else {
						err = retryErr
					}
				}
			}
		}
		if err != nil {
			return rollbackLocked(fmt.Errorf("start sing-box: %w", err))
		}
	}

	policy := killswitch.Policy{
		VPNServerHost:        in.ActiveNode.Server,
		ExcludedProcessPaths: in.SplitTunnel.ProcessPaths,
	}
	if enableKillSwitch {
		if err := o.killSwitch.Enable(policy); err != nil {
			return rollbackLocked(fmt.Errorf("enable kill switch: %w", err))
		}
	}

	if commit != nil {
		if err := commit(); err != nil {
			return rollbackLocked(fmt.Errorf("не удалось сохранить выбор: %w", err))
		}
	}
	o.lastAssist, _ = ctx.Value(assistKey{}).(assistBinding)
	o.lastPolicy = policy
	confName := string(in.RoutingMode)
	var modules []string
	if in.Merged != nil {
		confName = in.Merged.BaseName
		modules = append(modules, in.Merged.ActiveModules...)
	}
	o.status = StatusSnapshot{
		State:              StateConnected,
		RoutingMode:        string(in.RoutingMode),
		ActiveConfigID:     in.ConfigID,
		ActiveNodeSourceID: in.ActiveNode.SourceID,
		ActiveNodeID:       in.ActiveNode.ID,
		ActiveNodeName:     in.ActiveNode.Name,
		ActiveConfName:     confName,
		ActiveModules:      modules,
		XrayBridgeActive:   plan.RequiresXray,
		KillSwitchActive:   enableKillSwitch,
		ConnectedSince:     time.Now().UTC(),
	}
	o.logBus.Ingest("INFO", "service", fmt.Sprintf("connected to %s (%s)", in.ActiveNode.Name, in.ActiveNode.Protocol))
	return o.status, nil
}

func randomBridgeToken(numBytes int) string {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// Stop tears down sing-box, optional in-process xray-core, and Kill Switch cleanly.
func (o *Orchestrator) Stop() (StatusSnapshot, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	err := o.stopLocked()
	return o.status, err
}

func (o *Orchestrator) stopLocked() error {
	o.local = false
	o.status.State = StateDisconnecting
	var firstErr error

	if err := o.backend.StopSingBox(); err != nil && firstErr == nil {
		firstErr = err
	}
	if err := o.backend.StopXray(); err != nil && firstErr == nil {
		firstErr = err
	}
	if o.killSwitch.IsEnabled() {
		if err := o.killSwitch.Disable(); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	o.status = StatusSnapshot{
		State: StateDisconnected,
	}
	if firstErr != nil {
		o.status.State = StateError
		o.status.LastError = firstErr.Error()
		o.logBus.Ingest("ERROR", "service", "disconnect error: "+firstErr.Error())
	} else {
		o.logBus.Ingest("INFO", "service", "tunnel disconnected")
	}
	return firstErr
}

func (o *Orchestrator) failLocked(err error) (StatusSnapshot, error) {
	o.status.State = StateError
	o.status.LastError = err.Error()
	o.status.XrayBridgeActive = false
	o.logBus.Ingest("ERROR", "service", err.Error())
	return o.status, err
}

func pickEphemeralLoopbackPort() (uint16, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return 0, fmt.Errorf("unexpected listener addr type %T", ln.Addr())
	}
	return uint16(addr.Port), nil
}

func (o *Orchestrator) Traffic() (int64, int64, int) {
	if meter, ok := o.backend.(interface{ Traffic() (int64, int64, int) }); ok {
		return meter.Traffic()
	}
	return 0, 0, 0
}

type proxyDialer interface {
	DialProxy(ctx context.Context, network, addr string) (net.Conn, error)
}

// HasProxyDialer reports whether the backend can dial through an active proxy outbound.
func (o *Orchestrator) HasProxyDialer() bool {
	_, ok := o.backend.(proxyDialer)
	return ok
}

// DialProxy establishes a connection through the running VPN proxy outbound.
func (o *Orchestrator) DialProxy(ctx context.Context, network, addr string) (net.Conn, error) {
	d, ok := o.backend.(proxyDialer)
	if !ok {
		return nil, fmt.Errorf("proxy dialer unavailable")
	}
	return d.DialProxy(ctx, network, addr)
}
