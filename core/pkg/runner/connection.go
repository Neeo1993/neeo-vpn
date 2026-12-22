package runner

import (
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/compiler"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

// connectionController owns tunnel transitions under Manager.opMu.
type connectionController struct {
	orch           *engine.Orchestrator
	clashAPISecret string
	activePlanHash string
	appliedInput   compiler.CompileInput
	assistSession  *antidpi.Session
	recovery       *recoverySession
	stopEpoch      uint64
	operationID    uint64
	pending        *connectionOperation
}

func (c *Manager) startPlan(ctx context.Context, input compiler.CompileInput, killSwitch bool, hash string, commit func() error) (engine.StatusSnapshot, error) {
	var session *antidpi.Session
	if input.ProxyTLSMode == "auto" && input.ActiveNode != nil {
		session = c.dpi.Automatic(true, assistID(input.ActiveNode))
	}
	st, err := c.orch.StartWithCommit(engine.WithAssist(ctx, session), input, killSwitch, commit)
	if err == nil {
		c.activePlanHash = hash
		c.appliedInput = input
		c.assistSession = session
	}
	return st, err
}

// SetRoutingMode updates the Home screen routing mode ("proxy" / "config" / "direct")
// and hot-reloads the tunnel immediately if connected.
func (m *Manager) SetRoutingMode(ctx context.Context, mode string) (engine.StatusSnapshot, error) {
	norm := strings.ToLower(strings.TrimSpace(mode))
	switch norm {
	case string(compiler.RoutingModeProxy), string(compiler.RoutingModeConfig), string(compiler.RoutingModeDirect):
	default:
		return m.applied(), fmt.Errorf("неизвестный режим маршрутизации: %s", mode)
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()
	cfg := m.GetConfig()
	if cfg.RoutingMode == norm {
		if m.pending != nil && m.pending.target.mode != norm {
			m.invalidateConnection()
		}
		return m.applied(), nil
	}
	cfg.RoutingMode = norm
	return m.applySelectionLocked(ctx, cfg, reloadRoutes)
}

// SelectNode switches directly from the current node to a validated candidate.
// Never persist the candidate before its tunnel has actually started.
func (m *Manager) SelectNode(ctx context.Context, id string) (engine.StatusSnapshot, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	cfg := m.GetConfig()
	st := m.applied()
	node := selectNode(m.Nodes(), id, "", "")
	if id == "" || node == nil {
		return st, errors.New("сервер недоступен, обновите список")
	}
	if st.State == engine.StateConnected && st.ActiveNodeID == id && st.ActiveNodeSourceID == node.SourceID && cfg.ActiveNodeID == id {
		if m.pending != nil && (m.pending.target.nodeID != id || m.pending.target.sourceID != node.SourceID) {
			m.invalidateConnection()
		}
		return st, nil
	}
	cfg.chooseNode(node)
	return m.applySelectionLocked(ctx, cfg, switchServer)
}

type connectionAction int

const (
	startTunnel connectionAction = iota
	switchServer
	reloadRoutes
	saveProfile
)

// The catalog can already contain the next server after a subscription refresh.
// Routing changes must use the live transport, even if it is no longer listed.
// Caller holds opMu.
func (m *Manager) liveNode(st engine.StatusSnapshot) *subparser.Node {
	n := m.appliedInput.ActiveNode
	if st.State != engine.StateConnected || n == nil || n.ID != st.ActiveNodeID || n.SourceID != st.ActiveNodeSourceID {
		return nil
	}
	return n
}

func (m *Manager) applySelectionLocked(ctx context.Context, cfg UserConfig, action connectionAction) (engine.StatusSnapshot, error) {
	ctx, op := m.beginConnection(ctx, cfg, false)
	defer m.finishConnection(op)
	st := m.applied()
	if action != saveProfile && st.State == engine.StateConnected {
		return m.startLocked(ctx, cfg, op, action)
	}
	err := m.commitSelection(cfg)
	m.notifyStatus()
	if m.dpi != nil && m.dpi.State().Local {
		return m.displayStatus(), err
	}
	return st, err
}

// opMu serializes route and node changes. Preserve unrelated UI settings.
func (m *Manager) commitSelection(cfg UserConfig) error {
	return m.commitRoutes(cfg, true)
}

func (m *Manager) commitRoutes(cfg UserConfig, selection bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	prev := m.cfg
	target := cfg.desired()
	if !selection {
		target = prev.desired()
		target.profileID = cfg.ActiveConfigID
	}
	if prev.desired() == target && sameRoutes(prev, cfg) {
		return nil
	}
	m.cfg.Configs, m.cfg.Modules, m.cfg.DefaultRoutes = cfg.Configs, cfg.Modules, cfg.DefaultRoutes
	m.cfg.Databases, m.cfg.HTTPApproved = cfg.Databases, cfg.HTTPApproved
	m.cfg.CountryMMDBURL, m.cfg.ASNMMDBURL = cfg.CountryMMDBURL, cfg.ASNMMDBURL
	target.store(&m.cfg)
	if err := m.saveConfigLocked(); err != nil {
		m.cfg = prev
		return err
	}
	return nil
}

// SelectConfigProfile switches the active config profile and reloads the tunnel if connected in CONFIG mode.
func (m *Manager) SelectConfigProfile(ctx context.Context, id string) (engine.StatusSnapshot, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	cfg := m.GetConfig()
	for _, c := range cfg.Configs {
		if c.ID == id {
			cfg.ActiveConfigID = id
			action := saveProfile
			if cfg.RoutingMode == string(compiler.RoutingModeConfig) {
				action = reloadRoutes
			}
			return m.applySelectionLocked(ctx, cfg, action)
		}
	}
	return m.applied(), errors.New("набор правил не найден")
}

// AndroidNetworkChanged receives only the current physical link, never
// the VPN interface. The controller stores a digest, not addresses.
func (m *Manager) AndroidNetworkChanged(link string) { m.dpi.MobileNetwork(link) }

func (m *Manager) startLocalLocked(ctx context.Context, test bool, id string) error {
	start := func() error {
		if test {
			return m.dpi.StartTest(id)
		}
		return m.dpi.Start()
	}
	d := m.dpi.State()
	if test {
		if err := m.dpi.CanStartTest(id); err != nil {
			return err
		}
	} else {
		if d.DriverUpdate != "" {
			return errors.New(d.DriverUpdate)
		}
		if !d.Local {
			return errors.New("inactive")
		}
		if d.Running {
			return nil
		}
	}
	if !d.Mobile || d.Running {
		return start()
	}
	if m.pending != nil {
		return errors.New("busy")
	}
	m.mu.Lock()
	hooks := m.androidHooks
	m.mu.Unlock()
	if hooks == nil || hooks.BeforeStart == nil || hooks.AfterStop == nil {
		return errors.New("unsupported")
	}
	opCtx, op := m.beginConnection(ctx, m.GetConfig(), false)
	defer m.finishConnection(op)
	stopEpoch := m.stopEpoch
	opID := op.id
	rev := d.Revision

	// Release opMu while Android waits for VPN consent / service binding.
	m.opMu.Unlock()
	beforeErr := hooks.BeforeStart(opCtx)
	m.opMu.Lock()
	if beforeErr != nil {
		return beforeErr
	}
	if m.stopEpoch != stopEpoch || m.operationID != opID || opCtx.Err() != nil {
		hooks.AfterStop()
		if opCtx.Err() != nil {
			return opCtx.Err()
		}
		return context.Canceled
	}
	d2 := m.dpi.State()
	if !d2.Local || d2.Running || (test && d2.Revision != rev) {
		hooks.AfterStop()
		return errors.New("stale")
	}
	if st := m.applied(); st.State != engine.StateDisconnected && st.State != engine.StateError {
		hooks.AfterStop()
		return errors.New("busy")
	}
	if err := m.orch.StartLocal(opCtx, m.dpi, m.GetConfig().VideoTransport); err != nil {
		hooks.AfterStop()
		return err
	}
	if err := start(); err != nil {
		m.dpi.Stop(false)
		_, _ = m.orch.Stop()
		hooks.AfterStop()
		return err
	}
	return nil
}

// Start connects the VPN using the selected RoutingMode ("proxy" / "config" / "direct")
// and cached .conf / RULE-SET / MMDB resources.
func (m *Manager) Start(ctx context.Context) (engine.StatusSnapshot, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if m.dpi.State().Local {
		if err := ctx.Err(); err != nil {
			return m.displayStatus(), err
		}
		err := m.startLocalLocked(ctx, false, "")
		m.notifyStatus()
		return m.displayStatus(), err
	}
	if st := m.applied(); st.State == engine.StateConnected {
		return st, nil
	}
	// Repeated manual starts wait for the in-flight attempt. A newer action
	// (including Stop) also supersedes callers that were waiting on this one.
	if running := m.pending; running != nil && !running.automatic {
		m.opMu.Unlock()
		select {
		case <-running.done:
		case <-ctx.Done():
		}
		m.opMu.Lock()
		if m.operationID != running.id {
			return m.applied(), context.Canceled
		}
		if err := ctx.Err(); err != nil {
			return m.applied(), err
		}
		if st := m.applied(); st.State == engine.StateConnected {
			return st, nil
		}
	}
	cfg := m.GetConfig()
	ctx, op := m.beginConnection(ctx, cfg, false)
	defer m.finishConnection(op)
	m.mu.Lock()
	needsNodes := len(m.nodes) == 0 && !cfg.NodeSelectionRequired
	m.mu.Unlock()
	if needsNodes {
		err := func() error {
			m.opMu.Unlock()
			defer m.opMu.Lock()
			_, _, err := m.RefreshNodes(ctx)
			return err
		}()
		if stale := m.checkConnection(ctx, op); stale != nil {
			return m.applied(), stale
		}
		if err != nil {
			return m.applied(), err
		}
		if st := m.applied(); st.State == engine.StateConnected {
			return st, nil
		}
		cfg = m.GetConfig()
	}
	return m.startLocked(ctx, cfg, op, startTunnel)
}

func (m *Manager) startLocked(ctx context.Context, cfg UserConfig, op *connectionOperation, action connectionAction) (engine.StatusSnapshot, error) {
	defer m.notifyStatus()
	if cfg.NodeSelectionRequired {
		return m.applied(), errors.New("выберите сервер для подключения")
	}
	var activeNode *subparser.Node
	if action == reloadRoutes {
		activeNode = m.liveNode(m.applied())
	} else {
		activeNode = selectNode(m.Nodes(), cfg.ActiveNodeID, cfg.ActiveNodeName, cfg.ActiveNodeSourceID)
	}
	if activeNode == nil {
		return m.applied(), errors.New("выбранный сервер недоступен (обновите подписку или выберите другой сервер)")
	}
	if action != reloadRoutes {
		cfg.chooseNode(activeNode)
	}
	op.target = cfg.desired()
	op.target.nodeID, op.target.nodeName, op.target.sourceID = activeNode.ID, activeNode.Name, activeNode.SourceID
	var compileInput compiler.CompileInput
	var planHash string
	var warnings []string
	if !strings.EqualFold(cfg.RoutingMode, "proxy") && !strings.EqualFold(cfg.RoutingMode, "direct") {
		op.preparing = true
		sources := m.sourcesVersion
		before := m.GetConfig()
		opLocked := true
		defer func() {
			if !opLocked {
				m.opMu.Lock()
			}
		}()
		// Release opMu while preparing/fetching uncached RULE-SET, modules, or MMDB
		// so Stop(), SelectNode(), and SaveConfig() remain responsive.
		m.opMu.Unlock()
		opLocked = false
		b, err := m.beginBuild(&cfg, accessFor(ctx, cfg))
		if err != nil {
			m.opMu.Lock()
			opLocked = true
			return m.applied(), err
		}
		defer b.close()
		p := activeProfile(&cfg)
		previousFinal := m.previousFinal(*p, cfg.Modules)
		compileInput, err = b.prepare(p, activeNode)
		m.opMu.Lock()
		opLocked = true
		if stale := m.checkConnection(ctx, op); stale != nil {
			return m.applied(), stale
		}
		if err != nil {
			return m.applied(), err
		}
		if action == startTunnel {
			if st := m.applied(); st.State == engine.StateConnected {
				return st, nil
			}
		}
		var current *subparser.Node
		if action == reloadRoutes {
			current = m.liveNode(m.applied())
		}
		m.mu.Lock()
		if action != reloadRoutes {
			current = selectNode(m.nodes, activeNode.ID, "", activeNode.SourceID)
		}
		stale := sources != m.sourcesVersion || !sameConnectionSettings(before, m.cfg) ||
			!reflect.DeepEqual(activeNode, current)
		m.mu.Unlock()
		if stale {
			return m.applied(), errors.New("сервер или настройки изменились во время подготовки, повторите подключение")
		}
		if previousFinal != "" && previousFinal != p.EffectiveFinal {
			return m.applied(), errors.New("изменилась политика FINAL. Обновите набор правил и подтвердите изменение в разделе «Правила»")
		}
		warnings = b.warnings
		planHash = b.planHash
	} else {
		compileInput = m.baseInput(cfg, activeNode)
		plan, err := compiler.Compile(compileInput)
		if err != nil {
			return m.applied(), err
		}
		warnings = plan.Warnings
	}
	if err := m.checkConnection(ctx, op); err != nil {
		return m.applied(), err
	}
	return m.activate(ctx, cfg, compileInput, warnings, planHash)
}

func (m *Manager) activate(ctx context.Context, cfg UserConfig, compileInput compiler.CompileInput, warnings []string, planHash string) (engine.StatusSnapshot, error) {
	m.mu.Lock()
	hooks := m.androidHooks
	m.mu.Unlock()
	if hooks != nil && hooks.BeforeStart != nil {
		if err := hooks.BeforeStart(ctx); err != nil {
			return m.applied(), err
		}
	}

	// On Android, OS-level Kill Switch is configured in Android VPN settings (Block connections without VPN).
	ksEnable := cfg.KillSwitchEnabled
	if m.IsAndroid() {
		ksEnable = false
	}

	cfg.RoutingMode = string(compileInput.RoutingMode)
	if compileInput.RoutingMode == compiler.RoutingModeConfig {
		cfg.ActiveConfigID = compileInput.ConfigID
		activeProfile(&cfg).Started = true
	}
	m.stopRecoveryLocked()
	defer m.watchRecoveryLocked(0, false)
	st, err := m.startPlan(ctx, compileInput, ksEnable, planHash, func() error {
		return m.commitSelection(cfg)
	})
	if err != nil {
		if st.State != engine.StateConnected && hooks != nil && hooks.AfterStop != nil {
			hooks.AfterStop()
		}
		return st, err
	}

	m.mu.Lock()
	m.lastWarnings = warnings
	m.syncSchedulersLocked()
	m.mu.Unlock()

	log.Printf("[neeo] connected node=%q protocol=%s mode=%s xray_bridge=%v debug=%v warnings=%d",
		st.ActiveNodeName, compileInput.ActiveNode.Protocol, cfg.RoutingMode, st.XrayBridgeActive, cfg.DebugMode, len(warnings))
	return st, nil
}

// AutoConnectIfEnabled starts the VPN tunnel on app launch if auto_connect is enabled,
// the tunnel is currently disconnected, and at least one server node is already available.
func (m *Manager) AutoConnectIfEnabled(ctx context.Context) (bool, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	corrupt := m.configCorrupt
	m.mu.Unlock()
	dpi := m.dpi.State()
	if corrupt || m.pending != nil || dpi.Error == "corrupt" {
		return false, nil
	}
	cfg := m.GetConfig()
	if cfg.AutoConnect && dpi.Local {
		if dpi.Running || dpi.DriverUpdate != "" {
			return false, nil
		}
		err := m.startLocalLocked(ctx, false, "")
		m.notifyStatus()
		return true, err
	}
	if !cfg.AutoConnect || cfg.NodeSelectionRequired {
		return false, nil
	}
	st := m.applied()
	if st.State == engine.StateConnected || st.State == engine.StateConnecting || st.State == engine.StateReloading {
		return false, nil
	}
	if len(m.Nodes()) == 0 {
		return false, nil
	}
	m.orch.Logs().Ingest("INFO", "service", "auto-connecting to last selected server on launch")
	ctx, op := m.beginConnection(ctx, cfg, true)
	defer m.finishConnection(op)
	_, err := m.startLocked(ctx, cfg, op, startTunnel)
	return true, err
}

// Stop disconnects the tunnel cleanly.
func (m *Manager) Stop() (engine.StatusSnapshot, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.stopLocked()
}

func (m *Manager) stopLocked() (engine.StatusSnapshot, error) {
	m.dpi.Stop(false)
	m.stopRecoveryLocked()
	m.appliedInput = compiler.CompileInput{}
	m.assistSession = nil
	m.stopEpoch++
	m.invalidateConnection()
	st, err := m.orch.Stop()
	m.mu.Lock()
	hooks := m.androidHooks
	m.mu.Unlock()
	if hooks != nil && hooks.AfterStop != nil {
		hooks.AfterStop()
	}
	m.notifyStatus()
	if m.dpi != nil && m.dpi.State().Local {
		return m.displayStatus(), err
	}
	return st, err
}

func (m *Manager) baseInput(cfg UserConfig, activeNode *subparser.Node) compiler.CompileInput {
	mode := compiler.RoutingMode(strings.ToLower(strings.TrimSpace(cfg.RoutingMode)))
	if mode != compiler.RoutingModeProxy && mode != compiler.RoutingModeDirect && mode != compiler.RoutingModeConfig {
		mode = compiler.RoutingModeConfig
	}

	splitMode := compiler.SplitTunnelDisabled
	switch strings.ToLower(cfg.SplitTunnelMode) {
	case "exclude":
		splitMode = compiler.SplitTunnelExclude
	case "include":
		splitMode = compiler.SplitTunnelInclude
	}

	m.mu.Lock()
	isAndroid := m.androidMode
	hooks := m.androidHooks
	m.mu.Unlock()
	sysDNS := ""
	if isAndroid && hooks != nil && hooks.GetSystemDNS != nil {
		sysDNS = strings.TrimSpace(hooks.GetSystemDNS())
	}

	assist := "direct"
	if compiler.SupportsTLSAssist(activeNode) {
		sni := activeNode.TLS.ServerName
		if sni == "" {
			sni = activeNode.Server
		}
		if _, err := antidpi.Domain(sni); err == nil {
			assist = m.dpi.Assist(true, assistID(activeNode))
		}
	}
	return compiler.CompileInput{
		ProxyTLSMode:     assist,
		ActiveNode:       activeNode,
		RoutingMode:      mode,
		Merged:           &confparser.MergedConfig{BaseName: string(mode)},
		ProxyDNSServers:  cfg.ProxyDNSServers,
		AllowInsecureTLS: cfg.AllowInsecureTLS,
		ClashAPIAddr:     cfg.ClashAPIAddr,
		ClashAPISecret:   m.clashAPISecret,
		CacheFilePath:    filepath.Join(m.dataDir, "cache.db"),
		DebugMode:        true,
		AndroidMode:      isAndroid,
		SystemDNSServer:  sysDNS,
		SplitTunnel: compiler.SplitTunnelConfig{
			Mode:         splitMode,
			ProcessNames: cfg.SplitTunnelProcesses,
		},
	}
}
