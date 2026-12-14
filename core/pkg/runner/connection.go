package runner

import (
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"reflect"
	"strings"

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
	stopEpoch      uint64
}

func (c *connectionController) startPlan(ctx context.Context, input compiler.CompileInput, killSwitch bool, hash string, commit func() error) (engine.StatusSnapshot, error) {
	st, err := c.orch.StartWithCommit(ctx, input, killSwitch, commit)
	if err == nil {
		c.activePlanHash = hash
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
		return m.orch.Status(), fmt.Errorf("неизвестный режим маршрутизации: %s", mode)
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()
	cfg := m.GetConfig()
	if cfg.RoutingMode == norm {
		return m.orch.Status(), nil
	}
	cfg.RoutingMode = norm
	return m.applySelectionLocked(ctx, cfg, true)
}

// SelectNode switches directly from the current node to a validated candidate.
// Never persist the candidate before its tunnel has actually started.
func (m *Manager) SelectNode(ctx context.Context, id string) (engine.StatusSnapshot, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	cfg := m.GetConfig()
	st := m.orch.Status()
	node := selectNode(m.Nodes(), id, "", "")
	if id == "" || node == nil {
		return st, errors.New("сервер недоступен, обновите список")
	}
	if st.State == engine.StateConnected && st.ActiveNodeID == id && st.ActiveNodeSourceID == node.SourceID && cfg.ActiveNodeID == id {
		return st, nil
	}
	cfg.chooseNode(node)
	return m.applySelectionLocked(ctx, cfg, true)
}

func (m *Manager) applySelectionLocked(ctx context.Context, cfg UserConfig, reload bool) (engine.StatusSnapshot, error) {
	st := m.orch.Status()
	if reload && st.State == engine.StateConnected {
		return m.startLocked(ctx, cfg, true)
	}
	err := m.commitSelection(cfg)
	m.notifyStatus()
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
	if !selection {
		cfg.ActiveNodeID, cfg.ActiveNodeName, cfg.ActiveNodeSourceID = prev.ActiveNodeID, prev.ActiveNodeName, prev.ActiveNodeSourceID
		cfg.NodeSelectionRequired, cfg.RoutingMode = prev.NodeSelectionRequired, prev.RoutingMode
	}
	if prev.ActiveNodeID == cfg.ActiveNodeID && prev.ActiveNodeName == cfg.ActiveNodeName &&
		prev.ActiveNodeSourceID == cfg.ActiveNodeSourceID && prev.NodeSelectionRequired == cfg.NodeSelectionRequired &&
		prev.RoutingMode == cfg.RoutingMode && prev.ActiveConfigID == cfg.ActiveConfigID && sameRoutes(prev, cfg) {
		return nil
	}
	m.cfg.Configs, m.cfg.Modules, m.cfg.DefaultRoutes = cfg.Configs, cfg.Modules, cfg.DefaultRoutes
	m.cfg.Databases, m.cfg.HTTPApproved = cfg.Databases, cfg.HTTPApproved
	m.cfg.CountryMMDBURL, m.cfg.ASNMMDBURL = cfg.CountryMMDBURL, cfg.ASNMMDBURL
	m.cfg.ActiveNodeID, m.cfg.ActiveNodeName, m.cfg.ActiveNodeSourceID = cfg.ActiveNodeID, cfg.ActiveNodeName, cfg.ActiveNodeSourceID
	m.cfg.NodeSelectionRequired = cfg.NodeSelectionRequired
	m.cfg.RoutingMode, m.cfg.ActiveConfigID = cfg.RoutingMode, cfg.ActiveConfigID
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
			return m.applySelectionLocked(ctx, cfg, cfg.RoutingMode == string(compiler.RoutingModeConfig))
		}
	}
	return m.orch.Status(), errors.New("конфиг не найден")
}

// Start connects the VPN using the selected RoutingMode ("proxy" / "config" / "direct")
// and cached .conf / RULE-SET / MMDB resources.
func (m *Manager) Start(ctx context.Context) (engine.StatusSnapshot, error) {
	m.opMu.Lock()
	if st := m.orch.Status(); st.State == engine.StateConnected {
		m.opMu.Unlock()
		return st, nil
	}
	m.mu.Lock()
	needsNodes := len(m.nodes) == 0 && !m.cfg.NodeSelectionRequired
	m.mu.Unlock()
	if needsNodes {
		epoch := m.stopEpoch
		m.opMu.Unlock()
		if _, _, err := m.RefreshNodes(ctx); err != nil {
			return m.orch.Status(), err
		}
		m.opMu.Lock()
		if epoch != m.stopEpoch {
			m.opMu.Unlock()
			return m.orch.Status(), context.Canceled
		}
	}
	defer m.opMu.Unlock()
	if st := m.orch.Status(); st.State == engine.StateConnected {
		return st, nil
	}
	return m.startLocked(ctx, m.GetConfig(), false)
}

func (m *Manager) startLocked(ctx context.Context, cfg UserConfig, allowConnected bool) (engine.StatusSnapshot, error) {
	defer m.notifyStatus()
	if cfg.NodeSelectionRequired {
		return m.orch.Status(), errors.New("выберите сервер для подключения")
	}
	activeNode := selectNode(m.Nodes(), cfg.ActiveNodeID, cfg.ActiveNodeName, cfg.ActiveNodeSourceID)
	if activeNode == nil {
		return m.orch.Status(), errors.New("выбранный сервер недоступен (обновите подписку или выберите другой сервер)")
	}
	cfg.chooseNode(activeNode)
	var compileInput compiler.CompileInput
	var planHash string
	var warnings []string
	if !strings.EqualFold(cfg.RoutingMode, "proxy") && !strings.EqualFold(cfg.RoutingMode, "direct") {
		epoch, sources := m.stopEpoch, m.sourcesVersion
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
			return m.orch.Status(), err
		}
		defer b.close()
		p := activeProfile(&cfg)
		previousFinal := m.previousFinal(*p, cfg.Modules)
		compileInput, err = b.prepare(p, activeNode)
		m.opMu.Lock()
		opLocked = true
		if err != nil {
			return m.orch.Status(), err
		}
		if epoch != m.stopEpoch {
			return m.orch.Status(), context.Canceled
		}
		if ctx.Err() != nil {
			return m.orch.Status(), ctx.Err()
		}
		if !allowConnected {
			if st := m.orch.Status(); st.State == engine.StateConnected {
				return st, nil
			}
		}
		m.mu.Lock()
		current := selectNode(m.nodes, activeNode.ID, "", activeNode.SourceID)
		stale := sources != m.sourcesVersion || !sameConnectionSettings(before, m.cfg) ||
			!reflect.DeepEqual(activeNode, current)
		m.mu.Unlock()
		if stale {
			return m.orch.Status(), errors.New("сервер или настройки изменились во время подготовки, повторите подключение")
		}
		if previousFinal != "" && previousFinal != p.EffectiveFinal {
			return m.orch.Status(), errors.New("изменилась политика FINAL. Обновите конфиг и подтвердите изменение в разделе «Конфиги»")
		}
		warnings = b.warnings
		planHash = b.planHash
	} else {
		compileInput = m.baseInput(cfg, activeNode)
		plan, err := compiler.Compile(compileInput)
		if err != nil {
			return m.orch.Status(), err
		}
		warnings = plan.Warnings
	}
	return m.activate(ctx, cfg, compileInput, warnings, planHash)
}
func (m *Manager) activate(ctx context.Context, cfg UserConfig, compileInput compiler.CompileInput, warnings []string, planHash string) (engine.StatusSnapshot, error) {
	m.mu.Lock()
	hooks := m.androidHooks
	m.mu.Unlock()
	if hooks != nil && hooks.BeforeStart != nil {
		if err := hooks.BeforeStart(ctx); err != nil {
			return m.orch.Status(), err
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
	if corrupt {
		return false, nil
	}
	cfg := m.GetConfig()
	if !cfg.AutoConnect || cfg.NodeSelectionRequired {
		return false, nil
	}
	st := m.orch.Status()
	if st.State == engine.StateConnected || st.State == engine.StateConnecting || st.State == engine.StateReloading {
		return false, nil
	}
	if len(m.Nodes()) == 0 {
		return false, nil
	}
	m.orch.Logs().Ingest("INFO", "service", "auto-connecting to last selected server on launch")
	_, err := m.startLocked(ctx, cfg, false)
	return true, err
}

// Stop disconnects the tunnel cleanly.
func (m *Manager) Stop() (engine.StatusSnapshot, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.stopLocked()
}

func (m *Manager) stopLocked() (engine.StatusSnapshot, error) {
	m.stopEpoch++
	st, err := m.orch.Stop()
	m.mu.Lock()
	hooks := m.androidHooks
	m.mu.Unlock()
	if hooks != nil && hooks.AfterStop != nil {
		hooks.AfterStop()
	}
	m.notifyStatus()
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

	return compiler.CompileInput{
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
