package runner

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/ruleset"
)

const (
	maxRefreshHours = 8760 // 1 year cap prevents time.Duration overflow in time.NewTicker (M08)
	maxLogRetention = 3650
	manualSourceID  = "manual"
)

// Android test APKs override AppVersion at link time with X.Y.Z.N.
var AppVersion = "0.9.5"

// LocalConnectionsGroup is the display group name for NaiveProxy and manually added local servers.
const LocalConnectionsGroup = "Локальные подключения"

// Manager coordinates user settings, resource refresh, config compilation, and tunnel lifecycle.
type Manager struct {
	// opMu serializes tunnel/selection changes and refresh publication. Never
	// hold mu while waiting for opMu or the engine lock (see StartWithCommit).
	opMu         sync.Mutex
	diagnosticMu sync.Mutex
	assistWake   chan struct{}
	// mu protects atomic snapshots across settings, nodes and profile revisions.
	// Components never acquire opMu. The manager owns cross-component transactions.
	mu sync.Mutex
	settingsStore
	subscriptionCatalog
	routingManager
	connectionController
	updateManager
	jobs         scheduler
	lifeCtx      context.Context
	lifeCancel   context.CancelFunc
	uiSession    string
	lastWarnings []string
	lastRefresh  time.Time
	onThemeSync  func(theme string)
	onStatusSync func(st engine.StatusSnapshot, cfg UserConfig)
	onAppExit    func()
	androidMode  bool
	androidHooks *AndroidHooks
	prefetching  bool
}

// ClashAPISecret returns the per-process random Bearer secret for sing-box's Clash API (M01).
func (m *Manager) ClashAPISecret() string {
	return m.clashAPISecret
}

// NewManager creates a Manager storing caches and user_config.json under dataDir.
func NewManager(dataDir string, orch *engine.Orchestrator) (*Manager, error) {
	return newManager(dataDir, orch, false)
}

// NewAndroidManager applies TV defaults before any migration or preset write.
func NewAndroidManager(dataDir string, tv bool) (*Manager, error) {
	return newManager(dataDir, nil, tv)
}

func newManager(dataDir string, orch *engine.Orchestrator, tv bool) (*Manager, error) {
	if dataDir == "" {
		return nil, errors.New("dataDir is required")
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir dataDir: %w", err)
	}
	if orch == nil {
		orch = engine.NewOrchestrator(nil, nil)
	}

	lifeCtx, lifeCancel := context.WithCancel(context.Background())
	m := &Manager{
		settingsStore:        settingsStore{dataDir: dataDir, cfg: defaultConfig()},
		subscriptionCatalog:  subscriptionCatalog{cachePath: filepath.Join(dataDir, "nodes_cache.json")},
		routingManager:       routingManager{routingDir: filepath.Join(dataDir, "routing"), cache: ruleset.NewCacheManager(filepath.Join(dataDir, "rulesets"))},
		connectionController: connectionController{orch: orch, clashAPISecret: GenerateSessionToken()},
		lifeCtx:              lifeCtx,
		lifeCancel:           lifeCancel,
		uiSession:            GenerateSessionToken()[:16],
		updateManager:        updateManager{updateInfo: UpdateInfo{CurrentVersion: AppVersion}},
	}
	m.cfg.AutoStart = tv
	if err := m.loadConfig(); err != nil && !os.IsNotExist(err) {
		m.configCorrupt = true
		m.cfg.AutoStart = false
		m.cfg.AutoConnect = false
		corruptMsg := fmt.Sprintf("user_config.json повреждён (%v); автоподключение приостановлено", err)
		m.lastWarnings = append(m.lastWarnings, corruptMsg)
		m.orch.Logs().Ingest("WARN", "service", corruptMsg)
	}
	m.dpi = antidpi.New(lifeCtx, dataDir)
	m.loadNodesCache()
	if m.dpi != nil {
		if m.dpi.State().Mobile {
			m.assistWake = make(chan struct{}, 1)
		}
		go m.watchAssist()
	}
	m.mu.Lock()
	m.syncSchedulersLocked()
	m.mu.Unlock()
	if cfg := m.GetConfig(); len(cfg.Configs) > 0 || cfg.CountryMMDBURL != "" || cfg.ASNMMDBURL != "" {
		go m.prefetchUnloadedPresets()
	}
	if m.needsSubscriptionGroupRefresh() {
		go func() {
			ctx, cancel := context.WithTimeout(m.lifeCtx, 25*time.Second)
			defer cancel()
			_, _, _ = m.refreshSubscription(ctx, "", true)
		}()
	}
	return m, nil
}

func fileExistsNonEmpty(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Size() > 0
}

// SetThemeCallback registers an OS-level callback (e.g. Win11 dark/light titlebar sync).
func (m *Manager) SetThemeCallback(fn func(theme string)) {
	m.mu.Lock()
	m.onThemeSync = fn
	m.mu.Unlock()
}

// SetStatusCallback registers an OS-level callback (e.g. Windows tray icon/tooltip sync).
func (m *Manager) SetStatusCallback(fn func(st engine.StatusSnapshot, cfg UserConfig)) {
	m.mu.Lock()
	m.onStatusSync = fn
	m.mu.Unlock()
}

// SetExitCallback registers a clean application exit trigger (used by self-update).
func (m *Manager) SetExitCallback(fn func()) {
	m.mu.Lock()
	m.onAppExit = fn
	m.mu.Unlock()
}

func (m *Manager) notifyStatus() {
	if m.assistWake != nil {
		select {
		case m.assistWake <- struct{}{}:
		default:
		}
	}
	m.mu.Lock()
	cb := m.onStatusSync
	m.mu.Unlock()
	if cb != nil {
		cb(m.displayStatus(), m.GetConfig())
	}
}

func (m *Manager) Status() (engine.StatusSnapshot, []string, time.Time) {
	st := m.displayStatus()
	m.mu.Lock()
	defer m.mu.Unlock()
	w := append([]string{}, m.lastWarnings...)
	return st, w, m.lastRefresh
}

// Logs returns the latest categorized Proxy, DNS, and System logs.
func (m *Manager) Logs() engine.LogSnapshot {
	return m.orch.Logs().Snapshot()
}

// ClearLogs empties all in-memory log buffers.
func (m *Manager) ClearLogs() {
	m.orch.Logs().Clear()
	m.dpi.ClearLog()
}

// DebugReport returns a sanitized diagnostic bundle of active configs and logs.
func (m *Manager) DebugReport() string {
	report := m.orch.DebugReport()
	m.mu.Lock()
	subs := slices.Clone(m.cfg.SubscriptionURLs)
	m.mu.Unlock()
	for _, raw := range subs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		report = strings.ReplaceAll(report, raw, "***REDACTED_SUBSCRIPTION***")
		if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Host != "" && u.EscapedPath() != "" && u.EscapedPath() != "/" {
			base := u.Scheme + "://" + u.Host + u.EscapedPath()
			report = strings.ReplaceAll(report, base, u.Scheme+"://"+u.Host+"/***REDACTED_SUBSCRIPTION***")
		}
	}
	return report
}

// DataDir returns the directory where settings and caches are stored.
func (m *Manager) DataDir() string {
	return m.dataDir
}
