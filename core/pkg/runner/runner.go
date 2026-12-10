package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/compiler"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/pinger"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/ruleset"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

const (
	maxRefreshHours = 8760 // 1 year cap prevents time.Duration overflow in time.NewTicker (M08)
	maxLogRetention = 3650
	manualSourceID  = "manual"
)

// AppVersion is the current semantic release version of Neeo VPN.
const AppVersion = "0.7.5"

// LocalConnectionsGroup is the display group name for NaiveProxy and manually added local servers.
const LocalConnectionsGroup = "Локальные подключения"

// ModuleEntry stores a user-configured Additional Module (high priority override).
type ModuleEntry struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Source   string `json:"source,omitempty"`
	Content  string `json:"content"`
	Enabled  bool   `json:"enabled"`
	Priority int    `json:"priority"`
}

// CustomRuleEntry stores a user-configured rule or RULE-SET override inside a ConfigProfile.
type CustomRuleEntry struct {
	ID        string `json:"id"`
	Enabled   bool   `json:"enabled"`
	Type      string `json:"type"`   // RULE-SET, DOMAIN-SUFFIX, DOMAIN, DOMAIN-KEYWORD, GEOIP, IP-ASN, IP-CIDR, PROCESS-NAME
	Value     string `json:"value"`  // URL, domain, country code, ASN, CIDR, process
	Policy    string `json:"policy"` // PROXY, DIRECT, REJECT
	NoResolve bool   `json:"no_resolve,omitempty"`
}

// ConfigProfile stores a single named routing configuration (.conf + per-config overrides).
type ConfigProfile struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Source      string            `json:"source,omitempty"`
	RawCache    string            `json:"raw_cache,omitempty"`
	CustomRules []CustomRuleEntry `json:"custom_rules,omitempty"`
	LastUpdated string            `json:"last_updated,omitempty"`
}

// UserConfig stores user-supplied URLs and preferences locally (no hardcoded VPN URLs).
type UserConfig struct {
	SubscriptionURLs     []string        `json:"subscription_urls"`
	ManualNodeURIs       []string        `json:"manual_node_uris"`
	ActiveNodeID         string          `json:"active_node_id"`
	ActiveNodeName       string          `json:"active_node_name"`
	ActiveNodeSourceID   string          `json:"active_node_source_id,omitempty"`
	RoutingMode          string          `json:"routing_mode"` // "proxy" | "config" | "direct"
	Configs              []ConfigProfile `json:"configs"`
	ActiveConfigID       string          `json:"active_config_id"`
	ConfSource           string          `json:"conf_source,omitempty"`    // legacy migration field
	ConfRawCache         string          `json:"conf_raw_cache,omitempty"` // legacy migration field
	ConfRefreshHours     int             `json:"conf_refresh_hours"`
	SubRefreshHours      int             `json:"sub_refresh_hours"`
	GeoRefreshHours      int             `json:"geo_refresh_hours"`
	LogRetentionDays     int             `json:"log_retention_days"`
	DefaultPingMode      string          `json:"default_ping_mode,omitempty"` // "connect" (default), "tcp", "icmp"
	ProxyDNSServers      []string        `json:"proxy_dns_servers,omitempty"` // DNS servers used in global PROXY mode
	AllowInsecureTLS     bool            `json:"allow_insecure_tls"`          // optional user opt-in to skip TLS cert verification globally (default false)
	AutoStart            bool            `json:"auto_start"`
	AutoConnect          bool            `json:"auto_connect"`
	MinimizeToTray       bool            `json:"minimize_to_tray"`
	AutoCheckUpdates     bool            `json:"auto_check_updates"`
	UpdateCheckInterval  string          `json:"update_check_interval,omitempty"` // "daily" (default), "weekly", "monthly"
	CountryMMDBURL       string          `json:"country_mmdb_url,omitempty"`
	ASNMMDBURL           string          `json:"asn_mmdb_url,omitempty"`
	Modules              []ModuleEntry   `json:"modules"`
	SplitTunnelMode      string          `json:"split_tunnel_mode,omitempty"`
	SplitTunnelProcesses []string        `json:"split_tunnel_processes,omitempty"`
	KillSwitchEnabled    bool            `json:"kill_switch_enabled"`
	DebugMode            bool            `json:"debug_mode"`
	Theme                string          `json:"theme"` // "light" (default), "dark", "system"
	CollapsedGroups      []string        `json:"collapsed_groups,omitempty"`
	ClashAPIAddr         string          `json:"clash_api_addr,omitempty"`
}

// RuleSetCacheInfo reports cache status for a single RULE-SET URL in the UI.
type RuleSetCacheInfo struct {
	URL       string `json:"url"`
	Cached    bool   `json:"cached"`
	SizeBytes int64  `json:"size_bytes"`
}

// ConfInspection gives the UI both the raw .conf text, custom rules, and parsed structure for editing.
type ConfInspection struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Source      string             `json:"source"`
	Loaded      bool               `json:"loaded"`
	Raw         string             `json:"raw"`
	CustomRules []CustomRuleEntry  `json:"custom_rules"`
	LastUpdated string             `json:"last_updated,omitempty"`
	Parsed      *confparser.Config `json:"parsed,omitempty"`
	RuleSets    []RuleSetCacheInfo `json:"rule_sets"`
	CountryDB   bool               `json:"country_mmdb_cached"`
	ASNDB       bool               `json:"asn_mmdb_cached"`
	Warnings    []string           `json:"warnings,omitempty"`
}

// Manager coordinates user settings, resource refresh, config compilation, and tunnel lifecycle.
type Manager struct {
	mu               sync.Mutex
	dataDir          string
	orch             *engine.Orchestrator
	cache            *ruleset.CacheManager
	cfg              UserConfig
	nodes            []*subparser.Node
	lastWarnings     []string
	lastRefresh      time.Time
	confRefreshStop  context.CancelFunc
	confRefreshHours int
	subRefreshStop   context.CancelFunc
	subRefreshHours  int
	geoRefreshStop   context.CancelFunc
	geoRefreshHours  int
	logCleanupStop   context.CancelFunc
	logCleanupDays   int
	updateInfo       UpdateInfo
	updateLoopStop   context.CancelFunc
	updateLoopKey    string
	onThemeSync      func(theme string)
	onStatusSync     func(st engine.StatusSnapshot, cfg UserConfig)
	onAppExit        func()
	androidMode      bool
	androidHooks     *AndroidHooks
	prefetching      bool
	httpClient       *http.Client
	clashAPISecret   string
	configCorrupt    bool
}

// ClashAPISecret returns the per-process random Bearer secret for sing-box's Clash API (M01).
func (m *Manager) ClashAPISecret() string {
	return m.clashAPISecret
}

// NewManager creates a Manager storing caches and user_config.json under dataDir.
func NewManager(dataDir string, orch *engine.Orchestrator) (*Manager, error) {
	if dataDir == "" {
		return nil, errors.New("dataDir is required")
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir dataDir: %w", err)
	}
	if orch == nil {
		orch = engine.NewOrchestrator(nil, nil)
	}

	m := &Manager{
		dataDir:        dataDir,
		orch:           orch,
		cache:          ruleset.NewCacheManager(filepath.Join(dataDir, "rulesets")),
		clashAPISecret: GenerateSessionToken(),
		cfg: UserConfig{
			ClashAPIAddr:     "127.0.0.1:9090",
			Theme:            "light",
			RoutingMode:      string(compiler.RoutingModeProxy),
			ConfRefreshHours: 24,
			SubRefreshHours:  24,
			GeoRefreshHours:  24,
			LogRetentionDays: 7,
			DefaultPingMode:     "connect",
			ProxyDNSServers:     append([]string{}, compiler.DefaultProxyDNSServers...),
			AutoConnect:         true,
			MinimizeToTray:      true,
			AutoCheckUpdates:    true,
			UpdateCheckInterval: "daily",
			DebugMode:           true,
		},
		updateInfo: UpdateInfo{
			CurrentVersion: AppVersion,
		},
	}
	if err := m.loadConfig(); err != nil && !os.IsNotExist(err) {
		m.configCorrupt = true
		m.cfg.AutoConnect = false
		corruptMsg := fmt.Sprintf("user_config.json повреждён (%v); автоподключение приостановлено", err)
		m.lastWarnings = append(m.lastWarnings, corruptMsg)
		m.orch.Logs().Ingest("WARN", "service", corruptMsg)
	}
	m.loadNodesCache()
	m.mu.Lock()
	m.syncSchedulersLocked()
	m.mu.Unlock()
	go m.prefetchUnloadedPresets()
	if m.needsSubscriptionGroupRefresh() {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			_, _, _ = m.RefreshNodes(ctx)
		}()
	}
	return m, nil
}

// prefetchUnloadedPresets downloads preset .conf profiles (with Source set but empty RawCache)
// and configured GeoLite2 databases in the background on first launch so they are ready immediately.
func (m *Manager) prefetchUnloadedPresets() {
	m.mu.Lock()
	if m.prefetching {
		m.mu.Unlock()
		return
	}
	m.prefetching = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.prefetching = false
		m.mu.Unlock()
	}()

	cfg := m.GetConfig()
	var unloadedIDs []string
	for _, c := range cfg.Configs {
		if strings.TrimSpace(c.Source) != "" && strings.TrimSpace(c.RawCache) == "" {
			unloadedIDs = append(unloadedIDs, c.ID)
		}
	}
	geoDir := filepath.Join(m.dataDir, "geoip")
	needCountry := strings.TrimSpace(cfg.CountryMMDBURL) != "" && !fileExistsNonEmpty(filepath.Join(geoDir, "Country.mmdb"))
	needASN := strings.TrimSpace(cfg.ASNMMDBURL) != "" && !fileExistsNonEmpty(filepath.Join(geoDir, "Country-asn.mmdb"))
	if len(unloadedIDs) == 0 && !needCountry && !needASN {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	for _, id := range unloadedIDs {
		if _, err := m.RefreshConfigProfile(ctx, id); err != nil {
			m.orch.Logs().Ingest("WARN", "preset", fmt.Sprintf("prefetch config %s: %v", id, err))
		}
	}
	if needCountry || needASN {
		if warns := m.RefreshGeoDatabases(); len(warns) > 0 {
			m.orch.Logs().Ingest("WARN", "preset", "prefetch geoip: "+strings.Join(warns, "; "))
		}
	}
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
	m.mu.Lock()
	cb := m.onStatusSync
	cfg := m.cfg
	m.mu.Unlock()
	if cb != nil {
		cb(m.orch.Status(), cfg)
	}
}

// Close stops all background auto-refresh schedulers cleanly.
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.confRefreshStop != nil {
		m.confRefreshStop()
		m.confRefreshStop = nil
		m.confRefreshHours = 0
	}
	if m.subRefreshStop != nil {
		m.subRefreshStop()
		m.subRefreshStop = nil
		m.subRefreshHours = 0
	}
	if m.geoRefreshStop != nil {
		m.geoRefreshStop()
		m.geoRefreshStop = nil
		m.geoRefreshHours = 0
	}
	if m.logCleanupStop != nil {
		m.logCleanupStop()
		m.logCleanupStop = nil
		m.logCleanupDays = 0
	}
	if m.updateLoopStop != nil {
		m.updateLoopStop()
		m.updateLoopStop = nil
		m.updateLoopKey = ""
	}
}

func (m *Manager) nodesCacheFilePath() string {
	return filepath.Join(m.dataDir, "nodes_cache.json")
}

func (m *Manager) loadNodesCache() {
	data, err := os.ReadFile(m.nodesCacheFilePath())
	if err == nil && len(data) > 0 {
		var cached []*subparser.Node
		if json.Unmarshal(data, &cached) == nil && len(cached) > 0 {
			for _, n := range cached {
				if n == nil {
					continue
				}
				g := strings.TrimSpace(n.Group)
				if n.Protocol == subparser.ProtocolNaive || g == "Naive" || g == "Ручные серверы" {
					n.Group = LocalConnectionsGroup
				} else if g == "" {
					n.Group = "Подписка"
				}
			}
			m.mu.Lock()
			m.nodes = cached
			m.mu.Unlock()
			return
		}
	}
	// Fallback: parse any saved manual node URIs so they appear immediately without network fetch
	cfg := m.GetConfig()
	if len(cfg.ManualNodeURIs) == 0 {
		return
	}
	var manual []*subparser.Node
	seen := map[string]bool{}
	for _, rawURI := range cfg.ManualNodeURIs {
		rawURI = strings.TrimSpace(rawURI)
		if rawURI == "" {
			continue
		}
		if node, err := subparser.ParseNodeURI(rawURI); err == nil && !seen[node.ID] {
			seen[node.ID] = true
			node.Group = LocalConnectionsGroup
			manual = append(manual, node)
		}
	}
	if len(manual) > 0 {
		m.mu.Lock()
		m.nodes = manual
		m.mu.Unlock()
	}
}

// needsSubscriptionGroupRefresh returns true when cached subscription nodes come from an older
// cache without per-subscription group names, so startup automatically splits them by subscription.
func (m *Manager) needsSubscriptionGroupRefresh() bool {
	cfg := m.GetConfig()
	subCount := 0
	for _, u := range cfg.SubscriptionURLs {
		if strings.TrimSpace(u) != "" {
			subCount++
		}
	}
	if subCount == 0 {
		return false
	}
	nodes := m.Nodes()
	if len(nodes) == 0 {
		return true
	}
	subGroups := map[string]bool{}
	hasGenericSub := false
	for _, n := range nodes {
		if n == nil || n.Group == LocalConnectionsGroup || n.Protocol == subparser.ProtocolNaive {
			continue
		}
		g := strings.TrimSpace(n.Group)
		if g == "" || g == "Подписка" {
			hasGenericSub = true
		}
		subGroups[g] = true
	}
	if hasGenericSub {
		return true
	}
	return subCount > 1 && len(subGroups) < subCount
}

func (m *Manager) saveNodesCacheLocked() {
	data, err := json.MarshalIndent(m.nodes, "", "  ")
	if err != nil {
		return
	}
	tmp := m.nodesCacheFilePath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, m.nodesCacheFilePath())
}

func (m *Manager) configFilePath() string {
	return filepath.Join(m.dataDir, "user_config.json")
}

func (m *Manager) loadConfig() error {
	cfgPath := m.configFilePath()
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	var cfg UserConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		// M12: Preserve corrupted config file with restricted permissions and refuse silent reset.
		corruptPath := cfgPath + ".corrupt"
		_ = os.WriteFile(corruptPath, data, 0o600)
		return err
	}
	// Preserve sensible defaults when upgrading older user_config.json without newer keys.
	var rawFields map[string]json.RawMessage
	if json.Unmarshal(data, &rawFields) == nil {
		if _, ok := rawFields["minimize_to_tray"]; !ok {
			cfg.MinimizeToTray = true
		}
		if _, ok := rawFields["auto_connect"]; !ok {
			cfg.AutoConnect = true
		}
		if _, ok := rawFields["auto_check_updates"]; !ok {
			cfg.AutoCheckUpdates = true
		}
		if _, ok := rawFields["conf_refresh_hours"]; !ok {
			cfg.ConfRefreshHours = 24
		}
		if _, ok := rawFields["sub_refresh_hours"]; !ok {
			cfg.SubRefreshHours = 24
		}
		if _, ok := rawFields["geo_refresh_hours"]; !ok {
			cfg.GeoRefreshHours = 24
		}
		if _, ok := rawFields["log_retention_days"]; !ok {
			cfg.LogRetentionDays = 7
		}
	}
	if cfg.ClashAPIAddr == "" || !isLoopbackHost(cfg.ClashAPIAddr) {
		cfg.ClashAPIAddr = "127.0.0.1:9090"
	}
	if cfg.Theme == "" {
		cfg.Theme = "light"
	}
	cfg.DefaultPingMode = normalizePingMode(cfg.DefaultPingMode)
	cfg.ProxyDNSServers = normalizeProxyDNSServers(cfg.ProxyDNSServers)
	cfg.UpdateCheckInterval = normalizeUpdateInterval(cfg.UpdateCheckInterval)
	cfg.DebugMode = true
	cfg.ConfRefreshHours = clampInt(cfg.ConfRefreshHours, 0, maxRefreshHours)
	cfg.SubRefreshHours = clampInt(cfg.SubRefreshHours, 0, maxRefreshHours)
	cfg.GeoRefreshHours = clampInt(cfg.GeoRefreshHours, 0, maxRefreshHours)
	cfg.LogRetentionDays = clampInt(cfg.LogRetentionDays, 0, maxLogRetention)

	// Sanitize profile IDs on load (M10).
	for i := range cfg.Configs {
		cleanID := sanitizeConfigID(cfg.Configs[i].ID)
		if cleanID != cfg.Configs[i].ID {
			if cfg.ActiveConfigID == cfg.Configs[i].ID {
				cfg.ActiveConfigID = cleanID
			}
			cfg.Configs[i].ID = cleanID
		}
	}

	// Seamless migration from legacy single ConfSource/ConfRawCache to multi-config list.
	migrated := false
	if len(cfg.Configs) == 0 && (strings.TrimSpace(cfg.ConfSource) != "" || strings.TrimSpace(cfg.ConfRawCache) != "") {
		prof := ConfigProfile{
			ID:          fmt.Sprintf("cfg-%d", time.Now().UnixNano()),
			Name:        deriveConfigName(cfg.ConfSource),
			Source:      strings.TrimSpace(cfg.ConfSource),
			RawCache:    cfg.ConfRawCache,
			LastUpdated: time.Now().Format("02.01.2006 15:04"),
		}
		cfg.Configs = []ConfigProfile{prof}
		cfg.ActiveConfigID = prof.ID
		migrated = true
	}

	if cfg.ActiveConfigID == "" && len(cfg.Configs) > 0 {
		cfg.ActiveConfigID = cfg.Configs[0].ID
	}
	if cfg.RoutingMode == "" {
		if len(cfg.Configs) > 0 {
			cfg.RoutingMode = string(compiler.RoutingModeConfig)
		} else {
			cfg.RoutingMode = string(compiler.RoutingModeProxy)
		}
	}

	m.cfg = cfg
	if migrated {
		_ = m.saveConfigLocked()
	}
	return nil
}

func deriveConfigName(src string) string {
	src = strings.TrimSpace(src)
	if src == "" {
		return "Мой конфиг"
	}
	if u, err := url.Parse(src); err == nil && u.Path != "" {
		base := filepath.Base(u.Path)
		base = strings.TrimSuffix(base, filepath.Ext(base))
		if base != "" && base != "." && base != "/" {
			return base
		}
	}
	base := filepath.Base(src)
	base = strings.TrimSuffix(base, filepath.Ext(base))
	if base != "" && base != "." {
		return base
	}
	return "Мой конфиг"
}

func deriveSubscriptionGroupName(title, subURL string, idx int) string {
	title = strings.TrimSpace(title)
	if title != "" {
		return title
	}
	if u, err := url.Parse(strings.TrimSpace(subURL)); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return fmt.Sprintf("Подписка %d", idx)
}

func normalizePingMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "tcp":
		return "tcp"
	case "icmp":
		return "icmp"
	default:
		return "connect"
	}
}

func normalizeProxyDNSServers(servers []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, raw := range servers {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	if len(out) == 0 {
		return append([]string{}, compiler.DefaultProxyDNSServers...)
	}
	return out
}

// SaveConfig persists user settings to disk while preserving multi-config profiles when omitted.
func (m *Manager) SaveConfig(cfg UserConfig) error {
	m.mu.Lock()
	if cfg.ClashAPIAddr == "" {
		cfg.ClashAPIAddr = "127.0.0.1:9090"
	} else if !isLoopbackHost(cfg.ClashAPIAddr) {
		m.mu.Unlock()
		return fmt.Errorf("clash_api_addr должен указывать на локальный loopback-адрес (127.0.0.1 или localhost)")
	}
	if cfg.KillSwitchEnabled && runtime.GOOS == "windows" {
		m.mu.Unlock()
		return fmt.Errorf("Kill Switch (WFP) на Windows временно отключён до реализации сетевых фильтров")
	}
	if cfg.Theme == "" {
		cfg.Theme = "light"
	}
	cfg.DefaultPingMode = normalizePingMode(cfg.DefaultPingMode)
	cfg.ProxyDNSServers = normalizeProxyDNSServers(cfg.ProxyDNSServers)
	cfg.UpdateCheckInterval = normalizeUpdateInterval(cfg.UpdateCheckInterval)
	cfg.DebugMode = true
	cfg.ConfRefreshHours = clampInt(cfg.ConfRefreshHours, 0, maxRefreshHours)
	cfg.SubRefreshHours = clampInt(cfg.SubRefreshHours, 0, maxRefreshHours)
	cfg.GeoRefreshHours = clampInt(cfg.GeoRefreshHours, 0, maxRefreshHours)
	cfg.LogRetentionDays = clampInt(cfg.LogRetentionDays, 0, maxLogRetention)
	for i := range cfg.Configs {
		cleanID := sanitizeConfigID(cfg.Configs[i].ID)
		if cleanID != cfg.Configs[i].ID {
			if cfg.ActiveConfigID == cfg.Configs[i].ID {
				cfg.ActiveConfigID = cleanID
			}
			cfg.Configs[i].ID = cleanID
		}
	}
	if cfg.RoutingMode == "" {
		cfg.RoutingMode = m.cfg.RoutingMode
		if cfg.RoutingMode == "" {
			cfg.RoutingMode = string(compiler.RoutingModeConfig)
		}
	}
	// Preserve existing Configs slice if caller didn't send it (e.g., Settings or Servers save)
	if cfg.Configs == nil {
		cfg.Configs = m.cfg.Configs
	}
	if cfg.ActiveConfigID == "" {
		cfg.ActiveConfigID = m.cfg.ActiveConfigID
	}
	if cfg.ActiveNodeID == "" && m.cfg.ActiveNodeID != "" {
		cfg.ActiveNodeID = m.cfg.ActiveNodeID
		if cfg.ActiveNodeName == "" {
			cfg.ActiveNodeName = m.cfg.ActiveNodeName
		}
		if cfg.ActiveNodeSourceID == "" {
			cfg.ActiveNodeSourceID = m.cfg.ActiveNodeSourceID
		}
	} else if cfg.ActiveNodeID != "" {
		for _, n := range m.nodes {
			if n != nil && n.ID == cfg.ActiveNodeID {
				cfg.ActiveNodeSourceID = n.SourceID
				if cfg.ActiveNodeName == "" {
					cfg.ActiveNodeName = n.Name
				}
				break
			}
		}
	}
	if cfg.CollapsedGroups == nil {
		cfg.CollapsedGroups = m.cfg.CollapsedGroups
	}
	autoStartChanged := cfg.AutoStart != m.cfg.AutoStart
	m.mu.Unlock()

	// Only apply HKCU\...\Run autostart directly when NOT running as SYSTEM Windows Service
	// (when running as Windows Service, the user-session UI proxy applies HKCU autostart).
	if autoStartChanged && !IsRunningAsWindowsService() {
		if err := ApplyAutoStart(cfg.AutoStart); err != nil {
			return err
		}
	}

	m.mu.Lock()
	themeChanged := cfg.Theme != m.cfg.Theme
	cb := m.onThemeSync
	m.cfg = cfg
	m.configCorrupt = false
	err := m.saveConfigLocked()
	m.syncSchedulersLocked()
	m.mu.Unlock()

	if themeChanged && cb != nil {
		cb(cfg.Theme)
	}
	m.notifyStatus()
	return err
}

func (m *Manager) saveConfigLocked() error {
	if m.configCorrupt {
		return errors.New("user_config.json повреждён; перезапись заблокирована до явного сохранения настроек")
	}
	data, err := json.MarshalIndent(m.cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.configFilePath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.configFilePath())
}

// GetConfig returns a copy of the current UserConfig.
func (m *Manager) GetConfig() UserConfig {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := m.cfg
	if m.cfg.Configs != nil {
		cp.Configs = make([]ConfigProfile, len(m.cfg.Configs))
		copy(cp.Configs, m.cfg.Configs)
	}
	if m.cfg.CollapsedGroups != nil {
		cp.CollapsedGroups = make([]string, len(m.cfg.CollapsedGroups))
		copy(cp.CollapsedGroups, m.cfg.CollapsedGroups)
	}
	return cp
}

// SetCollapsedGroups persists the user's collapsed server group names without touching other settings.
func (m *Manager) SetCollapsedGroups(groups []string) error {
	seen := map[string]bool{}
	clean := make([]string, 0, len(groups))
	for _, g := range groups {
		g = strings.TrimSpace(g)
		if g != "" && !seen[g] {
			seen[g] = true
			clean = append(clean, g)
		}
	}
	m.mu.Lock()
	m.cfg.CollapsedGroups = clean
	err := m.saveConfigLocked()
	m.mu.Unlock()
	return err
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

	m.mu.Lock()
	m.cfg.RoutingMode = norm
	err := m.saveConfigLocked()
	m.mu.Unlock()
	if err != nil {
		return m.orch.Status(), err
	}

	st := m.orch.Status()
	if st.State == engine.StateConnected {
		m.orch.Logs().Ingest("INFO", "service", "routing mode changed to "+strings.ToUpper(norm)+", reloading tunnel")
		return m.Start(ctx)
	}
	m.notifyStatus()
	return st, nil
}

// AddConfigProfile creates a new config profile (from URL or empty/raw text), caches its resources, and persists it.
func (m *Manager) AddConfigProfile(ctx context.Context, name, source, raw string) (ConfigProfile, ConfInspection, error) {
	source = strings.TrimSpace(source)
	name = strings.TrimSpace(name)
	if name == "" {
		name = deriveConfigName(source)
	}

	if source != "" && strings.TrimSpace(raw) == "" {
		fetched, err := fetchTextSource(ctx, source)
		if err != nil {
			return ConfigProfile{}, ConfInspection{}, fmt.Errorf("не удалось загрузить конфиг (%s): %w", engine.RedactSecrets(source), err)
		}
		raw = fetched
		m.orch.Logs().Ingest("INFO", "updater", fmt.Sprintf("loaded config %q from %s (%d bytes)", name, engine.RedactSecrets(source), len(fetched)))
	}
	if strings.TrimSpace(raw) == "" {
		raw = "[General]\nmtu = 1420\ndns-server = https://1.1.1.1/dns-query\nfallback-dns-server = 1.1.1.1\n\n[Rule]\nFINAL,DIRECT\n"
	}
	parsedConf, err := confparser.Parse(raw, name)
	if err != nil {
		return ConfigProfile{}, ConfInspection{}, fmt.Errorf("ошибка синтаксиса .conf: %w", err)
	}
	if len(parsedConf.Rules) == 0 && parsedConf.Final == nil {
		return ConfigProfile{}, ConfInspection{}, errors.New("файл конфига не содержит ни одного правила или директивы FINAL")
	}

	prof := ConfigProfile{
		ID:          fmt.Sprintf("cfg-%d", time.Now().UnixNano()),
		Name:        name,
		Source:      source,
		RawCache:    raw,
		LastUpdated: time.Now().Format("02.01.2006 15:04"),
	}

	m.mu.Lock()
	m.cfg.Configs = append(m.cfg.Configs, prof)
	if m.cfg.ActiveConfigID == "" {
		m.cfg.ActiveConfigID = prof.ID
	}
	err = m.saveConfigLocked()
	m.mu.Unlock()
	if err != nil {
		return ConfigProfile{}, ConfInspection{}, err
	}

	warnings := m.refreshProfileRuleSets(prof)
	insp := m.InspectConfByID(prof.ID)
	insp.Warnings = append(insp.Warnings, warnings...)
	return prof, insp, nil
}

// SelectConfigProfile switches the active config profile and reloads the tunnel if connected in CONFIG mode.
func (m *Manager) SelectConfigProfile(ctx context.Context, id string) (engine.StatusSnapshot, error) {
	m.mu.Lock()
	found := false
	var chosenName string
	for _, c := range m.cfg.Configs {
		if c.ID == id {
			found = true
			chosenName = c.Name
			break
		}
	}
	if !found {
		m.mu.Unlock()
		return m.orch.Status(), errors.New("конфиг не найден")
	}
	m.cfg.ActiveConfigID = id
	routingMode := m.cfg.RoutingMode
	err := m.saveConfigLocked()
	m.mu.Unlock()
	if err != nil {
		return m.orch.Status(), err
	}

	st := m.orch.Status()
	if st.State == engine.StateConnected && routingMode == string(compiler.RoutingModeConfig) {
		m.orch.Logs().Ingest("INFO", "service", fmt.Sprintf("active config switched to %q, reloading tunnel", chosenName))
		return m.Start(ctx)
	}
	m.notifyStatus()
	return st, nil
}

// UpdateConfigProfile saves edits to a specific config profile (name, source, raw text, custom rules)
// and downloads any newly added RULE-SETs into local cache.
func (m *Manager) UpdateConfigProfile(ctx context.Context, updated ConfigProfile) (ConfInspection, error) {
	if strings.TrimSpace(updated.ID) == "" {
		return ConfInspection{}, errors.New("config id is required")
	}
	if strings.TrimSpace(updated.RawCache) != "" {
		if _, err := confparser.Parse(updated.RawCache, updated.Name); err != nil {
			return ConfInspection{}, fmt.Errorf("ошибка синтаксиса .conf: %w", err)
		}
	}
	if strings.TrimSpace(updated.Name) == "" {
		updated.Name = deriveConfigName(updated.Source)
	}
	updated.LastUpdated = time.Now().Format("02.01.2006 15:04")

	m.mu.Lock()
	idx := -1
	for i := range m.cfg.Configs {
		if m.cfg.Configs[i].ID == updated.ID {
			idx = i
			break
		}
	}
	if idx < 0 {
		m.mu.Unlock()
		return ConfInspection{}, errors.New("конфиг не найден")
	}
	if strings.TrimSpace(updated.RawCache) == "" {
		updated.RawCache = m.cfg.Configs[idx].RawCache
	}
	m.cfg.Configs[idx] = updated
	err := m.saveConfigLocked()
	m.mu.Unlock()
	if err != nil {
		return ConfInspection{}, err
	}

	warnings := m.refreshProfileRuleSets(updated)
	insp := m.InspectConfByID(updated.ID)
	insp.Warnings = append(insp.Warnings, warnings...)
	return insp, nil
}

// RefreshConfigProfile re-downloads a config from its Source URL (preserving CustomRules!) and refreshes RULE-SETs.
func (m *Manager) RefreshConfigProfile(ctx context.Context, id string) (ConfInspection, error) {
	cfg := m.GetConfig()
	if id == "" {
		id = cfg.ActiveConfigID
	}
	var prof *ConfigProfile
	for i := range cfg.Configs {
		if cfg.Configs[i].ID == id {
			c := cfg.Configs[i]
			prof = &c
			break
		}
	}
	if prof == nil {
		return ConfInspection{}, errors.New("конфиг не найден")
	}

	if src := strings.TrimSpace(prof.Source); src != "" {
		fetched, err := fetchTextSource(ctx, src)
		if err != nil {
			return m.InspectConfByID(prof.ID), fmt.Errorf("не удалось загрузить .conf (%s): %w", engine.RedactSecrets(src), err)
		}
		parsedConf, err := confparser.Parse(fetched, prof.Name)
		if err != nil {
			return m.InspectConfByID(prof.ID), fmt.Errorf("ошибка парсинга .conf: %w", err)
		}
		if len(parsedConf.Rules) == 0 && parsedConf.Final == nil {
			return m.InspectConfByID(prof.ID), errors.New("обновлённый .conf не содержит правил или FINAL; предыдущая версия сохранена")
		}
		prof.RawCache = fetched
		prof.LastUpdated = time.Now().Format("02.01.2006 15:04")

		m.mu.Lock()
		for i := range m.cfg.Configs {
			if m.cfg.Configs[i].ID == prof.ID {
				m.cfg.Configs[i].RawCache = fetched
				m.cfg.Configs[i].LastUpdated = prof.LastUpdated
				break
			}
		}
		_ = m.saveConfigLocked()
		m.mu.Unlock()
		m.orch.Logs().Ingest("INFO", "updater", fmt.Sprintf("refreshed config %q from %s (%d bytes)", prof.Name, engine.RedactSecrets(src), len(fetched)))
	}

	warnings := m.refreshProfileRuleSets(*prof)
	m.mu.Lock()
	m.lastWarnings = warnings
	m.lastRefresh = time.Now().UTC()
	m.mu.Unlock()

	insp := m.InspectConfByID(prof.ID)
	insp.Warnings = append(insp.Warnings, warnings...)
	return insp, nil
}

// DeleteConfigProfile deletes a saved config profile.
func (m *Manager) DeleteConfigProfile(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	next := make([]ConfigProfile, 0, len(m.cfg.Configs))
	for _, c := range m.cfg.Configs {
		if c.ID != id {
			next = append(next, c)
		}
	}
	m.cfg.Configs = next
	if m.cfg.ActiveConfigID == id {
		if len(next) > 0 {
			m.cfg.ActiveConfigID = next[0].ID
		} else {
			m.cfg.ActiveConfigID = ""
		}
	}
	return m.saveConfigLocked()
}

func (m *Manager) refreshProfileRuleSets(prof ConfigProfile) []string {
	var warnings []string
	seen := map[string]bool{}
	var urls []string

	for _, cr := range prof.CustomRules {
		if cr.Enabled && strings.EqualFold(cr.Type, "RULE-SET") {
			u := strings.TrimSpace(cr.Value)
			if u != "" && !seen[u] {
				seen[u] = true
				urls = append(urls, u)
			}
		}
	}
	if strings.TrimSpace(prof.RawCache) != "" {
		if parsed, err := confparser.Parse(prof.RawCache, prof.Name); err == nil {
			merged := confparser.Merge(parsed, nil)
			for _, u := range merged.RuleSetURLs {
				if u != "" && !seen[u] {
					seen[u] = true
					urls = append(urls, u)
				}
			}
		}
	}

	for _, rsURL := range urls {
		_, stats, _, err := m.cache.Refresh(rsURL, false)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("RULE-SET %s: %v", rsURL, err))
			m.orch.Logs().Ingest("WARN", "updater", fmt.Sprintf("rule-set refresh failed %s: %v", rsURL, err))
		} else {
			m.orch.Logs().Ingest("INFO", "updater", fmt.Sprintf("cached rule-set %s (%d rules)", rsURL, stats.Total()))
		}
	}
	return warnings
}

// RefreshGeoDatabases downloads Country.mmdb and Country-asn.mmdb if URLs are set.
func (m *Manager) RefreshGeoDatabases() []string {
	cfg := m.GetConfig()
	var warnings []string
	if u := strings.TrimSpace(cfg.CountryMMDBURL); u != "" {
		dst := filepath.Join(m.dataDir, "geoip", "Country.mmdb")
		if _, err := m.cache.RefreshMMDB(u, dst, false); err != nil {
			warnings = append(warnings, fmt.Sprintf("Country.mmdb: %v", err))
		} else {
			m.orch.Logs().Ingest("INFO", "updater", "downloaded GeoLite2 Country.mmdb")
		}
	}
	if u := strings.TrimSpace(cfg.ASNMMDBURL); u != "" {
		dst := filepath.Join(m.dataDir, "geoip", "Country-asn.mmdb")
		if _, err := m.cache.RefreshMMDB(u, dst, false); err != nil {
			warnings = append(warnings, fmt.Sprintf("Country-asn.mmdb: %v", err))
		} else {
			m.orch.Logs().Ingest("INFO", "updater", "downloaded GeoLite2 Country-asn.mmdb")
		}
	}
	return warnings
}

// Status returns the current engine status and warnings.
func (m *Manager) Status() (engine.StatusSnapshot, []string, time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w := append([]string{}, m.lastWarnings...)
	return m.orch.Status(), w, m.lastRefresh
}

// Logs returns the latest categorized Proxy, DNS, and System logs.
func (m *Manager) Logs() engine.LogSnapshot {
	return m.orch.Logs().Snapshot()
}

// ClearLogs empties all in-memory log buffers.
func (m *Manager) ClearLogs() {
	m.orch.Logs().Clear()
}

// DebugReport returns a sanitized diagnostic bundle of active configs and logs.
func (m *Manager) DebugReport() string {
	return m.orch.DebugReport()
}

// DataDir returns the directory where settings and caches are stored.
func (m *Manager) DataDir() string {
	return m.dataDir
}

// Nodes returns the currently loaded proxy nodes.
func (m *Manager) Nodes() []*subparser.Node {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*subparser.Node, len(m.nodes))
	copy(out, m.nodes)
	return out
}

// PingNodes measures latency to all currently loaded nodes using TCP, ICMP, or CONNECT.
// PingNodes tests all loaded nodes concurrently.
func (m *Manager) PingNodes(ctx context.Context, mode pinger.Mode) []pinger.Result {
	return m.PingNodesByIDs(ctx, mode, nil)
}

// PingNodesByIDs tests either all loaded nodes (when nodeIDs is empty) or only the specified node IDs.
func (m *Manager) PingNodesByIDs(ctx context.Context, mode pinger.Mode, nodeIDs []string) []pinger.Result {
	nodes := m.Nodes()
	if len(nodeIDs) > 0 {
		wanted := make(map[string]bool, len(nodeIDs))
		for _, id := range nodeIDs {
			id = strings.TrimSpace(id)
			if id != "" {
				wanted[id] = true
			}
		}
		var filtered []*subparser.Node
		for _, n := range nodes {
			if n != nil && wanted[n.ID] {
				filtered = append(filtered, n)
			}
		}
		nodes = filtered
	}
	return pinger.PingAll(ctx, nodes, mode, 6)
}

// InspectConf returns the currently active config profile inspection.
func (m *Manager) InspectConf() ConfInspection {
	return m.InspectConfByID("")
}

// InspectConfByID inspects a specific config profile (or the active one if id is empty).
func (m *Manager) InspectConfByID(id string) ConfInspection {
	cfg := m.GetConfig()
	if id == "" {
		id = cfg.ActiveConfigID
	}

	insp := ConfInspection{}
	if _, err := os.Stat(filepath.Join(m.dataDir, "geoip", "Country.mmdb")); err == nil {
		insp.CountryDB = true
	}
	if _, err := os.Stat(filepath.Join(m.dataDir, "geoip", "Country-asn.mmdb")); err == nil {
		insp.ASNDB = true
	}

	var prof *ConfigProfile
	for i := range cfg.Configs {
		if cfg.Configs[i].ID == id {
			c := cfg.Configs[i]
			prof = &c
			break
		}
	}
	if prof == nil && len(cfg.Configs) > 0 {
		c := cfg.Configs[0]
		prof = &c
	}
	if prof == nil {
		return insp
	}

	insp.ID = prof.ID
	insp.Name = prof.Name
	insp.Source = prof.Source
	insp.Raw = prof.RawCache
	insp.CustomRules = prof.CustomRules
	insp.LastUpdated = prof.LastUpdated
	insp.Loaded = strings.TrimSpace(prof.RawCache) != "" || len(prof.CustomRules) > 0

	seen := map[string]bool{}
	addRS := func(rsURL string) {
		if rsURL == "" || seen[rsURL] {
			return
		}
		seen[rsURL] = true
		info := RuleSetCacheInfo{URL: rsURL}
		if st, err := os.Stat(m.cache.PathForURL(rsURL)); err == nil {
			info.Cached = true
			info.SizeBytes = st.Size()
		}
		insp.RuleSets = append(insp.RuleSets, info)
	}

	for _, cr := range prof.CustomRules {
		if strings.EqualFold(cr.Type, "RULE-SET") {
			addRS(strings.TrimSpace(cr.Value))
		}
	}

	if strings.TrimSpace(prof.RawCache) != "" {
		parsed, err := confparser.Parse(prof.RawCache, prof.Name)
		if err != nil {
			insp.Warnings = append(insp.Warnings, err.Error())
		} else {
			insp.Parsed = parsed
			insp.Warnings = append(insp.Warnings, parsed.Warnings...)
			for _, r := range parsed.Rules {
				if r.Type == confparser.RuleRuleSet {
					addRS(r.Value)
				}
			}
		}
	}
	return insp
}

// SaveRawConf validates and saves manually edited .conf content into the active config profile.
func (m *Manager) SaveRawConf(raw string) (ConfInspection, error) {
	cfg := m.GetConfig()
	if cfg.ActiveConfigID == "" {
		_, insp, err := m.AddConfigProfile(context.Background(), "Мой конфиг", "", raw)
		return insp, err
	}
	for _, c := range cfg.Configs {
		if c.ID == cfg.ActiveConfigID {
			c.RawCache = raw
			return m.UpdateConfigProfile(context.Background(), c)
		}
	}
	_, insp, err := m.AddConfigProfile(context.Background(), "Мой конфиг", "", raw)
	return insp, err
}

// RefreshConfAndResources refreshes the active config profile and GeoLite2 databases.
func (m *Manager) RefreshConfAndResources(ctx context.Context) (ConfInspection, error) {
	geoWarns := m.RefreshGeoDatabases()
	cfg := m.GetConfig()
	if cfg.ActiveConfigID != "" {
		insp, err := m.RefreshConfigProfile(ctx, cfg.ActiveConfigID)
		insp.Warnings = append(insp.Warnings, geoWarns...)
		return insp, err
	}
	insp := m.InspectConf()
	insp.Warnings = append(insp.Warnings, geoWarns...)
	return insp, nil
}

// RefreshNodes downloads all configured SubscriptionURLs and parses ManualNodeURIs.
// Per-subscription cached nodes are preserved on transient HTTP/network failures (H10).
func (m *Manager) RefreshNodes(ctx context.Context) ([]*subparser.Node, []string, error) {
	cfg := m.GetConfig()
	prevNodes := m.Nodes()
	prevBySource := map[string][]*subparser.Node{}
	for _, n := range prevNodes {
		if n == nil || n.SourceID == "" {
			continue
		}
		prevBySource[n.SourceID] = append(prevBySource[n.SourceID], n)
	}

	var (
		allNodes []*subparser.Node
		warnings []string
		seenID   = map[string]bool{}
	)

	client := m.httpClient
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	type fetchedSub struct {
		sourceID string
		baseName string
		nodes    []*subparser.Node
	}
	var fetched []fetchedSub
	baseTotals := map[string]int{}
	subIndex := 0
	for _, subURL := range cfg.SubscriptionURLs {
		subURL = strings.TrimSpace(subURL)
		if subURL == "" {
			continue
		}
		subIndex++
		srcID := subscriptionSourceID(subURL)
		safeURL := engine.RedactSecrets(subURL)
		preserveCached := func(reason string) {
			warnings = append(warnings, reason)
			if cached := prevBySource[srcID]; len(cached) > 0 {
				baseName := cached[0].Group
				if baseName == "" || baseName == LocalConnectionsGroup {
					baseName = fmt.Sprintf("Подписка %d", subIndex)
				}
				baseTotals[baseName]++
				fetched = append(fetched, fetchedSub{sourceID: srcID, baseName: baseName, nodes: cached})
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, subURL, nil)
		if err != nil {
			preserveCached(fmt.Sprintf("subscription %s: %v", safeURL, err))
			continue
		}
		req.Header.Set("User-Agent", "NeeoVPN/0.2 (Windows)")
		resp, err := client.Do(req)
		if err != nil {
			preserveCached(fmt.Sprintf("fetch subscription %s: %v", safeURL, err))
			continue
		}
		const maxSubBytes = 8 << 20
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxSubBytes+1))
		resp.Body.Close()
		if readErr != nil {
			preserveCached(fmt.Sprintf("read subscription %s: %v", safeURL, readErr))
			continue
		}
		if len(body) > maxSubBytes {
			preserveCached(fmt.Sprintf("subscription %s exceeds size limit", safeURL))
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			preserveCached(fmt.Sprintf("subscription %s returned HTTP %d", safeURL, resp.StatusCode))
			continue
		}
		sub, err := subparser.ParseSubscription(resp.Header, body)
		if err != nil {
			preserveCached(fmt.Sprintf("parse subscription %s: %v", safeURL, err))
			continue
		}
		warnings = append(warnings, sub.Warnings...)
		baseName := deriveSubscriptionGroupName(sub.Title, subURL, subIndex)
		if strings.EqualFold(baseName, LocalConnectionsGroup) {
			baseName = fmt.Sprintf("Подписка %d", subIndex)
		}
		baseTotals[baseName]++
		fetched = append(fetched, fetchedSub{sourceID: srcID, baseName: baseName, nodes: sub.Nodes})
	}

	baseOrdinals := map[string]int{}
	for _, item := range fetched {
		groupName := item.baseName
		if baseTotals[item.baseName] > 1 {
			baseOrdinals[item.baseName]++
			groupName = fmt.Sprintf("%s #%d", item.baseName, baseOrdinals[item.baseName])
		}
		for _, n := range item.nodes {
			if !seenID[n.ID] {
				seenID[n.ID] = true
				n.SourceID = item.sourceID
				if n.Protocol == subparser.ProtocolNaive {
					n.Group = LocalConnectionsGroup
				} else {
					n.Group = groupName
				}
				allNodes = append(allNodes, n)
			}
		}
	}

	for _, rawURI := range cfg.ManualNodeURIs {
		rawURI = strings.TrimSpace(rawURI)
		if rawURI == "" {
			continue
		}
		node, err := subparser.ParseNodeURI(rawURI)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("manual node skipped: %v", err))
			continue
		}
		if !seenID[node.ID] {
			seenID[node.ID] = true
			node.SourceID = manualSourceID
			node.Group = LocalConnectionsGroup
			allNodes = append(allNodes, node)
		}
	}

	if len(allNodes) == 0 {
		m.mu.Lock()
		m.lastWarnings = warnings
		m.mu.Unlock()
		return nil, warnings, errors.New("нет доступных серверов (добавьте ссылку на подписку или ручной узел)")
	}

	m.mu.Lock()
	m.nodes = allNodes
	m.lastWarnings = warnings
	// Keep the user's last selected node pinned within the SAME source (H10).
	if m.cfg.ActiveNodeID != "" || m.cfg.ActiveNodeName != "" {
		if matched := selectNode(allNodes, m.cfg.ActiveNodeID, m.cfg.ActiveNodeName, m.cfg.ActiveNodeSourceID); matched != nil {
			if matched.ID != m.cfg.ActiveNodeID || matched.Name != m.cfg.ActiveNodeName || matched.SourceID != m.cfg.ActiveNodeSourceID {
				m.cfg.ActiveNodeID = matched.ID
				m.cfg.ActiveNodeName = matched.Name
				m.cfg.ActiveNodeSourceID = matched.SourceID
				_ = m.saveConfigLocked()
			}
		}
	}
	m.saveNodesCacheLocked()
	m.mu.Unlock()
	m.notifyStatus()

	return allNodes, warnings, nil
}

// Start connects the VPN using the selected RoutingMode ("proxy" / "config" / "direct")
// and cached .conf / RULE-SET / MMDB resources.
func (m *Manager) Start(ctx context.Context) (engine.StatusSnapshot, error) {
	cfg := m.GetConfig()

	nodes := m.Nodes()
	if len(nodes) == 0 {
		var err error
		nodes, _, err = m.RefreshNodes(ctx)
		if err != nil {
			return m.orch.Status(), err
		}
	}

	activeNode := selectNode(nodes, cfg.ActiveNodeID, cfg.ActiveNodeName, cfg.ActiveNodeSourceID)
	if activeNode == nil {
		return m.orch.Status(), errors.New("выбранный сервер недоступен (обновите подписку или выберите другой сервер)")
	}
	// Persist the selected node and its source so restarts and updates never silently switch operator (H10).
	if activeNode.ID != cfg.ActiveNodeID || activeNode.Name != cfg.ActiveNodeName || activeNode.SourceID != cfg.ActiveNodeSourceID {
		m.mu.Lock()
		m.cfg.ActiveNodeID = activeNode.ID
		m.cfg.ActiveNodeName = activeNode.Name
		m.cfg.ActiveNodeSourceID = activeNode.SourceID
		_ = m.saveConfigLocked()
		m.mu.Unlock()
	}

	compileInput, warnings, err := m.prepareCompileInput(ctx, cfg, activeNode)
	if err != nil {
		return m.orch.Status(), err
	}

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

	st, err := m.orch.Start(ctx, compileInput, ksEnable)
	if err != nil {
		if hooks != nil && hooks.AfterStop != nil {
			hooks.AfterStop()
		}
		m.notifyStatus()
		return st, err
	}

	m.mu.Lock()
	m.lastWarnings = warnings
	m.syncSchedulersLocked()
	m.mu.Unlock()

	m.notifyStatus()
	log.Printf("[neeo] connected node=%q protocol=%s mode=%s xray_bridge=%v debug=%v warnings=%d",
		st.ActiveNodeName, activeNode.Protocol, cfg.RoutingMode, st.XrayBridgeActive, cfg.DebugMode, len(warnings))
	return st, nil
}

// AutoConnectIfEnabled starts the VPN tunnel on app launch if auto_connect is enabled,
// the tunnel is currently disconnected, and at least one server node is already available.
func (m *Manager) AutoConnectIfEnabled(ctx context.Context) (bool, error) {
	m.mu.Lock()
	corrupt := m.configCorrupt
	m.mu.Unlock()
	if corrupt {
		return false, nil
	}
	cfg := m.GetConfig()
	if !cfg.AutoConnect {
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
	_, err := m.Start(ctx)
	return true, err
}

// Stop disconnects the tunnel cleanly.
func (m *Manager) Stop() (engine.StatusSnapshot, error) {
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

func (m *Manager) syncSchedulersLocked() {
	// 1. Periodic .conf / RULE-SET auto-refresh
	if m.cfg.ConfRefreshHours != m.confRefreshHours {
		if m.confRefreshStop != nil {
			m.confRefreshStop()
			m.confRefreshStop = nil
		}
		m.confRefreshHours = m.cfg.ConfRefreshHours
		if h := clampInt(m.cfg.ConfRefreshHours, 0, maxRefreshHours); h > 0 {
			loopCtx, cancel := context.WithCancel(context.Background())
			m.confRefreshStop = cancel
			go func() {
				ticker := time.NewTicker(time.Duration(h) * time.Hour)
				defer ticker.Stop()
				for {
					select {
					case <-loopCtx.Done():
						return
					case <-ticker.C:
						m.orch.Logs().Ingest("INFO", "updater", fmt.Sprintf("periodic config refresh triggered (every %dh)", h))
						if _, err := m.RefreshConfAndResources(loopCtx); err != nil {
							m.orch.Logs().Ingest("WARN", "updater", "periodic config refresh failed: "+err.Error())
							continue
						}
						st := m.orch.Status()
						cfg := m.GetConfig()
						if st.State == engine.StateConnected && strings.EqualFold(cfg.RoutingMode, string(compiler.RoutingModeConfig)) {
							if _, err := m.Start(loopCtx); err != nil {
								m.orch.Logs().Ingest("WARN", "updater", "hot reload after config refresh failed: "+err.Error())
							}
						}
					}
				}
			}()
		}
	}

	// 2. Periodic subscriptions auto-refresh (all subscription URLs)
	if m.cfg.SubRefreshHours != m.subRefreshHours {
		if m.subRefreshStop != nil {
			m.subRefreshStop()
			m.subRefreshStop = nil
		}
		m.subRefreshHours = m.cfg.SubRefreshHours
		if h := clampInt(m.cfg.SubRefreshHours, 0, maxRefreshHours); h > 0 {
			loopCtx, cancel := context.WithCancel(context.Background())
			m.subRefreshStop = cancel
			go func() {
				ticker := time.NewTicker(time.Duration(h) * time.Hour)
				defer ticker.Stop()
				for {
					select {
					case <-loopCtx.Done():
						return
					case <-ticker.C:
						m.orch.Logs().Ingest("INFO", "updater", fmt.Sprintf("periodic subscription refresh triggered (every %dh)", h))
						if nodes, _, err := m.RefreshNodes(loopCtx); err != nil {
							m.orch.Logs().Ingest("WARN", "updater", "periodic subscription refresh failed: "+err.Error())
						} else {
							m.orch.Logs().Ingest("INFO", "updater", fmt.Sprintf("subscriptions refreshed: %d nodes", len(nodes)))
						}
					}
				}
			}()
		}
	}

	// 3. Periodic GeoLite2 (Country & ASN) auto-refresh
	if m.cfg.GeoRefreshHours != m.geoRefreshHours {
		if m.geoRefreshStop != nil {
			m.geoRefreshStop()
			m.geoRefreshStop = nil
		}
		m.geoRefreshHours = m.cfg.GeoRefreshHours
		if h := clampInt(m.cfg.GeoRefreshHours, 0, maxRefreshHours); h > 0 {
			loopCtx, cancel := context.WithCancel(context.Background())
			m.geoRefreshStop = cancel
			go func() {
				ticker := time.NewTicker(time.Duration(h) * time.Hour)
				defer ticker.Stop()
				for {
					select {
					case <-loopCtx.Done():
						return
					case <-ticker.C:
						m.orch.Logs().Ingest("INFO", "updater", fmt.Sprintf("periodic GeoLite2 refresh triggered (every %dh)", h))
						warns := m.RefreshGeoDatabases()
						if len(warns) > 0 {
							m.orch.Logs().Ingest("WARN", "updater", "periodic GeoLite2 refresh warnings: "+strings.Join(warns, "; "))
						}
						st := m.orch.Status()
						cfg := m.GetConfig()
						if st.State == engine.StateConnected && strings.EqualFold(cfg.RoutingMode, string(compiler.RoutingModeConfig)) {
							if _, err := m.Start(loopCtx); err != nil {
								m.orch.Logs().Ingest("WARN", "updater", "hot reload after GeoLite2 refresh failed: "+err.Error())
							}
						}
					}
				}
			}()
		}
	}

	// 4. Periodic GitHub Releases update check (enabled by default; daily / weekly / monthly)
	wantUpdateKey := "off"
	if m.cfg.AutoCheckUpdates {
		wantUpdateKey = normalizeUpdateInterval(m.cfg.UpdateCheckInterval)
	}
	if wantUpdateKey != m.updateLoopKey {
		if m.updateLoopStop != nil {
			m.updateLoopStop()
			m.updateLoopStop = nil
		}
		m.updateLoopKey = wantUpdateKey
		if wantUpdateKey != "off" {
			period := updateIntervalDuration(wantUpdateKey)
			loopCtx, cancel := context.WithCancel(context.Background())
			m.updateLoopStop = cancel
			go func() {
				initial := time.NewTimer(3 * time.Second)
				defer initial.Stop()
				select {
				case <-loopCtx.Done():
					return
				case <-initial.C:
					m.CheckForUpdates(loopCtx)
				}
				ticker := time.NewTicker(period)
				defer ticker.Stop()
				for {
					select {
					case <-loopCtx.Done():
						return
					case <-ticker.C:
						m.CheckForUpdates(loopCtx)
					}
				}
			}()
		}
	}

	// 5. Periodic log retention cleanup (default: 7 days; checks hourly)
	if m.cfg.LogRetentionDays != m.logCleanupDays {
		if m.logCleanupStop != nil {
			m.logCleanupStop()
			m.logCleanupStop = nil
		}
		m.logCleanupDays = m.cfg.LogRetentionDays
		if days := m.cfg.LogRetentionDays; days > 0 {
			loopCtx, cancel := context.WithCancel(context.Background())
			m.logCleanupStop = cancel
			go func() {
				m.pruneOldLogs(days)
				ticker := time.NewTicker(1 * time.Hour)
				defer ticker.Stop()
				for {
					select {
					case <-loopCtx.Done():
						return
					case <-ticker.C:
						m.pruneOldLogs(days)
					}
				}
			}()
		}
	}
}

func (m *Manager) pruneOldLogs(days int) {
	if days <= 0 {
		return
	}
	cutoff := time.Now().AddDate(0, 0, -days)
	if removed := m.orch.Logs().PruneOlderThan(cutoff); removed > 0 {
		m.orch.Logs().Ingest("INFO", "service", fmt.Sprintf("auto-cleaned %d log entries older than %d days", removed, days))
	}
	logsDir := filepath.Join(m.dataDir, "logs")
	entries, err := os.ReadDir(logsDir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		info, err := ent.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(logsDir, ent.Name()))
		}
	}
}

func customRulesToParserRules(custom []CustomRuleEntry) []confparser.Rule {
	var out []confparser.Rule
	for _, cr := range custom {
		if !cr.Enabled {
			continue
		}
		val := strings.TrimSpace(cr.Value)
		if val == "" {
			continue
		}
		t := confparser.RuleType(strings.ToUpper(strings.TrimSpace(cr.Type)))
		pol := confparser.Policy(strings.ToUpper(strings.TrimSpace(cr.Policy)))
		if pol != confparser.PolicyDIRECT && pol != confparser.PolicyREJECT {
			pol = confparser.PolicyPROXY
		}
		out = append(out, confparser.Rule{
			Type:      t,
			Value:     val,
			Policy:    pol,
			NoResolve: cr.NoResolve,
			Source:    "config-override",
		})
	}
	return out
}

func (m *Manager) prepareCompileInput(ctx context.Context, cfg UserConfig, activeNode *subparser.Node) (compiler.CompileInput, []string, error) {
	var warnings []string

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

	// If mode is PROXY or DIRECT, bypass .conf & modules completely!
	if mode == compiler.RoutingModeProxy || mode == compiler.RoutingModeDirect {
		return compiler.CompileInput{
			ActiveNode:      activeNode,
			RoutingMode:      mode,
			Merged:           &confparser.MergedConfig{BaseName: string(mode)},
			ProxyDNSServers:  cfg.ProxyDNSServers,
			AllowInsecureTLS: cfg.AllowInsecureTLS,
			ClashAPIAddr:     cfg.ClashAPIAddr,
			ClashAPISecret:   m.clashAPISecret,
			CacheFilePath:    filepath.Join(m.dataDir, "cache.db"),
			DebugMode:       true,
			AndroidMode:     isAndroid,
			SystemDNSServer: sysDNS,
			SplitTunnel: compiler.SplitTunnelConfig{
				Mode:         splitMode,
				ProcessNames: cfg.SplitTunnelProcesses,
			},
		}, warnings, nil
	}

	// CONFIG mode: locate the active ConfigProfile
	var activeProf *ConfigProfile
	for i := range cfg.Configs {
		if cfg.Configs[i].ID == cfg.ActiveConfigID {
			c := cfg.Configs[i]
			activeProf = &c
			break
		}
	}
	if activeProf == nil && len(cfg.Configs) > 0 {
		c := cfg.Configs[0]
		activeProf = &c
	}

	baseRaw := "[General]\nmtu = 1420\n[Rule]\nFINAL,PROXY\n"
	baseName := "Без конфига (Весь трафик)"
	var customRules []confparser.Rule

	if activeProf != nil {
		baseName = activeProf.Name
		customRules = customRulesToParserRules(activeProf.CustomRules)
		if strings.TrimSpace(activeProf.RawCache) != "" {
			baseRaw = activeProf.RawCache
		} else if strings.TrimSpace(activeProf.Source) != "" {
			fetched, err := fetchTextSource(ctx, activeProf.Source)
			if err != nil {
				return compiler.CompileInput{}, warnings, fmt.Errorf("не удалось загрузить .conf %s: %w", activeProf.Source, err)
			}
			baseRaw = fetched
			m.mu.Lock()
			for i := range m.cfg.Configs {
				if m.cfg.Configs[i].ID == activeProf.ID {
					m.cfg.Configs[i].RawCache = fetched
					m.cfg.Configs[i].LastUpdated = time.Now().Format("02.01.2006 15:04")
					break
				}
			}
			_ = m.saveConfigLocked()
			m.mu.Unlock()
		}
	}

	baseCfg, err := confparser.Parse(baseRaw, "base")
	if err != nil {
		return compiler.CompileInput{}, warnings, fmt.Errorf("ошибка парсинга .conf: %w", err)
	}
	baseCfg.Name = baseName
	// Prepend per-config custom rules (from visual RULE-SET/Rules constructor) before base .conf rules.
	if len(customRules) > 0 {
		baseCfg.Rules = append(customRules, baseCfg.Rules...)
	}

	// 2. Parse enabled Additional Modules (highest priority override)
	var modules []*confparser.Module
	for _, mod := range cfg.Modules {
		if !mod.Enabled {
			continue
		}
		content := mod.Content
		if strings.TrimSpace(content) == "" && strings.TrimSpace(mod.Source) != "" {
			if fetched, err := fetchTextSource(ctx, mod.Source); err == nil {
				content = fetched
			} else {
				warnings = append(warnings, fmt.Sprintf("модуль %q не загружен: %v", mod.Name, err))
				continue
			}
		}
		parsed, err := confparser.Parse(content, "module:"+mod.Name)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("ошибка модуля %q: %v", mod.Name, err))
			continue
		}
		modules = append(modules, &confparser.Module{
			ID:       mod.ID,
			Name:     mod.Name,
			Enabled:  true,
			Priority: mod.Priority,
			Config:   parsed,
		})
	}

	merged := confparser.Merge(baseCfg, modules)
	warnings = append(warnings, merged.Warnings...)

	// 3. Use cached RULE-SETs; only download if missing from disk cache.
	ruleSetPaths := make(map[string]string, len(merged.RuleSetURLs))
	for _, rsURL := range merged.RuleSetURLs {
		cachedPath := m.cache.PathForURL(rsURL)
		if _, err := os.Stat(cachedPath); err == nil {
			ruleSetPaths[rsURL] = cachedPath
			continue
		}
		p, stats, _, err := m.cache.Refresh(rsURL, false)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("RULE-SET пропущен (%s): %v", rsURL, err))
			continue
		}
		m.orch.Logs().Ingest("INFO", "updater", fmt.Sprintf("cached rule-set %s (%d rules)", rsURL, stats.Total()))
		ruleSetPaths[rsURL] = p
	}

	// 4. Prepare GeoIP (Country.mmdb) & ASN (Country-asn.mmdb) rule-sets
	geoIPPaths := map[string]string{}
	asnPaths := map[string]string{}
	var wantedCountries, wantedASNs []string
	seenCC, seenASN := map[string]bool{}, map[string]bool{}
	for _, r := range merged.Rules {
		switch r.Type {
		case confparser.RuleGeoIP:
			cc := strings.ToUpper(strings.TrimSpace(r.Value))
			if cc != "" && !seenCC[cc] {
				seenCC[cc] = true
				wantedCountries = append(wantedCountries, cc)
			}
		case confparser.RuleIPASN:
			asn := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(r.Value)), "AS")
			if asn != "" && !seenASN[asn] {
				seenASN[asn] = true
				wantedASNs = append(wantedASNs, asn)
			}
		}
	}

	if len(wantedCountries) > 0 {
		mmdbPath := filepath.Join(m.dataDir, "geoip", "Country.mmdb")
		if _, err := os.Stat(mmdbPath); err != nil && strings.TrimSpace(cfg.CountryMMDBURL) != "" {
			if _, err := m.cache.RefreshMMDB(cfg.CountryMMDBURL, mmdbPath, false); err != nil {
				warnings = append(warnings, fmt.Sprintf("Country.mmdb: %v", err))
			}
		}
		if _, err := os.Stat(mmdbPath); err == nil {
			extracted, err := ruleset.ExtractCountriesFromMMDB(mmdbPath, wantedCountries, filepath.Join(m.dataDir, "geoip"))
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("extract Country.mmdb: %v", err))
			} else {
				geoIPPaths = extracted
			}
		} else {
			warnings = append(warnings, "В конфиге есть GEOIP-правила, но база Country.mmdb не загружена")
		}
	}

	if len(wantedASNs) > 0 {
		asnPath := filepath.Join(m.dataDir, "geoip", "Country-asn.mmdb")
		if _, err := os.Stat(asnPath); err != nil && strings.TrimSpace(cfg.ASNMMDBURL) != "" {
			if _, err := m.cache.RefreshMMDB(cfg.ASNMMDBURL, asnPath, false); err != nil {
				warnings = append(warnings, fmt.Sprintf("Country-asn.mmdb: %v", err))
			}
		}
		if _, err := os.Stat(asnPath); err == nil {
			extracted, err := ruleset.ExtractASNsFromMMDB(asnPath, wantedASNs, filepath.Join(m.dataDir, "geoip"))
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("extract Country-asn.mmdb: %v", err))
			} else {
				asnPaths = extracted
			}
		} else {
			warnings = append(warnings, "В конфиге есть IP-ASN правила, но база Country-asn.mmdb не загружена")
		}
	}

	return compiler.CompileInput{
		ActiveNode:        activeNode,
		RoutingMode:       mode,
		Merged:            merged,
		AllowInsecureTLS:  cfg.AllowInsecureTLS,
		RuleSetPaths:      ruleSetPaths,
		GeoIPRuleSetPaths: geoIPPaths,
		ASNRuleSetPaths:   asnPaths,
		ClashAPIAddr:      cfg.ClashAPIAddr,
		ClashAPISecret:    m.clashAPISecret,
		StrictRuleSets:    mode == compiler.RoutingModeConfig,
		CacheFilePath:     filepath.Join(m.dataDir, "cache.db"),
		DebugMode:         true,
		AndroidMode:       isAndroid,
		SystemDNSServer:   sysDNS,
		SplitTunnel: compiler.SplitTunnelConfig{
			Mode:         splitMode,
			ProcessNames: cfg.SplitTunnelProcesses,
		},
	}, warnings, nil
}

// selectNode resolves the active node while respecting SourceID boundaries (H10) so a transient
// subscription outage never silently redirects traffic to a different operator.
func selectNode(nodes []*subparser.Node, id, name, sourceID string) *subparser.Node {
	if id != "" {
		for _, n := range nodes {
			if n.ID == id && (sourceID == "" || n.SourceID == "" || n.SourceID == sourceID) {
				return n
			}
		}
	}
	if name != "" {
		var exactMatches []*subparser.Node
		for _, n := range nodes {
			if sourceID != "" && n.SourceID != "" && n.SourceID != sourceID {
				continue
			}
			if strings.EqualFold(n.Name, name) {
				exactMatches = append(exactMatches, n)
			}
		}
		if len(exactMatches) == 1 {
			return exactMatches[0]
		}
		// Legacy fallback only when no sourceID was bound yet and name substring uniquely matches.
		if sourceID == "" {
			var subMatches []*subparser.Node
			for _, n := range nodes {
				if strings.Contains(strings.ToLower(n.Name), strings.ToLower(name)) {
					subMatches = append(subMatches, n)
				}
			}
			if len(subMatches) == 1 {
				return subMatches[0]
			}
		}
		return nil
	}
	if id == "" && len(nodes) > 0 {
		return nodes[0]
	}
	return nil
}

func fetchTextSource(ctx context.Context, src string) (string, error) {
	if !strings.HasPrefix(src, "http://") && !strings.HasPrefix(src, "https://") {
		return "", errors.New("разрешены только HTTP/HTTPS URL; для локального файла загрузите его содержимое")
	}
	client := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "NeeoVPN/0.2 (Windows)")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	const maxTextBytes = 8 << 20
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxTextBytes+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxTextBytes {
		return "", fmt.Errorf("ответ превышает лимит %d байт", maxTextBytes)
	}
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "" {
		return "", errors.New("получен пустой ответ")
	}
	head := strings.ToLower(trimmed[:min(len(trimmed), 256)])
	if strings.HasPrefix(head, "<!doctype html") || strings.HasPrefix(head, "<html") {
		return "", errors.New("получена HTML-страница вместо конфигурации")
	}
	return string(b), nil
}

func clampInt(v, minVal, maxVal int) int {
	if v < minVal {
		return minVal
	}
	if v > maxVal {
		return maxVal
	}
	return v
}

func sanitizeConfigID(id string) string {
	var b strings.Builder
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	out := b.String()
	if out == "" {
		return fmt.Sprintf("cfg-%d", time.Now().UnixNano())
	}
	return out
}

func subscriptionSourceID(subURL string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(subURL)))
	return "sub-" + hex.EncodeToString(sum[:6])
}
