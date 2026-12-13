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
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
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
const AppVersion = "0.8.0"

// LocalConnectionsGroup is the display group name for NaiveProxy and manually added local servers.
const LocalConnectionsGroup = "Локальные подключения"

// ModuleEntry stores a user-configured Additional Module (high priority override).
type ModuleEntry struct {
	Required bool   `json:"required,omitempty"`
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
	Type      string `json:"type"`   // RULE-SET, DOMAIN-SUFFIX, DOMAIN, DOMAIN-KEYWORD, GEOIP, IP-ASN, IP-CIDR, DST-PORT, PROCESS-NAME
	Value     string `json:"value"`  // URL, domain, country code, ASN, CIDR, process
	Policy    string `json:"policy"` // PROXY, DIRECT, REJECT
	NoResolve bool   `json:"no_resolve,omitempty"`
}

// ConfigProfile stores a single named routing configuration (.conf + per-config overrides).
type ConfigProfile struct {
	NetworkFormat  int                 `json:"network_format,omitempty"`
	Revision       string              `json:"revision,omitempty"`
	Started        bool                `json:"started,omitempty"`
	CanRestore     bool                `json:"can_restore,omitempty"`
	Fallback       confparser.Policy   `json:"fallback_final,omitempty"`
	EffectiveFinal confparser.Policy   `json:"effective_final,omitempty"`
	LastAttempt    string              `json:"last_attempt,omitempty"`
	Result         string              `json:"result,omitempty"`
	PendingID      string              `json:"pending_id,omitempty"`
	PendingFinal   confparser.Policy   `json:"pending_final,omitempty"`
	Pending        *ConfigProfile      `json:"pending,omitempty"`
	Previous       *ConfigProfile      `json:"previous,omitempty"`
	Resources      map[string]string   `json:"resources,omitempty"`
	ListASNs       map[string][]string `json:"list_asns,omitempty"`
	Advisories     []string            `json:"advisories,omitempty"`
	Diagnostics    []string            `json:"diagnostics,omitempty"`
	ID             string              `json:"id"`
	Name           string              `json:"name"`
	Source         string              `json:"source,omitempty"`
	RawCache       string              `json:"raw_cache,omitempty"`
	CustomRules    []CustomRuleEntry   `json:"custom_rules,omitempty"`
	LastUpdated    string              `json:"last_updated,omitempty"`
}

// UserConfig stores user-supplied URLs and preferences locally (no hardcoded VPN URLs).
type UserConfig struct {
	SourcePolicyVersion  int               `json:"source_policy_version,omitempty"`
	HTTPApproved         map[string]string `json:"http_approved,omitempty"`
	Databases            map[string]string `json:"databases,omitempty"`
	DefaultRoutes        ConfigProfile     `json:"default_routes,omitempty"`
	SubscriptionURLs     []string          `json:"subscription_urls"`
	ManualNodeURIs       []string          `json:"manual_node_uris"`
	ActiveNodeID         string            `json:"active_node_id"`
	ActiveNodeName       string            `json:"active_node_name"`
	ActiveNodeSourceID   string            `json:"active_node_source_id,omitempty"`
	RoutingMode          string            `json:"routing_mode"` // "proxy" | "config" | "direct"
	Configs              []ConfigProfile   `json:"configs"`
	ActiveConfigID       string            `json:"active_config_id"`
	ConfSource           string            `json:"conf_source,omitempty"`    // legacy migration field
	ConfRawCache         string            `json:"conf_raw_cache,omitempty"` // legacy migration field
	ConfRefreshHours     int               `json:"conf_refresh_hours"`
	SubRefreshHours      int               `json:"sub_refresh_hours"`
	GeoRefreshHours      int               `json:"geo_refresh_hours"`
	LogRetentionDays     int               `json:"log_retention_days"`
	DefaultPingMode      string            `json:"default_ping_mode,omitempty"` // "connect" (default), "tcp", "icmp"
	ProxyDNSServers      []string          `json:"proxy_dns_servers,omitempty"` // DNS servers used in global PROXY mode
	AllowInsecureTLS     bool              `json:"allow_insecure_tls"`          // optional user opt-in to skip TLS cert verification globally (default false)
	AutoStart            bool              `json:"auto_start"`
	AutoConnect          bool              `json:"auto_connect"`
	MinimizeToTray       bool              `json:"minimize_to_tray"`
	AutoCheckUpdates     bool              `json:"auto_check_updates"`
	UpdateCheckInterval  string            `json:"update_check_interval,omitempty"` // "daily" (default), "weekly", "monthly"
	CountryMMDBURL       string            `json:"country_mmdb_url,omitempty"`
	ASNMMDBURL           string            `json:"asn_mmdb_url,omitempty"`
	Modules              []ModuleEntry     `json:"modules"`
	SplitTunnelMode      string            `json:"split_tunnel_mode,omitempty"`
	SplitTunnelProcesses []string          `json:"split_tunnel_processes,omitempty"`
	KillSwitchEnabled    bool              `json:"kill_switch_enabled"`
	DebugMode            bool              `json:"debug_mode"`
	Theme                string            `json:"theme"` // "light" (default), "dark", "system"
	CollapsedGroups      []string          `json:"collapsed_groups,omitempty"`
	ClashAPIAddr         string            `json:"clash_api_addr,omitempty"`

	// An empty selection after explicit removal must not fall back to the first node.
	NodeSelectionRequired bool `json:"node_selection_required,omitempty"`

	// One-time prompt on upgrade to 0.8.0 to switch GeoLite2 & GeoLite2-ASN to new default sources.
	GeoMigration080Prompted bool `json:"geo_migration_080_prompted,omitempty"`
}

// RuleSetCacheInfo reports cache status for a single RULE-SET URL in the UI.
type RuleSetCacheInfo struct {
	URL       string `json:"url"`
	Cached    bool   `json:"cached"`
	SizeBytes int64  `json:"size_bytes"`
}

// ConfInspection gives the UI both the raw .conf text, custom rules, and parsed structure for editing.
type ConfInspection struct {
	Revision    string             `json:"revision,omitempty"`
	Fallback    confparser.Policy  `json:"fallback_final,omitempty"`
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
	// opMu serializes tunnel/selection changes and refresh publication. Never
	// hold mu while waiting for opMu or the engine lock (see StartWithCommit).
	opMu                sync.Mutex
	backgroundRoutes    sync.Mutex
	activePlanHash      string // protected by opMu, updated only after a successful start
	geoUpdates          coalescer[ConfInspection]
	geoFiles            coalescer[geoDownload]
	storeMu             sync.Mutex
	storeUsers          int
	stopEpoch           uint64
	sourcesVersion      uint64
	uiSession           string
	configRev, nodesRev uint64
	refresh             *nodeRefresh
	mu                  sync.Mutex
	dataDir             string
	orch                *engine.Orchestrator
	cache               *ruleset.CacheManager
	cfg                 UserConfig
	nodes               []*subparser.Node
	lastWarnings        []string
	lastRefresh         time.Time
	confRefreshStop     context.CancelFunc
	confRefreshHours    int
	subRefreshStop      context.CancelFunc
	subRefreshHours     int
	geoRefreshStop      context.CancelFunc
	geoRefreshHours     int
	logCleanupStop      context.CancelFunc
	logCleanupDays      int
	updateInfo          UpdateInfo
	updateLoopStop      context.CancelFunc
	updateLoopKey       string
	onThemeSync         func(theme string)
	onStatusSync        func(st engine.StatusSnapshot, cfg UserConfig)
	onAppExit           func()
	androidMode         bool
	androidHooks        *AndroidHooks
	prefetching         bool
	httpClient          *http.Client
	clashAPISecret      string
	configCorrupt       bool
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
		uiSession:      GenerateSessionToken()[:16],
		cfg: UserConfig{
			SourcePolicyVersion: 1,
			ClashAPIAddr:        "127.0.0.1:9090",
			Theme:               "light",
			RoutingMode:         string(compiler.RoutingModeProxy),
			ConfRefreshHours:    24,
			SubRefreshHours:     24,
			GeoRefreshHours:     24,
			LogRetentionDays:    7,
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
	if cfg := m.GetConfig(); len(cfg.Configs) > 0 || cfg.CountryMMDBURL != "" || cfg.ASNMMDBURL != "" {
		go m.prefetchUnloadedPresets()
	}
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

	needCountry := strings.TrimSpace(cfg.CountryMMDBURL) != "" && !fileExistsNonEmpty(m.databasePath(cfg, false))
	needASN := strings.TrimSpace(cfg.ASNMMDBURL) != "" && !fileExistsNonEmpty(m.databasePath(cfg, true))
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
	if (needCountry || needASN) && len(unloadedIDs) == 0 {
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
	m.mu.Unlock()
	if cb != nil {
		cb(m.orch.Status(), m.GetConfig())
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
		if n == nil || n.SourceID == manualSourceID {
			continue
		}
		g := strings.TrimSpace(n.Group)
		if g == "" || g == "Подписка" {
			hasGenericSub = true
		}
		subGroups[n.SourceID] = true
	}
	if hasGenericSub {
		return true
	}
	return len(subGroups) < subCount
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
	migrated := cfg.SourcePolicyVersion == 0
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

	if cfg.SourcePolicyVersion == 0 {
		cfg.Databases = map[string]string{}
		for _, asn := range []bool{false, true} {
			_, name, key := databaseInfo(cfg, asn)
			if fileExistsNonEmpty(filepath.Join(m.dataDir, "geoip", name)) {
				cfg.Databases[name] = "legacy:" + key
			}
		}
	}
	migrateSources(&cfg)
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
	return m.SaveConfigContext(context.Background(), cfg)
}
func (m *Manager) SaveConfigContext(ctx context.Context, cfg UserConfig) error {
	return m.saveConfig(ctx, cfg, nil, nil)
}

var errConfirmDisconnect = errors.New("Удаление текущего сервера отключит VPN. До выбора другого сервера автоподключение будет приостановлено. Продолжить?")

// The UI must confirm removal of the exact connected node. CLI settings are
// explicit and can also set the initial selection while disconnected.
func (m *Manager) saveConfig(ctx context.Context, cfg UserConfig, confirmedNode *string, patch *settingsPatch) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	st := m.orch.Status()
	m.mu.Lock()
	if patch != nil {
		cfg = cloneConfig(m.cfg)
		if err := patch.apply(&cfg); err != nil {
			m.mu.Unlock()
			return err
		}
	} else {
		cfg = cloneConfig(cfg)
	}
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
	if confirmedNode != nil {
		// Omitted fields on a settings-only save leave the server editor alone.
		// Explicit empty arrays mean the user removed all entries.
		if cfg.SubscriptionURLs == nil {
			cfg.SubscriptionURLs = m.cfg.SubscriptionURLs
		}
		if cfg.ManualNodeURIs == nil {
			cfg.ManualNodeURIs = m.cfg.ManualNodeURIs
		}
	}
	if confirmedNode != nil || st.State == engine.StateConnected {
		// Selection is changed only by the dedicated operations. A stale
		// settings form must not write back a superseded server or profile.
		cfg.Configs, cfg.ActiveConfigID, cfg.RoutingMode = m.cfg.Configs, m.cfg.ActiveConfigID, m.cfg.RoutingMode
		cfg.ActiveNodeID, cfg.ActiveNodeName, cfg.ActiveNodeSourceID = m.cfg.ActiveNodeID, m.cfg.ActiveNodeName, m.cfg.ActiveNodeSourceID
	} else if cfg.ActiveNodeID == "" && cfg.ActiveNodeName == "" {
		cfg.ActiveNodeID, cfg.ActiveNodeName, cfg.ActiveNodeSourceID = m.cfg.ActiveNodeID, m.cfg.ActiveNodeName, m.cfg.ActiveNodeSourceID
	} else if cfg.ActiveNodeID != "" {
		if n := selectNode(m.nodes, cfg.ActiveNodeID, "", cfg.ActiveNodeSourceID); n != nil {
			cfg.chooseNode(n)
		}
	} else if cfg.ActiveNodeName != m.cfg.ActiveNodeName {
		cfg.ActiveNodeSourceID = ""
	}
	cfg.DefaultRoutes = m.cfg.DefaultRoutes
	cfg.Databases = maps.Clone(m.cfg.Databases)
	if confirmedNode != nil {
		cfg.CountryMMDBURL, cfg.ASNMMDBURL = m.cfg.CountryMMDBURL, m.cfg.ASNMMDBURL
		cfg.Modules = m.cfg.Modules
	}
	a := accessFor(ctx, m.cfg)
	urls := append(slices.Clone(cfg.SubscriptionURLs), cfg.CountryMMDBURL, cfg.ASNMMDBURL)
	for _, mod := range cfg.Modules {
		urls = append(urls, mod.Source)
	}
	if err := a.check("", urls...); err != nil {
		m.mu.Unlock()
		return err
	}
	cfg.SourcePolicyVersion = 1
	cfg.HTTPApproved = a.approved
	cfg.NodeSelectionRequired = m.cfg.NodeSelectionRequired && cfg.ActiveNodeID == "" && cfg.ActiveNodeName == ""
	cfg.GeoMigration080Prompted = m.cfg.GeoMigration080Prompted || cfg.GeoMigration080Prompted
	sourcesChanged := !slices.Equal(cfg.SubscriptionURLs, m.cfg.SubscriptionURLs) || !slices.Equal(cfg.ManualNodeURIs, m.cfg.ManualNodeURIs)
	var retained []*subparser.Node
	disconnect := false
	if sourcesChanged {
		sources := configuredSources(cfg)
		retained = sources.retained(m.nodes)
		disconnect = st.State == engine.StateConnected && sources.removed(st.ActiveNodeID, st.ActiveNodeSourceID)
		if disconnect && confirmedNode != nil && *confirmedNode != st.ActiveNodeID {
			*confirmedNode = st.ActiveNodeID
			m.mu.Unlock()
			return errConfirmDisconnect
		}
		if disconnect || sources.removed(cfg.ActiveNodeID, cfg.ActiveNodeSourceID) ||
			(len(sources.subscriptions) == 0 && len(sources.manual) == 0 && (cfg.ActiveNodeID != "" || cfg.ActiveNodeName != "")) {
			cfg.clearNode()
		}
	}
	if cfg.CollapsedGroups == nil {
		cfg.CollapsedGroups = m.cfg.CollapsedGroups
	}
	prev, corrupt := m.cfg, m.configCorrupt
	cb := m.onThemeSync
	m.cfg, m.configCorrupt = cfg, false
	if err := m.saveConfigLocked(); err != nil {
		m.cfg, m.configCorrupt = prev, corrupt
		m.mu.Unlock()
		return err
	}
	var err error
	// HKCU changes follow persistence. In service mode the UI proxy owns HKCU.
	if cfg.AutoStart != prev.AutoStart && !IsRunningAsWindowsService() {
		if startErr := ApplyAutoStart(cfg.AutoStart); startErr != nil {
			err = fmt.Errorf("настройки сохранены, ошибка автозапуска: %w", startErr)
		}
	}
	if sourcesChanged {
		m.sourcesVersion++
		m.nodes = retained
		m.nodesRev++
		m.lastWarnings = nil
		if cacheErr := m.saveNodesCacheLocked(); cacheErr != nil {
			err = errors.Join(err, fmt.Errorf("настройки сохранены, ошибка записи кэша серверов: %w", cacheErr))
		}
	}
	m.syncSchedulersLocked()
	m.mu.Unlock()

	if disconnect {
		_, stopErr := m.stopLocked()
		err = errors.Join(err, stopErr)
	} else {
		m.notifyStatus()
	}
	if cfg.Theme != prev.Theme && cb != nil {
		cb(cfg.Theme)
	}
	return err
}

func writeFileAtomicSync(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (m *Manager) saveConfigLocked() error {
	if m.configCorrupt {
		return errors.New("user_config.json повреждён; перезапись заблокирована до явного сохранения настроек")
	}
	data, err := json.MarshalIndent(m.cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomicSync(m.configFilePath(), data, 0o600); err != nil {
		return err
	}
	m.configRev++
	return nil
}

// GetConfig returns a copy of the current UserConfig.
func (m *Manager) GetConfig() UserConfig {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloneConfig(m.cfg)
}

func cloneConfig(cfg UserConfig) UserConfig {
	cfg.Configs = slices.Clone(cfg.Configs)
	for i := range cfg.Configs {
		cfg.Configs[i] = cloneProfile(cfg.Configs[i])
	}
	cfg.DefaultRoutes = cloneProfile(cfg.DefaultRoutes)
	cfg.HTTPApproved = maps.Clone(cfg.HTTPApproved)
	cfg.Databases = maps.Clone(cfg.Databases)
	cfg.SubscriptionURLs = slices.Clone(cfg.SubscriptionURLs)
	cfg.ManualNodeURIs = slices.Clone(cfg.ManualNodeURIs)
	cfg.CollapsedGroups = slices.Clone(cfg.CollapsedGroups)
	cfg.ProxyDNSServers = slices.Clone(cfg.ProxyDNSServers)
	cfg.SplitTunnelProcesses = slices.Clone(cfg.SplitTunnelProcesses)
	cfg.Modules = slices.Clone(cfg.Modules)
	return cfg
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
	prev := m.cfg.CollapsedGroups
	m.cfg.CollapsedGroups = clean
	err := m.saveConfigLocked()
	if err != nil {
		m.cfg.CollapsedGroups = prev
	}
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

// DeleteConfigProfile deletes a saved config profile.
func (m *Manager) DeleteConfigProfile(id string) error {
	defer m.closeStore("")
	m.opMu.Lock()
	defer m.opMu.Unlock()
	st := m.orch.Status()
	if st.State == engine.StateConnected && st.ActiveConfigID == id {
		return errors.New("перед удалением активного конфига выберите другой конфиг или отключите VPN")
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	prev := m.cfg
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
	if err := m.saveConfigLocked(); err != nil {
		m.cfg = prev
		return err
	}
	return nil
}

func (m *Manager) Status() (engine.StatusSnapshot, []string, time.Time) {
	st := m.orch.Status()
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
}

// DebugReport returns a sanitized diagnostic bundle of active configs and logs.
func (m *Manager) DebugReport() string {
	return m.orch.DebugReport()
}

// DataDir returns the directory where settings and caches are stored.
func (m *Manager) DataDir() string {
	return m.dataDir
}

// Nodes returns a new slice of read-only nodes. Published nodes are never mutated.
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
	return pinger.PingAll(ctx, m.pingTargets(nodeIDs), mode, 6)
}

func (m *Manager) pingTargets(nodeIDs []string) []*subparser.Node {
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
	return nodes
}

// InspectConf returns the currently active config profile inspection.
func (m *Manager) InspectConf() ConfInspection {
	return m.InspectConfByID("")
}

// InspectConfByID inspects a specific config profile (or the active one if id is empty).
func (m *Manager) InspectConfByID(id string) ConfInspection {
	return m.inspectConf(m.GetConfig(), id)
}

// uiSnapshot reuses the same settings for the profile inspection and UI.
// Only profile headers are edited in place. Nested slices and node lists
// are replaced wholesale and remain read-only during JSON encoding.
func (m *Manager) uiSnapshot() (UserConfig, []*subparser.Node) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.uiConfigLocked(), m.nodes
}
func (m *Manager) uiConfigLocked() UserConfig {
	cfg := m.cfg
	cfg.Configs = slices.Clone(cfg.Configs)
	for i := range cfg.Configs {
		p := &cfg.Configs[i]
		p.CanRestore = p.Previous != nil
		p.Pending, p.Previous = nil, nil
	}
	return cfg
}

func (m *Manager) inspectConf(cfg UserConfig, id string) ConfInspection {
	if id == "" {
		id = cfg.ActiveConfigID
	}

	insp := ConfInspection{}
	insp.CountryDB = fileExistsNonEmpty(m.databasePath(cfg, false))
	insp.ASNDB = fileExistsNonEmpty(m.databasePath(cfg, true))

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
	insp.Revision = prof.Revision
	insp.Name = prof.Name
	insp.Source = prof.Source
	insp.Raw = prof.RawCache
	insp.CustomRules = prof.CustomRules
	insp.LastUpdated = prof.LastUpdated
	insp.Fallback = prof.Fallback
	insp.Warnings = append(slices.Clone(prof.Diagnostics), prof.Advisories...)
	insp.Loaded = strings.TrimSpace(prof.RawCache) != "" || len(prof.CustomRules) > 0

	seen := map[string]bool{}
	addRS := func(rsURL string) {
		if rsURL == "" || seen[rsURL] {
			return
		}
		seen[rsURL] = true
		info := RuleSetCacheInfo{URL: rsURL}
		if st, err := os.Stat(m.listPath(*prof, rsURL)); err == nil {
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
			if prof.Diagnostics == nil && prof.Advisories == nil {
				insp.Warnings = append(insp.Warnings, parsed.Warnings...)
			}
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
	return m.saveRawConf(context.Background(), raw)
}
func (m *Manager) saveRawConf(ctx context.Context, raw string) (ConfInspection, error) {
	cfg := m.GetConfig()
	if cfg.ActiveConfigID == "" {
		_, insp, err := m.AddConfigProfile(ctx, "Мой конфиг", "", raw)
		return insp, err
	}
	for _, c := range cfg.Configs {
		if c.ID == cfg.ActiveConfigID {
			c.RawCache = raw
			return m.UpdateConfigProfile(ctx, c)
		}
	}
	_, insp, err := m.AddConfigProfile(ctx, "Мой конфиг", "", raw)
	return insp, err
}

// A node refresh publishes only if the selected sources are unchanged.
type nodeRefresh struct {
	version  uint64
	key      string
	done     chan struct{}
	cancel   context.CancelFunc
	waiters  int
	nodes    []*subparser.Node
	warnings []string
	err      error
}

// RefreshNodes shares a fetch among simultaneous callers for the same sources.
// No manager lock is held during network I/O. A save invalidates older fetches.
func (m *Manager) RefreshNodes(ctx context.Context) ([]*subparser.Node, []string, error) {
	return m.RefreshSubscription(ctx, "")
}

// RefreshSubscription refreshes either all subscriptions (when targetSourceID == "")
// or only the single subscription matching targetSourceID, preserving cached nodes of others.
func (m *Manager) RefreshSubscription(ctx context.Context, targetSourceID string) ([]*subparser.Node, []string, error) {
	targetSourceID = strings.TrimSpace(targetSourceID)
	m.mu.Lock()
	cfg := UserConfig{
		SubscriptionURLs: m.cfg.SubscriptionURLs,
		ManualNodeURIs:   m.cfg.ManualNodeURIs,
		HTTPApproved:     maps.Clone(m.cfg.HTTPApproved),
	}
	key := geoKey(accessFor(ctx, cfg), "nodes", targetSourceID)
	call := m.refresh
	if call != nil && call.version == m.sourcesVersion && call.key == key {
		call.waiters++
		m.mu.Unlock()
		return m.waitNodeRefresh(ctx, call)
	}
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	call = &nodeRefresh{version: m.sourcesVersion, key: key, done: make(chan struct{}), cancel: cancel, waiters: 1}
	m.refresh = call
	prevNodes := m.nodes
	m.mu.Unlock()

	go func() {
		completed := false
		defer func() {
			if !completed {
				call.err = errors.New("внутренняя ошибка обновления узлов")
			}
			cancel()
			m.mu.Lock()
			if m.refresh == call {
				m.refresh = nil
			}
			close(call.done)
			m.mu.Unlock()
		}()
		call.nodes, call.warnings, call.err = m.refreshNodes(runCtx, cfg, prevNodes, call.version, targetSourceID)
		completed = true
	}()
	return m.waitNodeRefresh(ctx, call)
}

func (m *Manager) waitNodeRefresh(ctx context.Context, call *nodeRefresh) ([]*subparser.Node, []string, error) {
	select {
	case <-ctx.Done():
		m.mu.Lock()
		call.waiters--
		if call.waiters <= 0 && call.cancel != nil {
			call.cancel()
		}
		m.mu.Unlock()
		return nil, nil, ctx.Err()
	case <-call.done:
		return slices.Clone(call.nodes), slices.Clone(call.warnings), call.err
	}
}

func (m *Manager) refreshNodes(ctx context.Context, cfg UserConfig, prevNodes []*subparser.Node, version uint64, targetSourceID string) ([]*subparser.Node, []string, error) {
	prevBySource := map[string][]*subparser.Node{}
	for _, n := range prevNodes {
		if n == nil || n.SourceID == "" || n.SourceID == manualSourceID {
			continue
		}
		prevBySource[n.SourceID] = append(prevBySource[n.SourceID], n)
	}

	var (
		allNodes = make([]*subparser.Node, 0, len(prevNodes))
		warnings []string
		seenID   = make(map[string]bool, len(prevNodes))
	)

	access := accessFor(ctx, cfg)
	if targetSourceID != "" {
		found := false
		for _, subURL := range cfg.SubscriptionURLs {
			subURL = strings.TrimSpace(subURL)
			if subURL != "" && subscriptionSourceID(subURL) == targetSourceID {
				found = true
				if err := access.check("", subURL); err != nil {
					return nil, nil, err
				}
				break
			}
		}
		if !found {
			return nil, nil, errors.New("подписка не найдена")
		}
	} else if err := access.check("", cfg.SubscriptionURLs...); err != nil {
		return nil, nil, err
	}
	client := access.client(m.httpClient)
	var denied *sourceConsent
	type fetchedSub struct {
		sourceID string
		baseName string
		nodes    []*subparser.Node
	}
	var fetched []fetchedSub
	baseTotals := map[string]int{}
	subIndex := 0
	for _, subURL := range cfg.SubscriptionURLs {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		subURL = strings.TrimSpace(subURL)
		if subURL == "" {
			continue
		}
		subIndex++
		srcID := subscriptionSourceID(subURL)
		safeURL := engine.RedactSecrets(subURL)
		preserveCached := func(reason string) {
			if reason != "" {
				warnings = append(warnings, reason)
			}
			if cached := prevBySource[srcID]; len(cached) > 0 {
				baseName := cached[0].Group
				if baseName == "" || baseName == LocalConnectionsGroup {
					baseName = fmt.Sprintf("Подписка %d", subIndex)
				}
				baseTotals[baseName]++
				fetched = append(fetched, fetchedSub{sourceID: srcID, baseName: baseName, nodes: cached})
			}
		}
		if targetSourceID != "" && srcID != targetSourceID {
			preserveCached("")
			continue
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, subURL, nil)
		if err != nil {
			preserveCached(fmt.Sprintf("subscription %s: %v", safeURL, err))
			continue
		}
		req.Header.Set("User-Agent", "NeeoVPN/0.2 (Windows)")
		resp, err := client.Do(req)
		if err != nil {
			err = safeDownloadError(err)
			var consent *sourceConsent
			if errors.As(err, &consent) {
				denied = consent
			}
			preserveCached(fmt.Sprintf("Подписка %d. %v", subIndex, err))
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
		if resp.StatusCode != http.StatusOK {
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
				// Cached nodes may still be in use by /api/state, ping or the compiler.
				if n.SourceID != "" {
					copied := *n
					n = &copied
				}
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

	sources := configuredSources(cfg)
	warnings = append(warnings, sources.warnings...)
	for _, node := range sources.manual {
		if !seenID[node.ID] {
			allNodes = append(allNodes, node)
		}
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	m.mu.Lock()
	if m.sourcesVersion != version {
		m.mu.Unlock()
		return nil, nil, errors.New("список источников изменился, результат обновления отменён")
	}
	if !maps.Equal(access.approved, cfg.HTTPApproved) {
		old := m.cfg.HTTPApproved
		m.cfg.HTTPApproved = maps.Clone(old)
		if m.cfg.HTTPApproved == nil {
			m.cfg.HTTPApproved = map[string]string{}
		}
		maps.Copy(m.cfg.HTTPApproved, access.approved)
		if err := m.saveConfigLocked(); err != nil {
			m.cfg.HTTPApproved = old
			m.mu.Unlock()
			return nil, nil, err
		}
	}
	if denied != nil {
		m.lastWarnings = warnings
		m.mu.Unlock()
		return nil, warnings, denied
	}
	if len(allNodes) == 0 && (len(sources.subscriptions) > 0 || len(warnings) > 0) {
		m.lastWarnings = warnings
		m.mu.Unlock()
		return nil, warnings, errors.New("нет доступных серверов (обновите подписку или проверьте ручные узлы)")
	}
	var err error
	if !reflect.DeepEqual(m.nodes, allNodes) {
		m.nodes = allNodes
		m.nodesRev++
	}
	m.lastWarnings = warnings
	// Keep the user's last selected node pinned within the SAME source (H10).
	if m.cfg.ActiveNodeID != "" || m.cfg.ActiveNodeName != "" {
		if matched := selectNode(allNodes, m.cfg.ActiveNodeID, m.cfg.ActiveNodeName, m.cfg.ActiveNodeSourceID); matched != nil {
			if matched.ID != m.cfg.ActiveNodeID || matched.Name != m.cfg.ActiveNodeName || matched.SourceID != m.cfg.ActiveNodeSourceID {
				prev := m.cfg
				m.cfg.chooseNode(matched)
				if err = m.saveConfigLocked(); err != nil {
					m.cfg = prev
				}
			}
		}
	}
	err = errors.Join(err, m.saveNodesCacheLocked())
	m.mu.Unlock()
	m.notifyStatus()
	return allNodes, warnings, err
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
		epoch := m.stopEpoch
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
		before := m.previousFinal(*p, cfg.Modules)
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
		if before != "" && before != p.EffectiveFinal {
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
	st, err := m.orch.StartWithCommit(ctx, compileInput, ksEnable, func() error {
		return m.commitSelection(cfg)
	})
	if err != nil {
		if st.State != engine.StateConnected && hooks != nil && hooks.AfterStop != nil {
			hooks.AfterStop()
		}
		return st, err
	}

	m.activePlanHash = planHash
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

// Both timers default to 24 h. Avoid downloading two snapshots that race
// to publish the same profile. This lock never blocks a user operation.
func (m *Manager) scheduledRoutes(ctx context.Context, op routeEdit) error {
	m.backgroundRoutes.Lock()
	defer m.backgroundRoutes.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := m.changeRoutes(ctx, op)
	return err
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
						if err := m.scheduledRoutes(loopCtx, routeEdit{refresh: true}); err != nil {
							m.orch.Logs().Ingest("WARN", "updater", "periodic config refresh failed: "+err.Error())
							continue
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
						if err := m.scheduledRoutes(loopCtx, routeEdit{geo: true}); err != nil {
							m.orch.Logs().Ingest("WARN", "updater", "periodic GeoLite2 refresh: "+err.Error())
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

func (a *downloadAccess) fetchTextSource(src string) (string, error) {
	if err := a.check("", src); err != nil {
		return "", err
	}
	client := a.client(nil)
	req, err := http.NewRequestWithContext(a.ctx, http.MethodGet, src, nil)
	if err != nil {
		return "", errors.New("неверный адрес источника")
	}
	req.Header.Set("User-Agent", "NeeoVPN/0.2 (Windows)")
	resp, err := client.Do(req)
	if err != nil {
		return "", safeDownloadError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}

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
	if strings.HasPrefix(strings.TrimPrefix(head, "\uFEFF"), "<") || strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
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
