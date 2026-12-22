package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/compiler"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

// settingsStore owns the disk format, defaults and migrations. Access under Manager.mu
// after initialization. A failed write must leave the previous revision intact.
type settingsStore struct {
	dataDir       string
	cfg           UserConfig
	configRev     uint64
	configCorrupt bool
}

func defaultConfig() UserConfig {
	return UserConfig{
		VideoTransport:      "auto",
		SourcePolicyVersion: 1,
		ClashAPIAddr:        "127.0.0.1:9090",
		Theme:               "light",
		Language:            "system",
		RoutingMode:         string(compiler.RoutingModeProxy),
		ConfRefreshHours:    24,
		SubRefreshHours:     24,
		GeoRefreshHours:     24,
		LogRetentionDays:    7,
		DefaultPingMode:     "connect",
		ProxyDNSServers:     append([]string{}, compiler.DefaultProxyDNSServers...),
		AutoConnect:         true,
		AutoRecover:         true,
		MinimizeToTray:      true,
		AutoCheckUpdates:    true,
		UpdateCheckInterval: "daily",
		DebugMode:           true}
}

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
	ResultCode     string              `json:"result_code,omitempty"`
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
	SubscriptionNames    map[string]string `json:"subscription_names,omitempty"`
	SidebarCollapsed     bool              `json:"sidebar_collapsed,omitempty"`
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
	VideoTransport       string            `json:"video_transport"`
	AutoStart            bool              `json:"auto_start"`
	AutoConnect          bool              `json:"auto_connect"`
	AutoRecover          bool              `json:"auto_recover"`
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
	Theme                string            `json:"theme"`              // "light" (default), "dark", "system"
	Language             string            `json:"language,omitempty"` // "system" (default), "ru", "en"
	CollapsedGroups      []string          `json:"collapsed_groups,omitempty"`
	ClashAPIAddr         string            `json:"clash_api_addr,omitempty"`

	// An empty selection after explicit removal must not fall back to the first node.
	NodeSelectionRequired bool `json:"node_selection_required,omitempty"`

	// One-time prompt on upgrade to 0.8.0 to switch GeoLite2 & GeoLite2-ASN to new default sources.
	GeoMigration080Prompted bool `json:"geo_migration_080_prompted,omitempty"`
}

func (m *settingsStore) configFilePath() string {
	return filepath.Join(m.dataDir, "user_config.json")
}

func (m *settingsStore) loadConfig() error {
	cfgPath := m.configFilePath()
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	cfg := UserConfig{AutoStart: m.cfg.AutoStart}
	if err := json.Unmarshal(data, &cfg); err != nil {
		// M12: Preserve corrupted config file with restricted permissions and refuse silent reset.
		corruptPath := cfgPath + ".corrupt"
		_ = os.WriteFile(corruptPath, data, 0o600)
		return err
	}
	// Preserve sensible defaults when upgrading older user_config.json without newer keys.
	var rawFields map[string]json.RawMessage
	if json.Unmarshal(data, &rawFields) == nil {
		if cfg.VideoTransport != "auto" && cfg.VideoTransport != "tcp" && cfg.VideoTransport != "free" {
			cfg.VideoTransport = "auto"
			if string(rawFields["tv_video_tcp"]) == "true" {
				cfg.VideoTransport = "tcp"
			}
		}
		if _, ok := rawFields["minimize_to_tray"]; !ok {
			cfg.MinimizeToTray = true
		}
		if _, ok := rawFields["auto_connect"]; !ok {
			cfg.AutoConnect = true
		}
		if _, ok := rawFields["auto_recover"]; !ok {
			cfg.AutoRecover = true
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
	cfg.Language = normalizeLanguage(cfg.Language)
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
		return "Мой набор правил"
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
	return "Мой набор правил"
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
	st := m.applied()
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
	cfg.Language = normalizeLanguage(cfg.Language)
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
		for id := range cfg.SubscriptionNames {
			if !sources.subscriptions[id] {
				delete(cfg.SubscriptionNames, id)
			}
		}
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
		m.publishedRefresh = nil
		m.nodes = retained
		m.nodesRev++
		m.lastWarnings = nil
		if cacheErr := m.saveNodesCacheLocked(); cacheErr != nil {
			err = errors.Join(err, fmt.Errorf("настройки сохранены, ошибка записи кэша серверов: %w", cacheErr))
		}
	}
	m.syncSchedulersLocked()
	invalidate := m.pending != nil && (sourcesChanged || !sameConnectionSettings(prev, cfg) || (m.pending.automatic && !cfg.AutoConnect))
	m.mu.Unlock()
	if invalidate {
		m.invalidateConnection()
	}

	if prev.AutoRecover != cfg.AutoRecover && !disconnect {
		m.stopRecoveryLocked()
		m.watchRecoveryLocked(0, false)
	}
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

func (m *settingsStore) saveConfigLocked() error {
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
	cfg.SubscriptionNames = maps.Clone(cfg.SubscriptionNames)
	cfg.Databases = maps.Clone(cfg.Databases)
	cfg.SubscriptionURLs = slices.Clone(cfg.SubscriptionURLs)
	cfg.ManualNodeURIs = slices.Clone(cfg.ManualNodeURIs)
	cfg.CollapsedGroups = slices.Clone(cfg.CollapsedGroups)
	cfg.ProxyDNSServers = slices.Clone(cfg.ProxyDNSServers)
	cfg.SplitTunnelProcesses = slices.Clone(cfg.SplitTunnelProcesses)
	cfg.Modules = slices.Clone(cfg.Modules)
	return cfg
}

// SetCollapsedGroups persists the user's collapsed server group keys without touching other settings.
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

func normalizeLanguage(lang string) string {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "ru":
		return "ru"
	case "en":
		return "en"
	default:
		return "system"
	}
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
