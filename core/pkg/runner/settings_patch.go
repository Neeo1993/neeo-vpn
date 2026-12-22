package runner

import "errors"

// Only editable fields can cross the general settings boundary. Pointers
// distinguish omitted keys from false, zero and explicit empty lists.
type settingsPatch struct {
	SidebarCollapsed     *bool       `json:"sidebar_collapsed,omitempty"`
	SourceEdit           *sourceEdit `json:"source_edit,omitempty"`
	SubscriptionURLs     *[]string   `json:"subscription_urls"`
	ManualNodeURIs       *[]string   `json:"manual_node_uris"`
	ConfRefreshHours     *int        `json:"conf_refresh_hours"`
	SubRefreshHours      *int        `json:"sub_refresh_hours"`
	GeoRefreshHours      *int        `json:"geo_refresh_hours"`
	LogRetentionDays     *int        `json:"log_retention_days"`
	DefaultPingMode      *string     `json:"default_ping_mode,omitempty"`
	ProxyDNSServers      *[]string   `json:"proxy_dns_servers,omitempty"`
	AllowInsecureTLS     *bool       `json:"allow_insecure_tls"`
	VideoTransport       *string     `json:"video_transport"`
	AutoStart            *bool       `json:"auto_start"`
	AutoConnect          *bool       `json:"auto_connect"`
	AutoRecover          *bool       `json:"auto_recover"`
	MinimizeToTray       *bool       `json:"minimize_to_tray"`
	AutoCheckUpdates     *bool       `json:"auto_check_updates"`
	UpdateCheckInterval  *string     `json:"update_check_interval,omitempty"`
	SplitTunnelMode      *string     `json:"split_tunnel_mode,omitempty"`
	SplitTunnelProcesses *[]string   `json:"split_tunnel_processes,omitempty"`
	KillSwitchEnabled    *bool       `json:"kill_switch_enabled"`
	Theme                *string     `json:"theme"`
	Language             *string     `json:"language,omitempty"`
	CollapsedGroups      *[]string   `json:"collapsed_groups,omitempty"`
	ClashAPIAddr         *string     `json:"clash_api_addr,omitempty"`
}

func (p settingsPatch) apply(cfg *UserConfig) error {
	if p.SourceEdit != nil {
		if p.SubscriptionURLs != nil || p.ManualNodeURIs != nil {
			return errMixedSources
		}
		if err := p.SourceEdit.apply(cfg); err != nil {
			return err
		}
	}
	if p.SubscriptionURLs != nil {
		cfg.SubscriptionURLs = *p.SubscriptionURLs
	}
	if p.ManualNodeURIs != nil {
		cfg.ManualNodeURIs = *p.ManualNodeURIs
	}
	if p.ConfRefreshHours != nil {
		cfg.ConfRefreshHours = *p.ConfRefreshHours
	}
	if p.SubRefreshHours != nil {
		cfg.SubRefreshHours = *p.SubRefreshHours
	}
	if p.GeoRefreshHours != nil {
		cfg.GeoRefreshHours = *p.GeoRefreshHours
	}
	if p.LogRetentionDays != nil {
		cfg.LogRetentionDays = *p.LogRetentionDays
	}
	if p.DefaultPingMode != nil {
		cfg.DefaultPingMode = *p.DefaultPingMode
	}
	if p.ProxyDNSServers != nil {
		cfg.ProxyDNSServers = *p.ProxyDNSServers
	}
	if p.AllowInsecureTLS != nil {
		cfg.AllowInsecureTLS = *p.AllowInsecureTLS
	}
	if p.VideoTransport != nil {
		switch *p.VideoTransport {
		case "auto", "tcp", "free":
			cfg.VideoTransport = *p.VideoTransport
		default:
			return errors.New("invalid video transport")
		}
	}
	if p.AutoStart != nil {
		cfg.AutoStart = *p.AutoStart
	}
	if p.AutoConnect != nil {
		cfg.AutoConnect = *p.AutoConnect
	}
	if p.AutoRecover != nil {
		cfg.AutoRecover = *p.AutoRecover
	}
	if p.MinimizeToTray != nil {
		cfg.MinimizeToTray = *p.MinimizeToTray
	}
	if p.AutoCheckUpdates != nil {
		cfg.AutoCheckUpdates = *p.AutoCheckUpdates
	}
	if p.UpdateCheckInterval != nil {
		cfg.UpdateCheckInterval = *p.UpdateCheckInterval
	}
	if p.SplitTunnelMode != nil {
		cfg.SplitTunnelMode = *p.SplitTunnelMode
	}
	if p.SplitTunnelProcesses != nil {
		cfg.SplitTunnelProcesses = *p.SplitTunnelProcesses
	}
	if p.KillSwitchEnabled != nil {
		cfg.KillSwitchEnabled = *p.KillSwitchEnabled
	}
	if p.Theme != nil {
		cfg.Theme = *p.Theme
	}
	if p.Language != nil {
		cfg.Language = *p.Language
	}
	if p.SidebarCollapsed != nil {
		cfg.SidebarCollapsed = *p.SidebarCollapsed
	}
	if p.CollapsedGroups != nil {
		cfg.CollapsedGroups = *p.CollapsedGroups
	}
	if p.ClashAPIAddr != nil {
		cfg.ClashAPIAddr = *p.ClashAPIAddr
	}
	return nil
}
