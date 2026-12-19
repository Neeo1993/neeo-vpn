package runner

import (
	"net/http"
	"net/url"
	"runtime"
	"strconv"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

// Nodes are immutable after publication. Only expose fields used to render a row.
type serverRow struct {
	ID        string             `json:"id"`
	Source    string             `json:"source_id,omitempty"`
	Name      string             `json:"name"`
	Group     string             `json:"group,omitempty"`
	Protocol  subparser.Protocol `json:"protocol"`
	Server    string             `json:"server"`
	Port      uint16             `json:"port"`
	Xray      bool               `json:"requires_xray,omitempty"`
	Transport string             `json:"transport_type,omitempty"`
}

func (m *Manager) serveTray(w http.ResponseWriter, _ *http.Request) {
	st := m.displayStatus()
	m.mu.Lock()
	cfg := map[string]any{
		"theme":            m.cfg.Theme,
		"language":         m.cfg.Language,
		"minimize_to_tray": m.cfg.MinimizeToTray,
		"active_node_name": m.cfg.ActiveNodeName,
		"routing_mode":     m.cfg.RoutingMode,
		"active_config_id": m.cfg.ActiveConfigID,
	}
	if m.cfg.ActiveConfigID != "" {
		for _, p := range m.cfg.Configs {
			if p.ID == m.cfg.ActiveConfigID {
				cfg["configs"] = []map[string]string{{"id": p.ID, "name": p.Name}}
				break
			}
		}
	}
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"status": st, "config": cfg})
}

func (m *Manager) serveLive(w http.ResponseWriter, _ *http.Request) {
	up, down, count := m.orch.Traffic()
	writeJSON(w, 200, map[string]any{"uploadTotal": up, "downloadTotal": down, "count": count, "logs": m.orch.Logs().Counts()})
}

// Revision tokens are scoped to this process. A restarted Windows service
// must invalidate cached data even if both revision numbers happen to match.
func compactServerRows(nodes []*subparser.Node) []serverRow {
	rows := make([]serverRow, 0, len(nodes))
	for _, n := range nodes {
		if n != nil {
			rows = append(rows, serverRow{n.ID, n.SourceID, n.Name, n.Group, n.Protocol, n.Server, n.Port, n.RequiresXray, n.Transport.Type})
		}
	}
	return rows
}

func (m *Manager) serveState(w http.ResponseWriter, q url.Values) {
	platform := runtime.GOOS
	if m.IsAndroid() {
		platform = "android"
	}
	st := m.displayStatus()
	update := m.GetUpdateInfo()
	result := map[string]any{"version": AppVersion, "platform": platform, "battery_unrestricted": m.IsAndroidBatteryUnrestricted(), "update": update, "status": st}
	if m.dpi != nil {
		result["antidpi"] = m.dpi.State()
	}
	addUpdateProblem(result, update)
	m.mu.Lock()
	cr := m.uiSession + "-" + strconv.FormatUint(m.configRev, 10)
	nr := m.uiSession + "-" + strconv.FormatUint(m.nodesRev, 10)
	result["config_rev"], result["nodes_rev"] = cr, nr
	warnings := m.lastWarnings
	result["warnings"], result["last_refresh"] = warnings, m.lastRefresh
	result["geo_migration_080_prompt"] = shouldPromptGeoMigration080(m.cfg)
	nodes := m.nodes
	nodesChanged := q.Get("nodes") != nr
	changed := q.Get("config") != cr
	var cfg UserConfig
	if changed {
		cfg = m.uiConfigLocked()
	}
	m.mu.Unlock()
	result["warning_messages"] = warningMessages(warnings)
	if nodesChanged {
		result["nodes"] = compactServerRows(nodes)
	}
	if changed {
		// The full parsed profile and rules are fetched by the editor on demand.
		result["conf"] = map[string]bool{"country_mmdb_cached": fileExistsNonEmpty(m.databasePath(cfg, false)), "asn_mmdb_cached": fileExistsNonEmpty(m.databasePath(cfg, true))}
		cfg.DefaultRoutes = ConfigProfile{}
		cfg.ConfRawCache = ""
		counts := make(map[string]int, len(cfg.Configs))
		diagnostics := make(map[string][]uiNotice)
		reasons := make(map[string]string)
		for i := range cfg.Configs {
			p := &cfg.Configs[i]
			counts[p.ID] = len(p.CustomRules)
			if len(p.Diagnostics) > 0 {
				diagnostics[p.ID] = warningMessages(p.Diagnostics)
			}
			if p.ResultCode == resultFailed {
				reasons[p.ID] = noticeReason(p.Result)
			}
			p.RawCache, p.CustomRules, p.Resources, p.ListASNs = "", nil, nil, nil
		}
		result["rule_counts"] = counts
		result["diagnostic_messages"], result["result_reasons"] = diagnostics, reasons
		result["sources"] = sourceRows(cfg)
		// The overview uses opaque removal keys. Keep the original links out
		// of the WebView, including when a subscription is offline.
		cfg.SubscriptionURLs, cfg.ManualNodeURIs = nil, nil
		result["config"] = cfg
	}
	addStatusProblem(result, st.LastError)
	writeJSON(w, 200, result)
}
