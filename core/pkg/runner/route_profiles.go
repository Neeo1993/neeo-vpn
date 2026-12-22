package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/ruleset"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

// routingManager owns routing resources, staged builds and download sharing.
type routingManager struct {
	backgroundRoutes sync.Mutex
	geoUpdates       coalescer[ConfInspection]
	geoFiles         coalescer[geoDownload]
	storeMu          sync.Mutex
	storeUsers       int
	cache            *ruleset.CacheManager
	routingDir       string
}

// RuleSetCacheInfo reports cache status for a single RULE-SET URL in the UI.
type RuleSetCacheInfo struct {
	URL       string `json:"url"`
	Cached    bool   `json:"cached"`
	SizeBytes int64  `json:"size_bytes"`
}

// ConfInspection gives the UI both the raw .conf text, custom rules, and parsed structure for editing.
type ConfInspection struct {
	Revision        string             `json:"revision,omitempty"`
	Fallback        confparser.Policy  `json:"fallback_final,omitempty"`
	ID              string             `json:"id"`
	Name            string             `json:"name"`
	Source          string             `json:"source"`
	Loaded          bool               `json:"loaded"`
	Raw             string             `json:"raw"`
	CustomRules     []CustomRuleEntry  `json:"custom_rules"`
	LastUpdated     string             `json:"last_updated,omitempty"`
	Parsed          *confparser.Config `json:"parsed,omitempty"`
	RuleSets        []RuleSetCacheInfo `json:"rule_sets"`
	CountryDB       bool               `json:"country_mmdb_cached"`
	ASNDB           bool               `json:"asn_mmdb_cached"`
	Warnings        []string           `json:"warnings,omitempty"`
	WarningMessages []uiNotice         `json:"warning_messages,omitempty"`
}

func (c *ConfInspection) setWarnings(warnings []string) {
	c.Warnings = warnings
	c.WarningMessages = warningMessages(warnings)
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

	baseCtx := m.lifeCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, 45*time.Second)
	defer cancel()

	for _, id := range unloadedIDs {
		if ctx.Err() != nil {
			return
		}
		if _, err := m.changeRoutes(ctx, routeEdit{refresh: true, id: id, background: true, retryPreset: m.IsAndroid()}); err != nil {
			m.orch.Logs().Ingest("WARN", "preset", fmt.Sprintf("prefetch config %s: %v", id, err))
		}
	}
	if (needCountry || needASN) && len(unloadedIDs) == 0 && ctx.Err() == nil {
		if insp, _ := m.changeRoutes(ctx, routeEdit{geo: true, background: true}); len(insp.Warnings) > 0 {
			warns := insp.Warnings
			m.orch.Logs().Ingest("WARN", "preset", "prefetch geoip: "+strings.Join(warns, "; "))
		}
	}
}

// DeleteConfigProfile deletes a saved config profile.
func (m *Manager) DeleteConfigProfile(id string) error {
	defer m.closeStore("")
	m.opMu.Lock()
	defer m.opMu.Unlock()
	st := m.applied()
	if st.State == engine.StateConnected && st.ActiveConfigID == id {
		return errors.New("перед удалением активного набора правил выберите другой набор или отключите VPN")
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
		p.ResultCode = p.uiResultCode()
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
	insp.WarningMessages = warningMessages(insp.Warnings)
	return insp
}

// SaveRawConf validates and saves manually edited .conf content into the active config profile.
func (m *Manager) SaveRawConf(raw string) (ConfInspection, error) {
	return m.saveRawConf(context.Background(), raw)
}
func (m *Manager) saveRawConf(ctx context.Context, raw string) (ConfInspection, error) {
	cfg := m.GetConfig()
	if cfg.ActiveConfigID == "" {
		_, insp, err := m.AddConfigProfile(ctx, "Мой набор правил", "", raw)
		return insp, err
	}
	for _, c := range cfg.Configs {
		if c.ID == cfg.ActiveConfigID {
			c.RawCache = raw
			return m.UpdateConfigProfile(ctx, c)
		}
	}
	_, insp, err := m.AddConfigProfile(ctx, "Мой набор правил", "", raw)
	return insp, err
}

func (a *downloadAccess) fetchTextSource(src string) (string, error) {
	return a.fetchProfile(src, false)
}

// Only retry a cold preset GET on transport failure. Keep the same consent,
// redirect policy and prefetch deadline. Never replay a subscription request.
func transientPresetError(err error) bool {
	var dns *net.DNSError
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, context.DeadlineExceeded) || errors.As(err, &dns)
}

func (a *downloadAccess) fetchProfile(src string, retry bool) (string, error) {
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
	if retry && err != nil && transientPresetError(err) && a.ctx.Err() == nil {
		select {
		case <-a.ctx.Done():
			return "", safeDownloadError(a.ctx.Err())
		case <-time.After(time.Second):
		}
		resp, err = client.Do(req.Clone(a.ctx))
	}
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
