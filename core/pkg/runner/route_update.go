package runner

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/compiler"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

func routeTime() string { return time.Now().Format("02.01.2006 15:04:05") }
func sameRoutes(a, b UserConfig) bool {
	return a.ASNMMDBURL == b.ASNMMDBURL && a.CountryMMDBURL == b.CountryMMDBURL &&
		maps.Equal(a.Databases, b.Databases) && maps.Equal(a.HTTPApproved, b.HTTPApproved) &&
		slices.Equal(a.Modules, b.Modules) && reflect.DeepEqual(a.Configs, b.Configs) && reflect.DeepEqual(a.DefaultRoutes, b.DefaultRoutes)
}

// Compare the committed state, not the candidate being prepared. UI-only
// changes (theme, collapsed groups, etc.) do not invalidate a running build.
func sameConnectionSettings(a, b UserConfig) bool {
	return a.desired() == b.desired() &&
		a.AllowInsecureTLS == b.AllowInsecureTLS && a.KillSwitchEnabled == b.KillSwitchEnabled &&
		a.ClashAPIAddr == b.ClashAPIAddr && a.SplitTunnelMode == b.SplitTunnelMode &&
		slices.Equal(a.SplitTunnelProcesses, b.SplitTunnelProcesses) &&
		slices.Equal(a.ProxyDNSServers, b.ProxyDNSServers) && sameRoutes(a, b)
}

func snapshot(p ConfigProfile) *ConfigProfile {
	p.Pending, p.Previous = nil, nil
	p.PendingID, p.PendingFinal = "", ""
	return &p
}
func (p *ConfigProfile) clearPending() { p.Pending = nil; p.PendingID = ""; p.PendingFinal = "" }
func (p *ConfigProfile) changedFrom(old ConfigProfile) bool {
	return p.RawCache != old.RawCache || p.Name != old.Name || p.Fallback != old.Fallback || p.EffectiveFinal != old.EffectiveFinal ||
		!slices.Equal(p.CustomRules, old.CustomRules) || !sameRoutingFiles(p.Resources, old.Resources) || !maps.EqualFunc(p.ListASNs, old.ListASNs, slices.Equal[[]string])
}

func profileByID(cfg *UserConfig, id string) *ConfigProfile {
	if id == "" {
		return activeProfile(cfg)
	}
	for i := range cfg.Configs {
		if cfg.Configs[i].ID == id {
			return &cfg.Configs[i]
		}
	}
	return nil
}

func (m *Manager) previousFinal(p ConfigProfile, mods []ModuleEntry) confparser.Policy {
	if p.EffectiveFinal != "" {
		return p.EffectiveFinal
	}
	if p.RawCache == "" {
		return ""
	}
	base, _ := confparser.Parse(p.RawCache, "base")
	if base.Final == nil && p.Fallback != "" {
		base.Final = &confparser.Rule{Type: confparser.RuleFinal, Policy: p.Fallback}
	}
	var enabled []*confparser.Module
	for _, mod := range mods {
		if !mod.Enabled {
			continue
		}
		content := mod.Content
		if strings.TrimSpace(content) == "" && mod.Source != "" {
			if path := m.verified(p.Resources["module:"+sourceKey("", strings.TrimSpace(mod.Source))]); path != "" {
				if text, err := os.ReadFile(path); err == nil {
					content = string(text)
				}
			}
		}
		if c, err := parseRoutes(content, mod.Name, true); err == nil {
			enabled = append(enabled, &confparser.Module{Enabled: true, Config: c, Priority: mod.Priority})
		}
	}
	return confparser.Merge(base, enabled).Final.Policy
}

type geoSources struct{ Country, ASN string }
type routeEdit struct {
	background        bool
	retryPreset       bool
	addresses         *geoSources
	id                string
	add, refresh, geo bool
	edit              *ConfigProfile
	modules           *[]ModuleEntry
	decision, token   string
}

func (m *Manager) AddConfigProfile(ctx context.Context, name, source, raw string) (ConfigProfile, ConfInspection, error) {
	source, name = strings.TrimSpace(source), strings.TrimSpace(name)
	if name == "" {
		name = deriveConfigName(source)
	}
	if source == "" && raw == "" {
		raw = "[General]\nmtu = 1420\ndns-server = https://1.1.1.1/dns-query\nfallback-dns-server = 1.1.1.1\n\n[Rule]\nFINAL,DIRECT\n"
	}
	p := ConfigProfile{ID: fmt.Sprintf("cfg-%d", time.Now().UnixNano()), Name: name, Source: source, RawCache: raw}
	insp, err := m.changeRoutes(ctx, routeEdit{id: p.ID, add: true, edit: &p})
	if err != nil {
		return ConfigProfile{}, ConfInspection{}, err
	}
	cfg := m.GetConfig()
	if prof := profileByID(&cfg, p.ID); prof != nil {
		return *prof, insp, nil
	}
	return ConfigProfile{}, insp, errors.New("набор правил уже удалён")
}

func (m *Manager) UpdateConfigProfile(ctx context.Context, updated ConfigProfile) (ConfInspection, error) {
	if updated.ID == "" {
		return ConfInspection{}, errors.New("не выбран набор правил")
	}
	return m.changeRoutes(ctx, routeEdit{id: updated.ID, edit: &updated})
}
func (m *Manager) RefreshConfigProfile(ctx context.Context, id string) (ConfInspection, error) {
	return m.changeRoutes(ctx, routeEdit{id: id, refresh: true})
}
func (m *Manager) RefreshConfAndResources(ctx context.Context) (ConfInspection, error) {
	return m.changeRoutes(ctx, routeEdit{refresh: true, geo: true})
}
func (m *Manager) RefreshGeoDatabases() []string {
	insp, err := m.changeRoutes(context.Background(), routeEdit{geo: true})
	if err != nil {
		return []string{err.Error()}
	}
	return insp.Warnings
}

func shouldPromptGeoMigration080(cfg UserConfig) bool {
	if cfg.GeoMigration080Prompted {
		return false
	}
	country := strings.TrimSpace(cfg.CountryMMDBURL)
	asn := strings.TrimSpace(cfg.ASNMMDBURL)
	if country == presetCountryMMDBURL && asn == presetASNMMDBURL {
		return false
	}
	return len(cfg.Configs) > 0 || country != "" || asn != ""
}

func (m *Manager) DismissGeoMigration080() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg.GeoMigration080Prompted {
		return nil
	}
	prev := m.cfg.GeoMigration080Prompted
	m.cfg.GeoMigration080Prompted = true
	if err := m.saveConfigLocked(); err != nil {
		m.cfg.GeoMigration080Prompted = prev
		return err
	}
	return nil
}

func (m *Manager) ApplyGeoMigration080(ctx context.Context) (ConfInspection, error) {
	insp, err := m.changeRoutes(ctx, routeEdit{
		geo:       true,
		addresses: &geoSources{Country: presetCountryMMDBURL, ASN: presetASNMMDBURL},
	})
	if err != nil {
		return insp, err
	}
	if err := m.DismissGeoMigration080(); err != nil {
		return insp, err
	}
	return insp, nil
}

var errProfileSize = errors.New("текст набора правил превышает 8 МиБ")

// Downloads and verification never hold opMu. Recheck the snapshot under
// opMu before committing, so a slow request cannot overwrite a newer edit.
func (m *Manager) changeRoutes(ctx context.Context, op routeEdit) (insp ConfInspection, retErr error) {
	if op.edit != nil && len(op.edit.RawCache) > maxTextBytes {
		return insp, errProfileSize
	}
	m.mu.Lock()
	before := cloneConfig(m.cfg)
	cfgRev := m.configRev
	m.mu.Unlock()
	if op.geo && !op.refresh {
		sources := geoSources{before.CountryMMDBURL, before.ASNMMDBURL}
		if op.addresses != nil {
			sources = *op.addresses
		}
		if sources.Country != "" || sources.ASN != "" {
			modeKey := "fg"
			if op.background {
				modeKey = "bg"
			}
			key := geoKey(accessFor(ctx, before), sources.Country, sources.ASN, before.ActiveConfigID, modeKey, fmt.Sprintf("%d", cfgRev))
			return m.geoUpdates.do(ctx, key, func(runCtx context.Context) (ConfInspection, error) { return m.applyRoutes(runCtx, op, before) })
		}
	}
	return m.applyRoutes(ctx, op, before)
}

func (m *Manager) applyRoutes(ctx context.Context, op routeEdit, before UserConfig) (insp ConfInspection, retErr error) {
	cfg := cloneConfig(before)
	if op.add {
		cfg.Configs = append(cfg.Configs, ConfigProfile{ID: op.id})
		if cfg.ActiveConfigID == "" {
			cfg.ActiveConfigID = op.id
		}
	}
	p := profileByID(&cfg, op.id)
	if p == nil {
		return insp, errors.New("набор правил не найден")
	}
	old := *p
	if (op.refresh || op.geo) && !op.add && p.ID != "" {
		defer func() {
			if retErr != nil && !errors.Is(retErr, context.Canceled) {
				m.recordAttempt(ctx, op.background, before, old, retErr)
			}
		}()
	}
	a := accessFor(ctx, cfg)
	b, err := m.beginBuild(&cfg, a)
	if err != nil {
		return insp, err
	}
	defer b.close()
	b.background = op.background
	b.refresh, b.geo = op.refresh, op.geo
	if op.edit != nil {
		if !op.add && (op.edit.Revision != "" && op.edit.Revision != p.Revision || op.edit.Revision == "" && op.edit.LastUpdated != "" && op.edit.LastUpdated != p.LastUpdated) {
			return insp, errors.New("набор правил изменился, откройте его заново")
		}
		p.Name, p.Source = strings.TrimSpace(op.edit.Name), strings.TrimSpace(op.edit.Source)
		if p.Name == "" {
			p.Name = deriveConfigName(p.Source)
		}
		if err = a.check("", p.Source); err != nil {
			return insp, err
		}
		p.RawCache = op.edit.RawCache
		p.CustomRules = slices.Clone(op.edit.CustomRules)
		if !op.add && strings.TrimSpace(p.RawCache) == "" {
			return insp, errors.New("пустой набор правил не сохранён")
		}
	}
	if op.modules != nil && slices.Equal(*op.modules, before.Modules) {
		return m.InspectConf(), nil
	}
	if op.modules != nil {
		cfg.Modules = slices.Clone(*op.modules)
		var urls []string
		for _, mod := range cfg.Modules {
			urls = append(urls, mod.Source)
		}
		if err = a.check("", urls...); err != nil {
			return insp, err
		}
		// A global module edit invalidates all proposals made under the old priorities.
		for i := range cfg.Configs {
			c := &cfg.Configs[i]
			c.clearPending()
			c.Previous = nil
			c.EffectiveFinal = ""
		}
	}
	if op.decision != "" {
		switch op.decision {
		case "restore":
			if p.Previous == nil || p.Revision != op.token {
				return insp, errors.New("резервная версия уже изменилась")
			}
			*p = *p.Previous
		case "apply", "keep":
			if op.token == "" || p.Pending == nil || p.PendingID != op.token {
				return insp, errors.New("предложение устарело, проверьте набор правил")
			}
			if op.decision == "keep" {
				p.clearPending()
				p.ResultCode, p.Result = resultKept, "Оставлена текущая версия"
				return b.publish(ctx, before, cfg, p, compiler.CompileInput{}, false)
			}
			*p = *p.Pending
		default:
			return insp, errors.New("неизвестное действие")
		}
		b.pinned = true
	}
	if op.refresh && p.Source != "" {
		p.RawCache, err = a.fetchProfile(p.Source, op.retryPreset)
		if err != nil {
			return insp, fmt.Errorf("загрузка .conf: %w", err)
		}
		if old.RawCache != "" {
			prev, _ := confparser.Parse(old.RawCache, "base")
			next, err := parseRoutes(p.RawCache, "base", false)
			if err != nil {
				return insp, err
			}
			if prev.Final != nil && next.Final == nil {
				return insp, errLostFinal
			}
		}
	}
	if op.geo {
		if op.addresses == nil && !op.refresh && cfg.CountryMMDBURL == "" && cfg.ASNMMDBURL == "" {
			return m.InspectConf(), nil
		}
		if op.addresses != nil {
			cfg.CountryMMDBURL = strings.TrimSpace(op.addresses.Country)
			cfg.ASNMMDBURL = strings.TrimSpace(op.addresses.ASN)
			for _, pair := range []struct {
				url    string
				prefix string
			}{
				{cfg.CountryMMDBURL, "Country.mmdb"},
				{cfg.ASNMMDBURL, "Country-asn.mmdb"},
			} {
				if pair.url == "" {
					for k := range cfg.Databases {
						if k == pair.prefix || strings.HasPrefix(k, pair.prefix+":") {
							delete(cfg.Databases, k)
						}
					}
				}
			}
		}
		if err = a.check("", cfg.CountryMMDBURL, cfg.ASNMMDBURL); err != nil {
			return insp, err
		}
		for _, asn := range []bool{false, true} {
			if raw, _, _ := databaseInfo(cfg, asn); raw != "" {
				if _, err = b.database(asn, true); err != nil {
					return insp, err
				}
			}
		}
		cfg.HTTPApproved = a.approved
		if !op.refresh && (p.ID == "" || p.RawCache == "") && len(cfg.Modules) == 0 {
			insp, err = b.publish(ctx, before, cfg, p, compiler.CompileInput{}, false)
			insp.setWarnings(b.warnings)
			return insp, err
		}
	}
	expected := p.EffectiveFinal
	var node *subparser.Node
	if p.ID == cfg.ActiveConfigID && cfg.RoutingMode == string(compiler.RoutingModeConfig) {
		m.opMu.Lock()
		node = m.liveNode(m.applied())
		m.opMu.Unlock()
	}
	if node == nil {
		node = selectNode(m.Nodes(), cfg.ActiveNodeID, cfg.ActiveNodeName, cfg.ActiveNodeSourceID)
	}
	input, err := b.prepare(p, node)
	if err != nil {
		return insp, err
	}
	final := m.previousFinal(old, before.Modules)
	if b.pinned && expected != input.Merged.Final.Policy {
		return insp, errors.New("изменились модули, повторите обновление")
	}
	// Only extracted JSON files are consumed by sing-box. A new MMDB
	// with unchanged selected networks should not cycle a live tunnel.
	changed := p.changedFrom(old) || !slices.Equal(cfg.Modules, before.Modules)
	if op.geo && !op.refresh && !changed {
		// A database check must not replace the status of an outstanding
		// .conf proposal, nor clear an error from a different source.
		refs, format := p.Resources, p.NetworkFormat
		*p = old
		p.Resources, p.NetworkFormat = refs, format
		insp, err = b.publish(ctx, before, cfg, p, input, false)
		insp.setWarnings(b.warnings)
		return insp, err
	}
	p.LastAttempt = routeTime()
	p.LastUpdated = p.LastAttempt
	if changed || p.Source != old.Source || p.Revision == "" {
		p.Revision = GenerateSessionToken()
		p.Started = false
	}
	p.ResultCode, p.Result = resultChecked, "Проверено"
	if len(p.Advisories) > 0 {
		p.ResultCode, p.Result = resultNotes, "Проверено. Есть примечания в редакторе"
	}
	if len(b.warnings) > 0 {
		p.ResultCode, p.Result = resultWarnings, "Проверено с предупреждениями"
	}
	if !b.pinned && op.modules == nil && op.edit == nil && final != "" && final != p.EffectiveFinal {
		if p.ID == "" {
			return insp, errors.New("модуль меняет FINAL. Сначала добавьте набор правил в разделе «Правила»")
		}
		proposal := snapshot(*p)
		// Keep the entire currently published configuration, including databases.
		*p = old
		p.Pending, p.PendingFinal, p.PendingID = proposal, proposal.EffectiveFinal, GenerateSessionToken()
		p.EffectiveFinal = final
		p.LastAttempt = routeTime()
		p.ResultCode, p.Result = resultPending, fmt.Sprintf("FINAL %s → %s. До подтверждения действует прежняя версия", final, p.PendingFinal)
		cfg.Databases = before.Databases
		cfg.CountryMMDBURL, cfg.ASNMMDBURL = before.CountryMMDBURL, before.ASNMMDBURL
		return b.publish(ctx, before, cfg, p, input, false)
	}
	if !op.geo || op.refresh {
		p.clearPending()
	}
	if changed && old.RawCache != "" && op.modules == nil {
		if old.Previous == nil || op.decision != "" || old.Started {
			p.Previous = snapshot(old)
			p.Previous.EffectiveFinal = final
		} else {
			p.Previous = old.Previous
		}
	}
	insp, err = b.publish(ctx, before, cfg, p, input, changed)
	if op.geo && !op.refresh {
		insp.setWarnings(b.warnings)
	}
	return insp, err
}

func (b *routeBuild) publish(ctx context.Context, before, cfg UserConfig, p *ConfigProfile, in compiler.CompileInput, changed bool) (ConfInspection, error) {
	m := b.m
	if err := m.lockPublication(ctx, b.background); err != nil {
		return ConfInspection{}, err
	}
	defer m.opMu.Unlock()
	now := m.GetConfig()
	if !sameConnectionSettings(before, now) {
		if b.background {
			return ConfInspection{}, context.Canceled
		}
		return ConfInspection{}, errors.New("настройки изменились во время проверки, повторите обновление")
	}
	st := m.applied()
	if changed && st.State == engine.StateConnected && st.RoutingMode == "config" && p.ID == cfg.ActiveConfigID {
		if in.ActiveNode == nil || st.ActiveNodeID != in.ActiveNode.ID || st.ActiveNodeSourceID != in.ActiveNode.SourceID {
			return ConfInspection{}, errors.New("активный сервер изменился, выберите сервер заново")
		}
		if b.planHash != "" && b.planHash == m.activePlanHash && st.ActiveConfigID == p.ID && st.ActiveNodeSourceID == in.ActiveNode.SourceID && st.ActiveNodeName == in.ActiveNode.Name {
			p.Started = true
			if err := m.commitRoutes(cfg, false); err != nil {
				return ConfInspection{}, err
			}
		} else if _, err := m.activate(ctx, cfg, in, p.Diagnostics, b.planHash); err != nil {
			m.notifyStatus()
			return ConfInspection{}, err
		}
	} else if err := m.commitRoutes(cfg, false); err != nil {
		return ConfInspection{}, err
	}
	m.mu.Lock()
	m.lastRefresh = time.Now().UTC()
	m.mu.Unlock()
	m.notifyStatus()
	return m.InspectConfByID(p.ID), nil
}

func (m *Manager) recordAttempt(ctx context.Context, background bool, before UserConfig, old ConfigProfile, reason error) {
	if err := m.lockPublication(ctx, background); err != nil {
		return
	}
	defer m.opMu.Unlock()
	cfg := m.GetConfig()
	if !sameRoutes(before, cfg) {
		return
	}
	p := profileByID(&cfg, old.ID)
	if p == nil {
		return
	}
	p.LastAttempt = routeTime()
	p.ResultCode, p.Result = resultFailed, "Обновление не применено. "+engine.RedactSecrets(reason.Error())
	if err := m.commitRoutes(cfg, false); err != nil {
		m.orch.Logs().Ingest("WARN", "updater", "не удалось сохранить результат проверки")
	}
}
