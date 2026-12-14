package runner

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/compiler"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

var errChooseFinal = errors.New("В наборе правил нет FINAL. Выберите маршрут для трафика, который не совпал ни с одним правилом.")
var errLostFinal = errors.New("исчезло ранее заданное правило FINAL, обновление отклонено")

func parseRoutes(raw, label string, module bool) (*confparser.Config, error) {
	s := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if s == "" || strings.HasPrefix(s, "<") || !utf8.ValidString(raw) || strings.ContainsRune(raw, 0) {
		return nil, errors.New("пустой файл, HTML или повреждённый текст вместо правил")
	}
	parsed, err := confparser.Parse(raw, label)
	if err != nil {
		return nil, err
	}
	if n := len(parsed.InvalidRules); n > 0 {
		return nil, fmt.Errorf("%s. Ошибок в правилах — %d. Изменения не применены", parsed.InvalidRules[0], n)
	}
	if len(parsed.Rules) == 0 && parsed.Final == nil && (!module || len(parsed.General.ExplicitKeys) == 0) {
		return nil, errors.New("нет поддерживаемых правил или FINAL")
	}
	return parsed, nil
}

func (b *routeBuild) module(p *ConfigProfile, old ConfigProfile, mod ModuleEntry) (*confparser.Config, error) {
	label := "module:" + mod.Name
	raw := strings.TrimSpace(mod.Source)
	if raw == "" || strings.TrimSpace(mod.Content) != "" {
		return parseRoutes(mod.Content, label, true)
	}
	key := "module:" + sourceKey("", raw)
	ref := old.Resources[key]
	var cached *confparser.Config
	if path := b.m.verified(ref); path != "" {
		if data, err := os.ReadFile(path); err == nil {
			cached, _ = parseRoutes(string(data), label, true)
		}
	}
	if cached != nil && !b.refresh {
		p.Resources[key] = ref
		return cached, nil
	}
	if b.pinned {
		return nil, errors.New("нет сохранённого модуля")
	}
	text, err := b.access.fetchTextSource(raw)
	var parsed *confparser.Config
	if err == nil {
		parsed, err = parseRoutes(text, label, true)
	}
	if err == nil && cached != nil && cached.Final != nil && parsed.Final == nil {
		err = errLostFinal
	}
	if err != nil {
		var prompt *sourceConsent
		if errors.As(err, &prompt) || cached == nil {
			return nil, err
		}
		p.Resources[key] = ref
		b.warnings = append(b.warnings, fmt.Sprintf("Модуль «%s». Применена сохранённая копия. %v", mod.Name, err))
		return cached, nil
	}
	tmp := filepath.Join(b.dir, "module.txt")
	if err = os.WriteFile(tmp, []byte(text), 0600); err != nil {
		return nil, err
	}
	p.Resources[key], err = b.m.retain(tmp)
	return parsed, err
}

func (b *routeBuild) merge(p *ConfigProfile, old ConfigProfile) (*confparser.MergedConfig, error) {
	raw := p.RawCache
	if p.ID == "" {
		raw = "[Rule]\nFINAL,PROXY"
		p.Name = "Без набора правил (весь трафик)"
	} else if strings.TrimSpace(raw) == "" && p.Source != "" && !b.pinned {
		fetched, err := b.access.fetchTextSource(p.Source)
		if err != nil {
			return nil, fmt.Errorf("загрузка .conf: %w", err)
		}
		raw = fetched
		p.RawCache = raw
		p.LastUpdated = routeTime()
	}
	base, err := parseRoutes(raw, "base", false)
	if err != nil {
		return nil, err
	}
	base.Name = p.Name
	if base.Final == nil {
		if p.Fallback == "" {
			p.Fallback = b.access.options.final
		}
		switch p.Fallback {
		case confparser.PolicyDIRECT, confparser.PolicyPROXY, confparser.PolicyREJECT:
			base.Final = &confparser.Rule{Type: confparser.RuleFinal, Policy: p.Fallback, Source: "user"}
		default:
			return nil, errChooseFinal
		}
	} else {
		p.Fallback = ""
	}
	var custom []confparser.Rule
	for i, r := range p.CustomRules {
		if !r.Enabled {
			continue
		}
		rule := confparser.Rule{Type: confparser.RuleType(strings.ToUpper(strings.TrimSpace(r.Type))), Value: strings.TrimSpace(r.Value), Policy: confparser.Policy(strings.ToUpper(strings.TrimSpace(r.Policy))), NoResolve: r.NoResolve, Source: "config-override"}
		if err := confparser.ValidateRule(rule); err != nil {
			return nil, fmt.Errorf("правило пользователя %d. %w", i+1, err)
		}
		custom = append(custom, rule)
	}
	base.Rules = append(custom, base.Rules...)
	var modules []*confparser.Module
	for _, mod := range b.cfg.Modules {
		if !mod.Enabled {
			continue
		}
		parsed, err := b.module(p, old, mod)
		if err != nil {
			var prompt *sourceConsent
			if mod.Required || errors.As(err, &prompt) || ((b.pinned || b.refresh) && old.Resources["module:"+sourceKey("", strings.TrimSpace(mod.Source))] != "") {
				return nil, fmt.Errorf("модуль «%s»: %w", mod.Name, err)
			}
			b.warnings = append(b.warnings, fmt.Sprintf("Модуль «%s» пропущен. %v", mod.Name, err))
			continue
		}
		modules = append(modules, &confparser.Module{ID: mod.ID, Name: mod.Name, Enabled: true, Priority: mod.Priority, Config: parsed})
	}
	merged := confparser.Merge(base, modules)
	p.EffectiveFinal = merged.Final.Policy
	return merged, nil
}

func (b *routeBuild) prepare(p *ConfigProfile, node *subparser.Node) (compiler.CompileInput, error) {
	in := b.m.baseInput(*b.cfg, node)
	in.RoutingMode = compiler.RoutingModeConfig
	in.ConfigID = p.ID
	in.StrictRuleSets = true
	old := *p
	p.Resources = map[string]string{}
	if !b.pinned {
		p.NetworkFormat = networkFormat
	}
	p.ListASNs = map[string][]string{}
	merged, err := b.merge(p, old)
	if err != nil {
		return in, err
	}
	in.Merged = merged
	if err = b.access.check("", merged.RuleSetURLs...); err != nil {
		return in, err
	}
	in.RuleSetPaths = map[string]string{}
	in.IPOnlyRuleSets = map[string]bool{}
	extra := map[string][]string{}
	for _, raw := range merged.RuleSetURLs {
		path, asns, err := b.list(p, old, raw)
		if err != nil {
			return in, err
		}
		in.RuleSetPaths[raw], extra[raw] = path, asns
		if path != "" {
			// Generated v3 JSON holds one rule with all domain fields before ip_cidr.
			file, err := os.Open(path)
			if err != nil {
				return in, err
			}
			var header [256]byte
			n, readErr := file.Read(header[:])
			file.Close()
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return in, readErr
			}
			in.IPOnlyRuleSets[raw] = !bytes.Contains(header[:n], []byte("\"domain"))
		}
	}
	// Expand ASN members at their original position, with the list's policy.
	var countries, asns []string
	var expanded []confparser.Rule
	seen := map[string]bool{}
	add := func(r confparser.Rule) {
		expanded = append(expanded, r)
		v := strings.ToUpper(r.Value)
		switch r.Type {
		case confparser.RuleGeoIP:
			if v != "PRIVATE" && v != "LAN" && !seen[v] {
				countries = append(countries, v)
				seen[v] = true
			}
		case confparser.RuleIPASN:
			v = strings.TrimPrefix(v, "AS")
			if !seen[v] {
				asns = append(asns, v)
				seen[v] = true
			}
		}
	}
	for _, r := range merged.Rules {
		if r.Type != confparser.RuleRuleSet {
			add(r)
			continue
		}
		if in.RuleSetPaths[r.Value] != "" {
			add(r)
		}
		for _, asn := range extra[r.Value] {
			one := r
			one.Type, one.Value = confparser.RuleIPASN, asn
			add(one)
		}
	}
	merged.Rules = expanded
	in.GeoIPRuleSetPaths, err = b.networks(p, old, false, countries)
	if err != nil {
		return in, err
	}
	in.ASNRuleSetPaths, err = b.networks(p, old, true, asns)
	if err != nil {
		return in, err
	}
	if err = b.access.ctx.Err(); err != nil {
		return in, err
	}
	// A dry compile also works on first import before the user adds a server.
	check := in
	if check.ActiveNode == nil {
		check.ActiveNode = &subparser.Node{Protocol: subparser.ProtocolTrojan, Server: "192.0.2.1", Port: 443, Password: "validation"}
	}
	plan, err := compiler.Compile(check)
	if err != nil {
		return in, err
	}
	if err = engine.ValidateOptions(plan.SingBoxConfig); err != nil {
		return in, err
	}
	// Compare validated plans before the runtime substitutes random bridge
	// credentials, ports and physical DNS answers. The digest stays in memory.
	h := sha256.New()
	if err := json.NewEncoder(h).Encode([]any{plan.SingBoxConfig, plan.XrayConfig, p.ID, p.Name, merged.ActiveModules}); err != nil {
		return in, err
	}
	b.planHash = string(h.Sum(nil))
	p.Advisories = slices.Clone(plan.Warnings)
	p.Diagnostics = b.warnings
	b.cfg.HTTPApproved = b.access.approved
	return in, nil
}

func activeProfile(cfg *UserConfig) *ConfigProfile {
	for i := range cfg.Configs {
		if cfg.Configs[i].ID == cfg.ActiveConfigID {
			return &cfg.Configs[i]
		}
	}
	if len(cfg.Configs) > 0 {
		return &cfg.Configs[0]
	}
	return &cfg.DefaultRoutes
}
