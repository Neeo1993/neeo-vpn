package runner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/ruleset"
)

func cloneProfile(p ConfigProfile) ConfigProfile {
	p.CustomRules = slices.Clone(p.CustomRules)
	p.Resources = maps.Clone(p.Resources)
	p.Diagnostics = slices.Clone(p.Diagnostics)
	p.Advisories = slices.Clone(p.Advisories)
	p.ListASNs = maps.Clone(p.ListASNs)
	for k, v := range p.ListASNs {
		p.ListASNs[k] = slices.Clone(v)
	}
	if p.Pending != nil {
		c := cloneProfile(*p.Pending)
		p.Pending = &c
	}
	if p.Previous != nil {
		c := cloneProfile(*p.Previous)
		p.Previous = &c
	}
	return p
}

// Files referenced by a live sing-box plan must never change in place. The
// single atomic user_config.json rename publishes the full set of references.
func (m *routingManager) storeDir() string { return m.routingDir }
func (m *routingManager) stored(name string) string {
	ext := filepath.Ext(name)
	if ext != ".json" && ext != ".mmdb" && ext != ".txt" {
		return ""
	}
	stem := strings.TrimSuffix(name, ext)
	if len(stem) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(stem); err != nil {
		return ""
	}
	return filepath.Join(m.storeDir(), name)
}

func digestFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	h := sha256.New()
	if _, err = io.Copy(h, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)) + filepath.Ext(path), nil
}

func (m *routingManager) verified(name string) string {
	path := m.stored(name)
	if path != "" {
		if sum, err := digestFile(path); err == nil && sum == name {
			return path
		}
	}
	return ""
}

func (m *routingManager) retain(path string) (string, error) {
	name, err := digestFile(path)
	if err != nil {
		return "", err
	}
	dest := m.stored(name)
	if dest == "" {
		return "", errors.New("неизвестный тип файла правил")
	}
	m.storeMu.Lock()
	defer m.storeMu.Unlock()
	if m.verified(name) != "" {
		return name, nil
	}
	if err = os.Chmod(path, 0600); err != nil {
		return "", err
	}
	return name, os.Rename(path, dest)
}

// Jobs may download concurrently. Sweep only when no job can still reference
// an unpublished file. The old cache layout is read-only during migration.
func (m *routingManager) openStore() (string, error) {
	m.storeMu.Lock()
	defer m.storeMu.Unlock()
	if err := os.MkdirAll(m.storeDir(), 0700); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(m.storeDir(), ".stage-")
	if err == nil {
		m.storeUsers++
	}
	return dir, err
}

func (m *Manager) closeStore(dir string) {
	m.storeMu.Lock()
	defer m.storeMu.Unlock()
	if dir != "" {
		_ = os.RemoveAll(dir)
		m.storeUsers--
	}
	if m.storeUsers != 0 {
		return
	}
	m.mu.Lock()
	if m.configCorrupt {
		m.mu.Unlock()
		return
	}
	keep := map[string]bool{}
	for _, v := range m.cfg.Databases {
		keep[v] = true
	}
	mark := func(p *ConfigProfile) {
		if p != nil {
			for _, v := range p.Resources {
				keep[v] = true
			}
		}
	}
	for i := range m.cfg.Configs {
		p := &m.cfg.Configs[i]
		mark(p)
		mark(p.Previous)
		mark(p.Pending)
	}
	mark(&m.cfg.DefaultRoutes)
	m.mu.Unlock()
	files, _ := os.ReadDir(m.storeDir())
	for _, f := range files {
		if !keep[f.Name()] {
			if path := m.stored(f.Name()); path != "" {
				_ = os.Remove(path)
			}
			if f.IsDir() && strings.HasPrefix(f.Name(), ".stage-") {
				_ = os.RemoveAll(filepath.Join(m.storeDir(), f.Name()))
			}
		}
	}
}

func (m *routingManager) listPath(p ConfigProfile, raw string) string {
	if name := p.Resources[ruleset.CacheKey(raw)]; name != "" {
		return m.stored(name)
	}
	return m.cache.PathForURL(raw)
}

func databaseInfo(cfg UserConfig, asn bool) (string, string, string) {
	raw, name := cfg.CountryMMDBURL, "Country.mmdb"
	if asn {
		raw, name = cfg.ASNMMDBURL, "Country-asn.mmdb"
	}
	raw = strings.TrimSpace(raw)
	return raw, name, name + ":" + sourceKey("", raw)
}
func (m *Manager) databasePath(cfg UserConfig, asn bool) string {
	_, name, key := databaseInfo(cfg, asn)
	if ref := cfg.Databases[key]; ref != "" {
		return m.stored(ref)
	}
	// The legacy files have no provenance. Never use one for a changed URL.
	if cfg.Databases[name] == "legacy:"+key {
		return filepath.Join(m.dataDir, "geoip", name)
	}
	return ""
}

type routeBuild struct {
	background bool
	planHash   string
	m          *Manager
	cfg        *UserConfig
	access     *downloadAccess
	dir        string
	cache      *ruleset.CacheManager
	refresh    bool
	geo        bool
	pinned     bool
	warnings   []string
}

func (m *Manager) beginBuild(cfg *UserConfig, a *downloadAccess) (*routeBuild, error) {
	dir, err := m.openStore()
	if err != nil {
		return nil, err
	}
	cache := ruleset.NewCacheManager(dir)
	cache.Context = a.ctx
	cache.DirectClient = a.client(m.cache.DirectClient)
	if m.cache.ProxyClient != nil {
		cache.ProxyClient = a.client(m.cache.ProxyClient)
	} else if m.orch != nil && m.orch.HasProxyDialer() && m.applied().State == engine.StateConnected {
		cache.ProxyClient = a.client(&http.Client{
			Timeout: 25 * time.Second,
			Transport: &http.Transport{
				DialContext:       m.orch.DialProxy,
				ForceAttemptHTTP2: true,
			},
		})
	}
	return &routeBuild{m: m, cfg: cfg, access: a, dir: dir, cache: cache}, nil
}

func (b *routeBuild) close() { b.m.closeStore(b.dir) }

func (b *routeBuild) database(asn, force bool) (string, error) {
	raw, name, key := databaseInfo(*b.cfg, asn)
	// Forced refresh validates the old MMDB only on fallback. retain()
	// verifies an existing identical file before reusing its digest.
	saved := func() string {
		if ref := b.cfg.Databases[key]; ref != "" {
			return b.m.verified(ref)
		}
		path := b.m.databasePath(*b.cfg, asn)
		if fileExistsNonEmpty(path) {
			return path
		}
		return ""
	}
	if !force || raw == "" {
		if old := saved(); old != "" {
			return old, nil
		}
		if raw == "" {
			return "", fmt.Errorf("для правил необходима %s. Укажите базу в настройках GeoLite2", name)
		}
	}
	if err := b.access.check("", raw); err != nil {
		return "", err
	}
	download, err := b.downloadDatabase(raw, name)
	if err != nil {
		err = safeDownloadError(err)
		var prompt *sourceConsent
		old := saved()
		if old == "" || errors.As(err, &prompt) {
			return "", fmt.Errorf("%s: %w", name, err)
		}
		b.warnings = append(b.warnings, fmt.Sprintf("%s. Используется сохранённая база. %v", name, err))
		return old, nil
	}
	ref := download.ref
	maps.Copy(b.access.approved, download.approved)
	if b.cfg.Databases == nil {
		b.cfg.Databases = map[string]string{}
	}
	for k := range b.cfg.Databases {
		if strings.HasPrefix(k, name+":") || k == name {
			delete(b.cfg.Databases, k)
		}
	}
	b.cfg.Databases[key] = ref
	return b.m.stored(ref), nil
}

func validateList(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var rs ruleset.SingBoxRuleSet
	if json.Unmarshal(data, &rs) != nil || rs.Version != 3 || len(rs.Rules) == 0 {
		return errors.New("пустой или повреждённый список")
	}
	for _, r := range rs.Rules {
		if len(r.Domain)+len(r.DomainKeyword)+len(r.DomainSuffix)+len(r.IPCIDR) == 0 {
			return errors.New("правило без условий")
		}
	}
	return nil
}

// Keep the exact URL's last verified file on a failed refresh. An ASN-only
// list has no domain/IP matcher of its own and is expanded by the caller.
func (b *routeBuild) list(p *ConfigProfile, old ConfigProfile, raw string) (string, []string, error) {
	key := ruleset.CacheKey(raw)
	prev := old.Resources[key]
	path := b.m.verified(prev)
	asns := old.ListASNs[key]
	if prev == "" && !b.pinned {
		legacy := b.m.cache.PathForURL(raw)
		if fileExistsNonEmpty(legacy) && validateList(legacy) == nil {
			data, err := os.ReadFile(legacy)
			if err != nil {
				return "", nil, err
			}
			tmp := b.cache.PathForURL(raw)
			if err = os.WriteFile(tmp, data, 0600); err != nil {
				return "", nil, err
			}
			prev, err = b.m.retain(tmp)
			if err != nil {
				return "", nil, err
			}
			path = b.m.stored(prev)
		}
	}
	if b.pinned && path == "" {
		return "", nil, errors.New("сохранённый RULE-SET недоступен, повторите обновление")
	}
	if err := b.access.ctx.Err(); err != nil {
		return "", nil, err
	}
	if b.refresh || path == "" {
		fresh, stats, _, err := b.cache.Refresh(raw, false)
		if err != nil {
			var prompt *sourceConsent
			err = safeDownloadError(err)
			if errors.As(err, &prompt) || path == "" {
				return "", nil, fmt.Errorf("RULE-SET %s: %w", key, err)
			}
			b.warnings = append(b.warnings, fmt.Sprintf("RULE-SET %s. Используется сохранённый список. %v", key, err))
		} else {
			prev, err = b.m.retain(fresh)
			if err != nil {
				return "", nil, err
			}
			path = b.m.stored(prev)
			asns = stats.ASNs
			if stats.Unsupported > 0 {
				b.warnings = append(b.warnings, fmt.Sprintf("RULE-SET %s: пропущено неподдерживаемых директив — %d", key, stats.Unsupported))
			}
		}
	}
	p.Resources[key] = prev
	if len(asns) > 0 {
		p.ListASNs[key] = asns
		if validateList(path) != nil {
			path = ""
		}
	}
	return path, asns, nil
}

func (b *routeBuild) networks(p *ConfigProfile, old ConfigProfile, asn bool, values []string) (map[string]string, error) {
	out := map[string]string{}
	if len(values) == 0 {
		return out, nil
	}
	_, name, key := databaseInfo(*b.cfg, asn)
	prefix := "country:"
	if asn {
		prefix = "asn:"
	}
	refDB := b.cfg.Databases[key]
	// Opening a saved (possibly restored) profile must use its validated
	// bundle. Never combine extracted lists from two versions of an MMDB.
	if b.pinned || (!b.geo && !b.refresh && old.NetworkFormat == networkFormat && old.Resources[name] != "" && old.Resources[name] != refDB) {
		own := make(map[string]string, len(values))
		for _, v := range values {
			if path := b.m.verified(old.Resources[prefix+v]); path != "" {
				own[v] = path
			}
		}
		if len(own) == len(values) {
			for v := range own {
				p.Resources[prefix+v] = old.Resources[prefix+v]
			}
			p.Resources[name] = old.Resources[name]
			return own, nil
		}
		if b.pinned {
			return nil, fmt.Errorf("повреждены сохранённые правила %s", name)
		}
	}
	p.Resources[name] = refDB
	var wanted []string
	// Only borrow a list from a profile with the exact database digest,
	// extraction format and rule key. Pinned proposals use their own files.
	index := make(map[string]string)
	add := func(profile ConfigProfile) {
		if profile.NetworkFormat != networkFormat || refDB == "" || profile.Resources[name] != refDB {
			return
		}
		for k, ref := range profile.Resources {
			if strings.HasPrefix(k, prefix) {
				index[k] = ref
			}
		}
	}
	for _, profile := range b.cfg.Configs {
		add(profile)
	}
	add(b.cfg.DefaultRoutes)
	add(old)
	for _, value := range values {
		k := prefix + value
		ref := index[k]
		if refDB == "" && old.Resources[name] == "" && !b.refresh && !b.geo {
			ref = old.Resources[k]
		}
		if path := b.m.verified(ref); path != "" {
			out[value] = path
			p.Resources[k] = ref
		} else {
			wanted = append(wanted, value)
		}
	}
	if len(wanted) == 0 {
		return out, nil
	}
	path, err := b.database(asn, false)
	if err != nil {
		return nil, err
	}
	extract := ruleset.ExtractCountriesFromMMDB
	if asn {
		extract = ruleset.ExtractASNsFromMMDB
	}
	files, err := extract(path, wanted, b.dir)
	if err != nil {
		return nil, fmt.Errorf("ошибка чтения %s: %w", name, err)
	}
	for _, value := range wanted {
		f := files[value]
		if validateList(f) != nil {
			return nil, fmt.Errorf("в %s нет сетей для %s. Проверьте источник базы в настройках GeoLite2", name, value)
		}
		ref, err := b.m.retain(f)
		if err != nil {
			return nil, err
		}
		p.Resources[prefix+value] = ref
		out[value] = b.m.stored(ref)
	}
	p.Resources[name] = b.cfg.Databases[key]
	return out, nil
}
