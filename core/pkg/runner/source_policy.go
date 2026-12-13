package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"
)

// A grant covers one exact URL. Redirects also bind the destination to the
// initiating source. Neither the URL path nor its credentials enter the dialog.
type sourceConsent struct {
	IDs   []string `json:"ids"`
	Hosts []string `json:"hosts"`
}

func (c *sourceConsent) Error() string {
	return "Требуется разрешение на незашифрованную загрузку по HTTP. Адрес и содержимое могут прочитать или изменить в сети. Продолжайте, только если доверяете источнику и сети.\n" + strings.Join(c.Hosts, "\n")
}

type choiceKey struct{}
type choices struct {
	grants []string
	final  confparser.Policy
}

func sourceContext(r *http.Request) context.Context {
	rawGrants := strings.Split(r.Header.Get("X-Neeo-Allow-HTTP"), ",")
	grants := make([]string, 0, len(rawGrants))
	for _, g := range rawGrants {
		if g = strings.TrimSpace(g); g != "" {
			grants = append(grants, g)
		}
	}
	return context.WithValue(r.Context(), choiceKey{}, choices{
		grants: grants,
		final:  confparser.Policy(strings.TrimSpace(r.Header.Get("X-Neeo-Final"))),
	})
}

// AllowHTTPSource records an explicit per-URL CLI choice for this operation.
func AllowHTTPSource(ctx context.Context, raw string) context.Context {
	opts, _ := ctx.Value(choiceKey{}).(choices)
	opts.grants = append(opts.grants, sourceKey("", strings.TrimSpace(raw)))
	return context.WithValue(ctx, choiceKey{}, opts)
}
func sourceKey(origin, raw string) string {
	h := sha256.Sum256([]byte(origin + "\x00" + raw))
	return hex.EncodeToString(h[:])
}

type downloadAccess struct {
	mu       sync.Mutex
	ctx      context.Context
	options  choices
	approved map[string]string
}

func (a *downloadAccess) snapshotApproved() map[string]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return maps.Clone(a.approved)
}

func accessFor(ctx context.Context, cfg UserConfig) *downloadAccess {
	opts, _ := ctx.Value(choiceKey{}).(choices)
	grants := maps.Clone(cfg.HTTPApproved)
	if grants == nil {
		grants = make(map[string]string)
	}
	return &downloadAccess{ctx: ctx, options: opts, approved: grants}
}

func (a *downloadAccess) check(origin string, sources ...string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	var prompt sourceConsent
	seen := map[string]bool{}
	for _, s := range sources {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return errors.New("нужен корректный адрес источника HTTP или HTTPS")
		}
		if u.Scheme != "http" {
			continue
		}
		key := sourceKey(origin, s)
		if a.approved[key] != "" || seen[key] {
			continue
		}
		seen[key] = true
		label := u.Host
		if origin != "" {
			from, _ := url.Parse(origin)
			if from != nil {
				label = from.Host + " → " + label
			}
		}
		if slices.Contains(a.options.grants, key) {
			a.approved[key] = label
			continue
		}
		prompt.IDs = append(prompt.IDs, key)
		prompt.Hosts = append(prompt.Hosts, label+"  ·  "+key[:8])
	}
	if len(prompt.IDs) > 0 {
		return &prompt
	}
	return nil
}

// One-time migration only trusts addresses already present on disk, never
// links learned from a subsequent download or a redirect.
func migrateSources(cfg *UserConfig) {
	if cfg.SourcePolicyVersion != 0 {
		return
	}
	cfg.SourcePolicyVersion = 1
	a := accessFor(context.Background(), *cfg)
	add := func(raw string) {
		s := strings.TrimSpace(raw)
		if u, err := url.Parse(s); err == nil && u.Scheme == "http" && u.Hostname() != "" {
			a.approved[sourceKey("", s)] = u.Host
		}
	}
	addRules := func(raw string) {
		if c, err := confparser.Parse(raw, "base"); err == nil {
			for _, r := range c.Rules {
				if r.Type == confparser.RuleRuleSet {
					add(r.Value)
				}
			}
		}
	}
	for _, raw := range cfg.SubscriptionURLs {
		add(raw)
	}
	add(cfg.CountryMMDBURL)
	add(cfg.ASNMMDBURL)
	for _, m := range cfg.Modules {
		add(m.Source)
		addRules(m.Content)
	}
	for i := range cfg.Configs {
		p := &cfg.Configs[i]
		add(p.Source)
		addRules(p.RawCache)
		for _, r := range p.CustomRules {
			if strings.EqualFold(r.Type, "RULE-SET") {
				add(r.Value)
			}
		}
		// Keep the historical default for existing nonempty profiles only.
		if c, _ := confparser.Parse(p.RawCache, "base"); c != nil && c.Final == nil && len(c.Rules) > 0 && len(c.InvalidRules) == 0 {
			p.Fallback = confparser.PolicyDIRECT
		}
	}
	cfg.HTTPApproved = a.approved
}

type sourceTransport struct {
	base http.RoundTripper
}

func (t sourceTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r, err := t.base.RoundTrip(req)
	if err == nil && (r.StatusCode == http.StatusPartialContent || r.Header.Get("Content-Range") != "") {
		r.Body.Close()
		return nil, errPartial
	}
	return r, err
}

var errPartial = errors.New("сервер вернул только часть файла")

// The caller checks all initial URLs as a group. CheckRedirect runs before
// any bytes can be sent to a different address, including on chains of hops.
func (a *downloadAccess) client(base *http.Client) *http.Client {
	if base == nil {
		base = &http.Client{Timeout: 20 * time.Second}
	}
	c := *base
	if c.Transport == nil {
		c.Transport = http.DefaultTransport
	}
	c.Transport = sourceTransport{base: c.Transport}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("слишком много перенаправлений")
		}
		if err := a.check(via[0].URL.String(), req.URL.String()); err != nil {
			return err
		}
		if req.URL.Scheme == "http" {
			req.Header.Del("Referer")
		}
		if base.CheckRedirect != nil {
			return base.CheckRedirect(req, via)
		}
		return nil
	}
	return &c
}

func safeDownloadError(err error) error {
	var prompt *sourceConsent
	if errors.As(err, &prompt) {
		return prompt
	}
	if errors.Is(err, errPartial) {
		return errPartial
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("истекло время загрузки")
	}
	var network *url.Error
	if errors.As(err, &network) {
		return errors.New("не удалось получить ответ от источника")
	}
	return err
}
