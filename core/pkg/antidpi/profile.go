// Package antidpi manages the Windows-only, local HTTPS profiles.
package antidpi

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

type Resource struct {
	Host   string `json:"host"`
	Suffix bool   `json:"suffix"`
	Test   bool   `json:"test"`
}
type Service struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// Empty = automatic. "direct" explicitly opts out.
	Strategy  string     `json:"strategy"`
	Resources []Resource `json:"resources"`
}
type Config struct {
	Local    bool              `json:"local"`
	Auto     bool              `json:"auto"`
	Assist   bool              `json:"assist"`
	Services []Service         `json:"services"`
	VPN      map[string]string `json:"vpn"`
	Sources  map[string]string `json:"sources"`
}

func Defaults() Config {
	return Config{Auto: true, Assist: true, VPN: map[string]string{}, Sources: map[string]string{}, Services: []Service{
		{"youtube", "YouTube", true, "", []Resource{{"www.youtube.com", false, true}, {"i.ytimg.com", false, true}, {"googlevideo.com", true, false},
			{"youtube.com", false, false}, {"youtu.be", false, false}, {"youtubei.googleapis.com", false, false}, {"yt3.ggpht.com", false, false}, {"s.ytimg.com", false, false}}},
		{"discord", "Discord", true, "", []Resource{{"discord.com", true, true}, {"gateway.discord.gg", false, true}, {"cdn.discordapp.com", false, true},
			{"discord.gg", false, false}, {"discordapp.net", true, false}, {"discordapp.com", false, false}}},
		{"telegram", "Telegram Web", true, "", []Resource{{"web.telegram.org", false, true}}},
		{"github", "GitHub", false, "", []Resource{{"github.com", false, true}, {"raw.githubusercontent.com", false, false}}},
	}}
}

// Position variants from the standard blockcheck2 HTTPS matrix.
// The installer assigns each candidate a separate probe image name.
func Strategies() []string {
	out := []string{"direct"}
	for _, method := range []string{"multisplit", "multidisorder"} {
		for _, pos := range []string{"midsld", "2", "1", "sniext+1", "host+1", "1,midsld"} {
			out = append(out, method+":pos="+pos)
		}
	}
	return out
}

var idPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,96}$`)
var errInvalid = errors.New("invalid")

func Domain(s string) (string, error) {
	h, e := idna.Lookup.ToASCII(strings.TrimSuffix(strings.TrimSpace(s), "."))
	h = strings.ToLower(h)
	if e != nil || len(h) > 253 || !strings.Contains(h, ".") {
		return "", errInvalid
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return "", errInvalid
	}
	for _, part := range strings.Split(h, ".") {
		if len(part) < 1 || len(part) > 63 {
			return "", errInvalid
		}
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(h); err != nil {
		return "", errInvalid
	}
	_, icann := publicsuffix.PublicSuffix(h)
	if !icann { // Private suffixes such as github.io still need a real TLD.
		_, ok := publicsuffix.PublicSuffix(h[strings.LastIndexByte(h, '.')+1:])
		if !ok {
			return "", errInvalid
		}
	}
	return h, nil
}
func (c Config) Validate() error {
	if len(c.Services) > 32 || len(c.VPN)+len(c.Sources) > 2048 {
		return errInvalid
	}
	for _, m := range []map[string]string{c.VPN, c.Sources} {
		for k, v := range m {
			if !idPattern.MatchString(k) || (v != "direct" && v != "record" && v != "packet") {
				return errInvalid
			}
		}
	}
	ids := map[string]bool{}
	names := map[string]bool{}
	var seen []Resource
	size := 0
	for i := range c.Services {
		s := &c.Services[i]
		s.Name = strings.TrimSpace(s.Name)
		name := strings.ToLower(s.Name)
		if !idPattern.MatchString(s.ID) || ids[s.ID] || name == "" || names[name] || len([]rune(name)) > 60 || strings.IndexFunc(name, unicode.IsControl) >= 0 || len(s.Resources) < 1 || len(s.Resources) > 24 {
			return errInvalid
		}
		ids[s.ID] = true
		names[name] = true
		ok := s.Strategy == ""
		for _, v := range Strategies() {
			ok = ok || s.Strategy == v
		}
		if !ok {
			return errInvalid
		}
		for j, r := range s.Resources {
			h, e := Domain(r.Host)
			if e != nil {
				return errors.New("domain")
			}
			r.Host = h
			s.Resources[j] = r
			size += len(h) + 2
			if size > 12000 || len(seen) >= 128 {
				return errInvalid
			}
			for _, prev := range seen {
				if h == prev.Host || prev.Suffix && strings.HasSuffix(h, "."+prev.Host) || r.Suffix && strings.HasSuffix(prev.Host, "."+h) {
					return errors.New("overlap")
				}
			}
			seen = append(seen, r)
		}
	}
	return nil
}

func probeName(i int) string { return fmt.Sprintf("neeo-probe-%d.exe", i) }
func arguments(c Config, results map[string]Result) []string {
	a := []string{"--wf-tcp-out=443", "--lua-init=@zapret-lib.lua", "--lua-init=@zapret-antidpi.lua"}
	own := []string{"neeo-vpn.exe"}
	for i, strategy := range Strategies() {
		name := fmt.Sprintf("probe%d", i)
		own = append(own, probeName(i))
		if i == 0 {
			continue
		}
		a = append(a, "--applist="+name+":"+probeName(i), "--filter-applist="+name, "--filter-tcp=443", "--filter-l7=tls", "--payload=tls_client_hello", "--lua-desync="+strategy, "--new")
	}
	a = append(a, "--applist=own:"+strings.Join(own, ","))
	for _, s := range c.Services {
		v := s.Strategy
		if v == "" {
			v = results[s.ID].Choice
		}
		if v == "" {
			v = Strategies()[1]
		}
		if !s.Enabled || v == "direct" {
			continue
		}
		var domains []string
		for _, r := range s.Resources {
			h := r.Host
			if !r.Suffix {
				h = "^" + h
			}
			domains = append(domains, h)
		}
		a = append(a, "--filter-applist=own", "--filter-applist-neg", "--filter-tcp=443", "--filter-l7=tls", "--hostlist-domains="+strings.Join(domains, ","), "--payload=tls_client_hello", "--lua-desync="+v, "--new")
	}
	return a
}
