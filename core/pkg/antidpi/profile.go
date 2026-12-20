// Package antidpi manages the local HTTPS profiles.
package antidpi

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const DiscordCDN = "cdn.discordapp.com"
const YouTubeImages = "i.ytimg.com"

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
	QUIC      string     `json:"quic"`
	Resources []Resource `json:"resources"`
}
type Config struct {
	Voice    bool              `json:"voice"`
	Managed  bool              `json:"managed"`
	Local    bool              `json:"local"`
	Auto     bool              `json:"auto"`
	Assist   bool              `json:"assist"`
	Services []Service         `json:"services"`
	VPN      map[string]string `json:"vpn"`
	Sources  map[string]string `json:"sources"`
}

func Defaults() Config {
	return Config{Voice: true, Managed: true, Auto: true, Assist: true, VPN: map[string]string{}, Sources: map[string]string{}, Services: []Service{
		{"youtube", "YouTube", true, "", "", []Resource{{"www.youtube.com", false, true}, {YouTubeImages, false, true}, {"googlevideo.com", true, false},
			{"youtube.com", false, false}, {"youtu.be", false, false}, {"youtubei.googleapis.com", false, false}, {"yt3.ggpht.com", false, false}, {"s.ytimg.com", false, false}}},
		{"discord", "Discord", true, "", "", []Resource{{"discord.com", true, true}, {"gateway.discord.gg", false, true}, {DiscordCDN, false, true},
			{"discord.gg", false, false}, {"discordapp.net", true, false}, {"discordapp.com", false, false}}},
		{"telegram", "Telegram", true, "", "", withTelegramNetworks([]Resource{{"web.telegram.org", false, true}})},
	}}
}

// Manual pins are kept intact while Neeo manages strategies. Editing a
// service is a separate operation and must not silently disable management.
func (c Config) profiles() []Service {
	if !c.Managed {
		return c.Services
	}
	out := slices.Clone(c.Services)
	for i := range out {
		out[i].Strategy, out[i].QUIC = "", ""
	}
	return out
}

func (c Config) hasPins() bool {
	return len(c.VPN)+len(c.Sources) > 0 || slices.ContainsFunc(c.Services, func(s Service) bool { return s.Strategy != "" || s.QUIC != "" })
}

// Only IDs leave the catalog on config writes. Step lists are compiled
// into the service, never accepted from the WebView or from the network.
//
//go:embed flowseal.json
var flowJSON []byte

type flowPreset struct {
	ID      string   `json:"id"`
	Group   string   `json:"group"`
	Sources []string `json:"sources"`
	Steps   []string `json:"steps"`
}

var flowCatalog = func() []flowPreset {
	var rows []flowPreset
	if err := json.Unmarshal(flowJSON, &rows); err != nil {
		panic(err)
	}
	return rows
}()

func appendFlow(out []string, quic bool) []string {
	for _, row := range flowCatalog {
		if (row.Group == "QUIC") == quic {
			out = append(out, row.ID)
		}
	}
	return out
}

func catalog(quic bool) []string {
	if quic {
		return appendFlow([]string{"direct"}, true)
	}
	return Strategies()
}

func isQUIC(id string) bool { return strings.HasPrefix(id, "quic:") }
func transportService(s Service, quic bool) Service {
	if quic {
		s.ID = "quic:" + s.ID
		s.Strategy = s.QUIC
		// WebSocket gateways and secondary CDNs need not offer HTTP/3.
		// Probe the first marked web origin, but scope processing to the
		// same complete set of explicitly configured domains.
		for _, r := range s.Resources {
			if r.Test {
				s.Resources = []Resource{r}
				break
			}
		}
	}
	return s
}

func defaultStrategy(id string) string {
	if id == "youtube" {
		return "flow-youtube-general"
	}
	if isQUIC(id) {
		return "direct"
	}
	return Strategies()[1]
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
	return appendFlow(out, false)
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
func (c Config) Validate() error { return c.validate(false) }
func (c Config) validate(mobile bool) error {
	var strategies, udp []string
	if mobile {
		strategies, udp = slices.Clone(mobileStrategies), mobileQUIC
		for _, v := range optionalBye {
			strategies = append(strategies, v.ID)
		}
	} else {
		strategies, udp = Strategies(), catalog(true)
	}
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
		if !idPattern.MatchString(s.ID) || ids[s.ID] || name == "" || names[name] || len([]rune(name)) > 60 || strings.IndexFunc(name, unicode.IsControl) >= 0 || len(s.Resources) < 1 || len(s.Resources) > 24+len(telegramNetworks) {
			return errInvalid
		}
		ids[s.ID] = true
		names[name] = true
		ok := s.Strategy == ""
		for _, v := range strategies {
			ok = ok || s.Strategy == v
		}
		if !ok || (s.QUIC != "" && !slices.Contains(udp, s.QUIC)) {
			return errInvalid
		}
		ranges := map[string]bool{}
		for j, r := range s.Resources {
			if _, known := telegramByName[r.Host]; known {
				if s.ID != "telegram" || r.Test || r.Suffix || ranges[r.Host] {
					return errInvalid
				}
				ranges[r.Host] = true
				continue
			}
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
		if len(s.Resources)-len(ranges) > 24 {
			return errInvalid
		}
	}
	return nil
}

func probeName(i int) string { return fmt.Sprintf("neeo-probe-%d.exe", i) }

// Sharing filter and strategy templates keeps the Windows command line
// bounded. A helper image can select one TCP and one UDP profile because
// the two protocols have disjoint filters. Index zero is always a control.
func arguments(c Config, results map[string]Result) []string {
	a := []string{"--wf-tcp-out=443", "--wf-udp-out=443", "--lua-init=@zapret-lib.lua", "--lua-init=@zapret-antidpi.lua", "--lua-init=@neeo-flow.lua"}
	a = voiceProfiles(a, c)
	a = telegramProfile(a, c, results)
	steps := map[string][]string{}
	for _, r := range flowCatalog {
		steps[r.ID] = r.Steps
	}
	tcp, udp := catalog(false), catalog(true)
	own := []string{"neeo-vpn.exe"}
	for i := 0; i < max(len(tcp), len(udp)); i++ {
		own = append(own, probeName(i))
		if i > 0 {
			a = append(a, fmt.Sprintf("--applist=p%d:%s", i, probeName(i)))
		}
	}
	a = append(a, "--applist=own:"+strings.Join(own, ","),
		"--template=t", "--filter-tcp=443", "--filter-l7=tls", "--new",
		"--template=q", "--filter-udp=443", "--filter-l7=quic", "--new",
		"--template=b", "--filter-applist=own", "--filter-applist-neg", "--new")
	type pair struct {
		tcp, udp string
		domains  []string
	}
	var active []pair
	used := map[string]bool{}
	for _, s := range c.profiles() {
		if !s.Enabled {
			continue
		}
		choice := func(s Service) string {
			v := s.Strategy
			if v == "" {
				v = results[s.ID].Choice
			}
			if v == "" {
				v = defaultStrategy(s.ID)
			}
			used[v] = true
			return v
		}
		p := pair{tcp: choice(s), udp: choice(transportService(s, true))}
		for _, r := range s.Resources {
			h := r.Host
			if _, ip := telegramByName[h]; ip {
				continue
			}
			if !r.Suffix {
				h = "^" + h
			}
			p.domains = append(p.domains, h)
		}
		if len(p.domains) > 0 {
			active = append(active, p)
		}
	}
	names := map[string]string{}
	for idx, all := range [][]string{tcp, udp} {
		base := []string{"t", "q"}[idx]
		for i, v := range all {
			if i == 0 {
				continue
			}
			name := fmt.Sprintf("%s%d", base, i)
			if used[v] {
				a = append(a, "--template="+name)
				names[v] = name
			}
			a = append(a, "--import="+base, []string{"--payload=tls_client_hello", "--payload=quic_initial"}[idx])
			parts := steps[v]
			if len(parts) == 0 {
				parts = []string{v}
			}
			for _, step := range parts {
				a = append(a, "--lua-desync="+step)
			}
			if used[v] {
				a = append(a, "--new", "--import="+name)
			}
			a = append(a, fmt.Sprintf("--filter-applist=p%d", i), "--new")
		}
	}
	for i, p := range active {
		if p.tcp == "direct" && p.udp == "direct" {
			continue
		}
		domains := "--hostlist-domains=" + strings.Join(p.domains, ",")
		filter := "--import=b"
		if p.tcp != "direct" && p.udp != "direct" {
			n := fmt.Sprintf("h%d", i)
			a = append(a, "--template="+n, filter, domains, "--new")
			filter = "--import=" + n
			domains = ""
		}
		for _, v := range []string{p.tcp, p.udp} {
			if v == "direct" {
				continue
			}
			a = append(a, filter)
			if domains != "" {
				a = append(a, domains)
			}
			a = append(a, "--import="+names[v], "--new")
		}
	}
	return a
}

// Win32 limits the complete command line to 32767 UTF-16 units. Most plans
// fit inline. Spill only large domain lists into the existing data folder,
// with relative ASCII paths and the same exact/suffix semantics as inline.
func compactHostlists(dir string, args []string) ([]string, func(), error) {
	var files []string
	cleanup := func() {
		for _, path := range files {
			_ = os.Remove(path)
		}
	}
	size := len(strings.Join(args, " "))
	const budget = 30000
	if size <= budget {
		return args, cleanup, nil
	}
	args = slices.Clone(args)
	for i, arg := range args {
		hosts, ok := strings.CutPrefix(arg, "--hostlist-domains=")
		if !ok || len(hosts) < 128 {
			continue
		}
		f, err := os.CreateTemp(filepath.Join(dir, "data"), ".dpi-host-*")
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		files = append(files, f.Name())
		_, err = f.WriteString(strings.ReplaceAll(hosts, ",", "\n") + "\n")
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			cleanup()
			return nil, nil, errors.Join(err, closeErr)
		}
		args[i] = "--hostlist=data/" + filepath.Base(f.Name())
		size += len(args[i]) - len(arg)
		if size <= budget {
			return args, cleanup, nil
		}
	}
	cleanup()
	return nil, nil, errInvalid
}
