package antidpi

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
)

type Probe struct {
	paths   *IPResults
	OK      bool   `json:"ok"`
	MS      int64  `json:"ms"`
	HTTP    int    `json:"http,omitempty"`
	Failure string `json:"failure,omitempty"`
	Stage   string `json:"stage,omitempty"`
}
type HostScore struct {
	Web       *TelegramWebChecks `json:"telegram_web,omitempty"`
	Connected bool               `json:"connected,omitempty"`
	IP        *IPResults         `json:"ip,omitempty"`
	BeforeTLS int                `json:"before_tls,omitempty"`
	OK        int                `json:"ok"`
	Total     int                `json:"total"`
	Sample    Probe              `json:"sample"` // Last failure, or the last successful response if both passed.
}
type Score struct {
	Misses          int         `json:"misses,omitempty"`
	HandshakeMisses int         `json:"handshake_misses,omitempty"`
	Measured        int64       `json:"measured,omitempty"`
	Hosts           []HostScore `json:"hosts,omitempty"`
	Strategy        string      `json:"strategy"`
	OK              int         `json:"ok"`
	Total           int         `json:"total"`
	MS              int64       `json:"ms"`
}
type Result struct {
	Fresh          int       `json:"fresh_scores,omitempty"`
	WebClients     bool      `json:"web_clients,omitempty"`
	TCPUnavailable bool      `json:"tcp_unavailable,omitempty"`
	ThumbnailProbe bool      `json:"thumbnail_probe,omitempty"`
	AvatarProbe    bool      `json:"avatar_probe,omitempty"`
	Manual         bool      `json:"manual,omitempty"`
	Previous       string    `json:"previous,omitempty"`
	Choice         string    `json:"choice"`
	At             time.Time `json:"at"`
	Scores         []Score   `json:"scores"`
}
type State struct {
	TelegramVersion uint64    `json:"telegram_version,omitempty"`
	Mobile          bool      `json:"mobile,omitempty"`
	Background      bool      `json:"background,omitempty"`
	Quick           bool      `json:"quick,omitempty"`
	Published       uint64    `json:"published"`
	DriverUpdate    string    `json:"driver_update,omitempty"`
	Generation      uint64    `json:"-"`
	Local           bool      `json:"local"`
	Running         bool      `json:"running"`
	Since           time.Time `json:"since"`
	Revision        uint64    `json:"revision"`
	Version         uint64    `json:"version"`
	Testing         string    `json:"testing"`
	Done            int       `json:"done"`
	Total           int       `json:"total"`
	Error           string    `json:"error"`
}
type stored struct {
	Config   Config
	Networks map[string]map[string]Result
}
type Snapshot struct {
	WebStatus       map[string]WebStatus `json:"web_status,omitempty"`
	TelegramHistory []TelegramSession    `json:"telegram_history,omitempty"`
	Telegram        *NativeTelegram      `json:"telegram_android,omitempty"`
	State
	Config         Config            `json:"config"`
	Results        map[string]Result `json:"results"`
	Strategies     []string          `json:"strategies"`
	QUICStrategies []string          `json:"quic_strategies"`
	Flow           []flowPreset      `json:"flow"`
	Device         *DeviceFeatures   `json:"device,omitempty"`
	Bye            []byePreset       `json:"bye,omitempty"`
	Next           int64             `json:"next,omitempty"`
	Defaults       []Service         `json:"defaults"`
}
type process interface {
	Close()
	Done() <-chan struct{}
}
type platform interface {
	launch([]string) (process, error)
	probe(context.Context, int, string, bool) Probe
	video(context.Context, int) Probe
	network() string
}

type Controller struct {
	mu     sync.Mutex
	mobile bool
	platform
	path            string
	data            stored
	state           State
	net             string
	proc            process
	cancel          context.CancelFunc
	epoch           uint64
	closed          bool
	next            time.Time
	resumeSweep     bool // Windows automatic sweep interrupted by an unstable network
	diagnostic      context.CancelFunc
	diagnosticDone  chan struct{}
	firstService    int
	events          []LogEvent
	videoSession    *VideoSession
	telegram        NativeTelegram
	telegramEpoch   uint64
	telegramHistory []TelegramSession
}

func open(ctx context.Context, dir string, p platform) *Controller {
	c := &Controller{platform: p, path: filepath.Join(dir, "antidpi.json"), net: p.network(), state: State{Revision: 1}, data: stored{Defaults(), map[string]map[string]Result{}}}
	_, c.mobile = p.(*mobilePlatform)
	c.state.Mobile = c.mobile
	if m, ok := p.(*mobilePlatform); ok && m.tcp == nil {
		m.configure(m.features)
	}
	b, err := os.ReadFile(c.path)
	if err == nil {
		d := stored{Config: Defaults()}
		if json.Unmarshal(b, &d) != nil || d.Config.validate(c.mobile) != nil || d.Networks == nil || len(d.Networks) > 8 {
			c.state.Error = "corrupt"
		} else {
			// An explicit opt-out in a pre-QUIC file covered the entire
			// service. Preserve it until the user unpins the UDP setting.
			var legacy struct {
				MobileVoice    bool `json:"mobile_voice"`
				TelegramRanges bool `json:"telegram_ranges"`
				Config         struct {
					Managed  *bool `json:"managed"`
					Services []struct {
						QUIC *string `json:"quic"`
					}
				}
			}
			if json.Unmarshal(b, &legacy) == nil {
				// Before Android voice support, false was forced and the switch hidden.
				if c.mobile && !legacy.MobileVoice {
					d.Config.Voice = true
				}
				for i, v := range legacy.Config.Services {
					if !c.mobile && v.QUIC == nil && i < len(d.Config.Services) && d.Config.Services[i].Strategy == "direct" {
						d.Config.Services[i].QUIC = "direct"
					}
				}
				if !legacy.TelegramRanges {
					for i, s := range d.Config.Services {
						if s.ID == "telegram" {
							d.Config.Services[i].Resources = withTelegramNetworks(s.Resources)
						}
					}
				}
				if legacy.Config.Managed == nil {
					d.Config.Managed = d.Config.Auto && !d.Config.hasPins()
					// Remove only the untouched, disabled legacy preset.
					old := Service{"github", "GitHub", false, "", "", []Resource{{"github.com", false, true}, {"raw.githubusercontent.com", false, false}}}
					d.Config.Services = slices.DeleteFunc(d.Config.Services, func(s Service) bool { return reflect.DeepEqual(s, old) })
					for i, s := range d.Config.Services {
						if s.ID == "telegram" && s.Name == "Telegram Web" && !slices.ContainsFunc(d.Config.Services, func(o Service) bool { return strings.EqualFold(o.Name, "Telegram") }) {
							d.Config.Services[i].Name = "Telegram"
						}
					}
				}

			}
			for key, rs := range d.Networks {
				// Root-page responses cannot validate files or the two Telegram web clients.
				// Keep the choice, pins, and all unaffected measurements.
				for _, service := range d.Config.Services {
					for _, q := range []bool{false, true} {
						s := transportService(service, q)
						if r, ok := rs[s.ID]; ok && ((c.mobile && !r.WebClients && testsHost(s, telegramWebHost)) || (!r.AvatarProbe && testsHost(s, DiscordCDN)) || (!r.ThumbnailProbe && testsHost(s, YouTubeImages))) {
							r.Scores, r.At, r.TCPUnavailable, r.Fresh = nil, time.Time{}, false, 0
							rs[s.ID] = r
						}
					}
				}
				for id, r := range rs {
					valid := slices.Contains(c.catalog(isQUIC(id)), r.Choice)
					if strings.HasPrefix(id, "tls:") || strings.HasPrefix(id, "verified:") {
						valid = r.Choice == "record" || r.Choice == "packet" || r.Choice == "direct"
					}
					if !valid {
						delete(d.Networks[key], id)
					}
				}
			}
			c.data = d
		}
	} else if !os.IsNotExist(err) {
		c.state.Error = "corrupt"
	}
	c.state.Local = c.data.Config.Local
	if runtime, ok := p.(interface{ driverUpdate() string }); ok {
		c.state.DriverUpdate = runtime.driverUpdate()
	}
	if mobile, ok := p.(*mobilePlatform); ok {
		go c.watchMobile(ctx, mobile)
	} else {
		go c.watch(ctx)
	}
	return c
}

func (c *Controller) State() State {
	if c == nil {
		return State{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}
func (c *Controller) Snapshot() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snapshotLocked()
}
func cloneConfig(cfg Config) Config {
	out := cfg
	if cfg.Services != nil {
		out.Services = make([]Service, len(cfg.Services))
		for i, s := range cfg.Services {
			s.Resources = slices.Clone(s.Resources)
			out.Services[i] = s
		}
	}
	out.VPN = maps.Clone(cfg.VPN)
	out.Sources = maps.Clone(cfg.Sources)
	return out
}

func (c *Controller) snapshotLocked() Snapshot {
	var next int64
	if c.state.Running && c.data.Config.Auto && (!c.mobile || c.net != "") {
		next = c.next.UnixMilli()
	}
	flow := flowCatalog
	var bye []byePreset
	var device *DeviceFeatures
	var native *NativeTelegram
	var webStatus map[string]WebStatus
	if c.mobile {
		flow = mobileFlow
		p := c.platform.(*mobilePlatform)
		bye = slices.Clone(p.presets)
		features := p.features
		device = &features
		copyStats := c.telegram
		copyStats.Enabled = slices.ContainsFunc(telegramResources(c.data.Config, c.data.Networks[c.net]), func(r Resource) bool { _, ip := telegramByName[r.Host]; return ip })
		native = &copyStats
		webStatus = c.webStatusLocked()
	}
	var results map[string]Result
	if raw := c.data.Networks[c.net]; raw != nil {
		results = maps.Clone(raw)
		delete(results, videoTLSKey)
		delete(results, videoQUICKey)
	}
	return Snapshot{
		State: c.state, Config: cloneConfig(c.data.Config), Results: results,
		Strategies: slices.Clone(c.catalog(false)), QUICStrategies: slices.Clone(c.catalog(true)), Flow: flow,
		WebStatus: webStatus, Telegram: native, TelegramHistory: slices.Clone(c.telegramHistory), Device: device, Bye: bye, Next: next, Defaults: Defaults().Services,
	}
}
func (c *Controller) Assist(vpn bool, id string) string {
	if c == nil {
		return "direct"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.data.Config.Assist || c.state.Error == "corrupt" {
		return "direct"
	}
	m := c.data.Config.Sources
	if vpn {
		m = c.data.Config.VPN
	}
	if v := m[id]; !c.data.Config.Managed && v != "" {
		return v
	}
	if c.data.Config.Auto {
		return "auto"
	}
	return "direct"
}
func (c *Controller) persist(d stored) error {
	payload := struct {
		stored
		MobileVoice    bool `json:"mobile_voice,omitempty"`
		TelegramRanges bool `json:"telegram_ranges"`
	}{d, c.mobile, true}
	b, e := json.Marshal(payload)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(c.path), ".dpi-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), c.path)
}
func (c *Controller) stopDiagnostic() {
	if c.diagnostic != nil {
		c.diagnostic()
	}
}
func (c *Controller) stopProcess() {
	c.stopDiagnostic()
	if c.proc != nil {
		c.proc.Close()
		c.proc = nil
	}
	c.state.Running = false
	c.state.Since = time.Time{}
	c.rescheduleMobile()
}
func (c *Controller) launch(args []string) error {
	p, e := c.platform.launch(args)
	if e != nil {
		return errors.New("driver")
	}
	c.proc = p
	c.state.Running = true
	c.state.Since = time.Now()
	go func() {
		<-p.Done()
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.proc == p {
			c.cancelTest()
			c.stopProcess()
			c.state.Error = "driver"
			c.state.Version++
		}
	}()
	return nil
}
func (c *Controller) commit(d stored, network string) error {
	var old, next []string
	if c.proc != nil {
		old = arguments(c.data.Config, c.data.Networks[c.net])
		next = arguments(d.Config, d.Networks[network])
	}
	replace := c.proc != nil && !slices.Equal(old, next)
	var e error
	if replace {
		c.stopProcess()
		e = c.launch(next)
	}
	if e == nil && c.persist(d) != nil {
		e = errors.New("write")
	}
	c.state.Version++
	if e != nil {
		c.event("commit_failed", "", "", 0, 0)
		c.state.Error = e.Error()
		if replace {
			c.stopProcess()
			if c.launch(old) != nil {
				c.state.Error = "rollback"
			}
		}
		return e
	}
	c.state.Error = ""
	if network != c.net {
		c.event("network_changed", "", "", 0, 0)
	}
	c.data = d
	c.net = network
	c.state.Local = d.Config.Local
	return nil
}

// Choose updates this network only. A pin is a separate configuration
// setting and always takes precedence, including after a network change.
func (c *Controller) Choose(rev uint64, id, strategy string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || rev != c.state.Revision {
		return errors.New("stale")
	}
	if c.data.Config.Managed {
		return errors.New("managedLock")
	}
	if c.net == "" || c.net != c.network() {
		return errors.New("network")
	}
	quic := isQUIC(id)
	if !slices.Contains(c.catalog(quic), strategy) || !slices.ContainsFunc(c.data.Config.Services, func(s Service) bool {
		target := transportService(s, quic)
		return target.ID == id && target.Strategy == ""
	}) {
		return errInvalid
	}
	c.cancelTest()
	c.stopDiagnostic()
	networks, next := c.copyNetwork(c.net)
	r := next[id]
	if r.Choice == "" {
		r.Choice = c.initial(id)
	}
	if r.Choice != strategy {
		r.Previous, r.Choice = r.Choice, strategy
	}
	r.Manual = true
	next[id] = r
	if err := c.commit(stored{c.data.Config, networks}, c.net); err != nil {
		return err
	}
	c.event("manual_choice", id, strategy, 0, 0)
	c.state.Revision++
	return nil
}
func (c *Controller) Save(rev uint64, cfg Config) error {
	cfg = cloneConfig(cfg)
	if err := cfg.validate(c.mobile); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || rev != c.state.Revision || c.state.Running && !cfg.Local {
		return errors.New("stale")
	}
	if cfg.Managed && (!cfg.Auto || !reflect.DeepEqual(cfg.Services, c.data.Config.Services) ||
		!maps.Equal(cfg.VPN, c.data.Config.VPN) || !maps.Equal(cfg.Sources, c.data.Config.Sources)) {
		return errors.New("managedLock")
	}
	for _, s := range cfg.Services {
		if !c.available(s.Strategy) && !slices.ContainsFunc(c.data.Config.Services, func(old Service) bool { return old.ID == s.ID && old.Strategy == s.Strategy }) {
			return errInvalid
		}
	}
	wasTesting := c.cancel != nil
	c.stopDiagnostic()
	c.cancelTest()
	networks := maps.Clone(c.data.Networks)
	for n, rs := range networks {
		next := map[string]Result{}
		for id, r := range rs {
			if strings.HasPrefix(id, "tls:") || strings.HasPrefix(id, "verified:") {
				next[id] = r
			}
		}
		for _, s := range cfg.Services {
			for _, old := range c.data.Config.Services {
				if old.ID == s.ID && reflect.DeepEqual(old.Resources, s.Resources) {
					if s.ID == "youtube" {
						for _, key := range []string{videoTLSKey, videoQUICKey} {
							if r, ok := rs[key]; ok {
								next[key] = r
							}
						}
					}
					for _, key := range []string{s.ID, "quic:" + s.ID} {
						if r, ok := rs[key]; ok {
							next[key] = r
						}
					}
				}
			}
		}
		networks[n] = next
	}
	retest := wasTesting || !c.data.Config.Auto || cfg.Managed != c.data.Config.Managed
	for _, s := range cfg.Services {
		if s.Enabled && (s.Strategy == "" || s.QUIC == "") && !slices.ContainsFunc(c.data.Config.Services, func(old Service) bool {
			return old.ID == s.ID && old.Enabled && slices.Equal(old.Resources, s.Resources)
		}) {
			retest = true
			break
		}
	}
	resetVideo := c.videoSession != nil && (cfg.Managed != c.data.Config.Managed || !reflect.DeepEqual(cfg.Services, c.data.Config.Services))
	if e := c.commit(stored{cfg, networks}, c.net); e != nil {
		return e
	}
	if resetVideo {
		c.videoSession.clear()
	}
	c.state.Revision++
	c.state.Generation++
	c.rescheduleMobile()
	if cfg.Auto && c.state.Running && retest && (!c.mobile || c.net != "") {
		c.next = time.Now().Add(time.Hour)
		c.startTest("", false)
	}
	return nil
}
func (c *Controller) Start() error { return c.start(false, "") }

// StartTest starts only the local engine, without spawning a competing
// automatic sweep. It cannot change mode or start a VPN connection.
func (c *Controller) StartTest(id string) error { return c.start(true, id) }

// CanStartTest checks local start-test preconditions without launching the engine.
func (c *Controller) CanStartTest(id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.checkStartLocked(true, id)
}

func (c *Controller) checkStartLocked(test bool, id string) error {
	if c.state.DriverUpdate != "" {
		return errors.New(c.state.DriverUpdate)
	}
	if !c.state.Local || c.closed {
		return errors.New("inactive")
	}
	if c.state.Running {
		if test {
			return errors.New("busy")
		}
		return nil
	}
	if test && c.mobile && c.net == "" {
		return errors.New("network")
	}
	if test && !slices.ContainsFunc(c.data.Config.Services, func(s Service) bool {
		return s.Enabled && (id == "" || id == s.ID || id == "quic:"+s.ID) && slices.ContainsFunc(s.Resources, func(r Resource) bool { return r.Test })
	}) {
		return errors.New("empty")
	}
	return nil
}

func (c *Controller) start(test bool, id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkStartLocked(test, id); err != nil {
		return err
	}
	if c.state.Running {
		return nil
	}
	if key := c.network(); key != c.net {
		c.net = key
		c.state.Revision++
	}
	c.state.Version++
	if c.mobile {
		c.rotateTelegram("restarted")
		c.state.Running = true
		c.state.Since = time.Now()
	} else if e := c.launch(arguments(c.data.Config, c.data.Networks[c.net])); e != nil {
		c.state.Error = "driver"
		c.event("driver_failed", "", "", 0, 0)
		return e
	}
	c.state.Error = ""
	c.event("started", "", "", 0, 0)
	c.next = time.Now().Add(time.Hour)
	c.rescheduleMobile()
	if test {
		return c.startTest(id, true)
	}
	if c.data.Config.Auto && (!c.mobile || c.net != "") {
		c.startTest("", false)
	}
	return nil
}
func (c *Controller) Stop(close bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state.Running {
		c.event("stopped", "", "", 0, 0)
	}
	c.closed = c.closed || close
	c.cancelTest()
	c.stopProcess()
	c.state.Version++
}
func (c *Controller) watch(ctx context.Context) {
	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()
	var pending string
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		key := c.network()
		c.mu.Lock()
		if key != c.net && key != "" && key == pending && !c.state.Running {
			c.cancelTest()
			c.net = key
			c.event("network_changed", "", "", 0, 0)
			c.state.Revision++
			c.state.Generation++
			c.state.Version++
		}
		if c.state.Running {
			if key != c.net {
				c.stopDiagnostic()
				c.interruptSweep()
				if key != "" && key == pending {
					if c.commit(c.data, key) == nil {
						c.state.Revision++
						if c.data.Config.Auto {
							c.startTest("", false)
							c.next = time.Now().Add(time.Hour)
						}
					}
				}
			} else if c.data.Config.Auto && key != "" && key == pending && c.cancel == nil && (c.resumeSweep || time.Now().After(c.next)) {
				if c.state.Error == "network" {
					c.state.Error = ""
				}
				c.startTest("", false)
				c.next = time.Now().Add(time.Hour)
			}
		}
		pending = key
		c.mu.Unlock()
	}
}

// Preserve the request across repeated offline polls. A manual test or
// a TLS probe has neither flag and must never be relaunched by the watcher.
func (c *Controller) interruptSweep() {
	if !c.mobile && (c.state.Quick || c.state.Background) {
		c.resumeSweep = true
	}
	c.endTest("test_cancelled")
}

func (c *Controller) cancelTest() {
	c.resumeSweep = false
	c.endTest("test_cancelled")
}
func (c *Controller) endTest(kind string) {
	if c.cancel != nil {
		c.event(kind, "", "", 0, c.state.Total)
		c.cancel()
		c.cancel = nil
		c.epoch++
		c.state.Quick = false
		c.state.Background = false
		c.state.Testing = ""
		c.state.Version++
	}
}
func (c *Controller) Test(id string, stop bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if stop {
		c.cancelTest()
		return nil
	}
	if !c.state.Running {
		return errors.New("inactive")
	}
	return c.startTest(id, true)
}
func (c *Controller) startTest(id string, manual bool) error {
	c.resumeSweep = false
	if c.mobile && c.net == "" {
		return errors.New("network")
	}
	var targets []testSet
	count := 0
	for _, original := range c.data.Config.profiles() {
		for _, quic := range []bool{false, true} {
			s := transportService(original, quic)
			if !c.available(s.Strategy) {
				s.Strategy = ""
			}
			if !s.Enabled || id != "" && s.ID != id || !manual && s.Strategy != "" {
				continue
			}
			n := 0
			for _, r := range s.Resources {
				if r.Test {
					n++
				}
			}
			if n > 0 {
				candidates := c.candidates(s)
				if !manual {
					candidates = filterCandidates(s, candidates, c.catalog(quic), c.data.Networks[c.net], time.Now())
				}
				targets = append(targets, testSet{s, candidates})
				size := len(candidates)
				if !manual {
					size = min(size, quickLimit(s.ID))
				}
				count += n * size
			}
		}
	}
	if count == 0 {
		return errors.New("empty")
	}
	c.cancelTest()
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	c.epoch++
	c.state.Version++
	if !manual {
		// A slow first service must not starve the rest on every timed run.
		start := c.firstService % len(targets)
		targets = append(targets[start:], targets[:start]...)
		c.firstService = (start + 1) % len(targets)
	}
	if manual {
		c.event("test_manual", id, "", 0, count*2)
	} else {
		c.event("test_auto", id, "", 0, count*2)
	}
	c.state.Quick = !manual
	c.state.Testing = targets[0].ID
	c.state.Done = 0
	c.state.Total = count * 2

	go c.run(ctx, c.epoch, targets, manual)
	return nil
}

func (c *Controller) finish(epoch uint64, results map[string]Result) {
	c.publishScores(epoch, results, 0, true)
}

// Scores accumulate across the sweep for selection. Log only the new batch.
func (c *Controller) publishScores(epoch uint64, results map[string]Result, batchStart int, final bool) bool {
	// A plan change restarts the Windows process. Keep a live comparison
	// on one plan, even when automatic measurements finish mid-check.
	for {
		c.mu.Lock()
		if final || c.epoch != epoch || c.diagnosticDone == nil {
			break
		}
		done := c.diagnosticDone
		c.mu.Unlock()
		<-done
	}
	defer c.mu.Unlock()
	if c.epoch != epoch {
		return false
	}
	if final {
		c.endTest("test_finished")
	}
	if len(results) == 0 {
		return true
	}
	key := c.network()
	if key == "" || key != c.net {
		// A batch can finish before the next four-second network poll.
		if !c.mobile && !final {
			c.interruptSweep()
		}
		c.state.Error = "network"
		return false
	}
	networks, next := c.copyNetwork(key)
	for id, r := range results {
		prior := next[id].Choice
		if strings.HasPrefix(id, "tls:") {
			// A synthetic TLS probe may suggest a fallback, never promote it.
			r.Choice = "direct"
			for _, score := range r.Scores {
				if score.Total > 0 && score.OK == score.Total {
					r.Choice = score.Strategy
					break
				}
			}
		} else {
			if prior == "" {
				prior = c.initial(id)
			}
			r.Choice = winner(r.Scores, prior)
			if !c.data.Config.Auto && next[id].Manual {
				r.Manual = true
				// In manual mode a retest must not replace an explicit choice.
				r.Choice = prior
			}
			r.Previous = next[id].Previous
			if prior != r.Choice {
				r.Previous = prior
			}
		}
		if !strings.HasPrefix(id, "tls:") {
			if c.mobile {
				r.Fresh = len(r.Scores)
			}
			r.Scores = mergeScores(r.Scores, next[id])
		}
		next[id] = r
	}
	if c.commit(stored{c.data.Config, networks}, key) != nil {
		return false
	}
	for id, r := range results {
		if strings.HasPrefix(id, "tls:") {
			continue
		}
		for _, score := range r.Scores[batchStart:] {
			c.event("measured", id, score.Strategy, score.OK, score.Total)
		}
		c.event("selected", id, next[id].Choice, 0, 0)
	}
	c.state.Published++
	return true
}
