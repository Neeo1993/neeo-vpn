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
	OK      bool   `json:"ok"`
	MS      int64  `json:"ms"`
	HTTP    int    `json:"http,omitempty"`
	Failure string `json:"failure,omitempty"`
	Stage   string `json:"stage,omitempty"`
}
type HostScore struct {
	OK     int   `json:"ok"`
	Total  int   `json:"total"`
	Sample Probe `json:"sample"` // Last failure, or the last successful response if both passed.
}
type Score struct {
	Hosts    []HostScore `json:"hosts,omitempty"`
	Strategy string      `json:"strategy"`
	OK       int         `json:"ok"`
	Total    int         `json:"total"`
	MS       int64       `json:"ms"`
}
type Result struct {
	Previous string    `json:"previous,omitempty"`
	Choice   string    `json:"choice"`
	At       time.Time `json:"at"`
	Scores   []Score   `json:"scores"`
}
type State struct {
	DriverUpdate string    `json:"driver_update,omitempty"`
	Generation   uint64    `json:"-"`
	Local        bool      `json:"local"`
	Running      bool      `json:"running"`
	Since        time.Time `json:"since"`
	Revision     uint64    `json:"revision"`
	Version      uint64    `json:"version"`
	Testing      string    `json:"testing"`
	Done         int       `json:"done"`
	Total        int       `json:"total"`
	Error        string    `json:"error"`
}
type stored struct {
	Config   Config
	Networks map[string]map[string]Result
}
type Snapshot struct {
	State
	Config         Config            `json:"config"`
	Results        map[string]Result `json:"results"`
	Strategies     []string          `json:"strategies"`
	QUICStrategies []string          `json:"quic_strategies"`
	Flow           []flowPreset      `json:"flow"`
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
	network() string
}

type Controller struct {
	mu sync.Mutex
	platform
	path         string
	data         stored
	state        State
	net          string
	proc         process
	cancel       context.CancelFunc
	epoch        uint64
	closed       bool
	next         time.Time
	diagnostic   context.CancelFunc
	rotation     int
	firstService int
}

func open(ctx context.Context, dir string, p platform) *Controller {
	c := &Controller{platform: p, path: filepath.Join(dir, "antidpi.json"), net: p.network(), state: State{Revision: 1}, data: stored{Defaults(), map[string]map[string]Result{}}}
	b, err := os.ReadFile(c.path)
	if err == nil {
		d := stored{Config: Defaults()}
		if json.Unmarshal(b, &d) != nil || d.Config.Validate() != nil || d.Networks == nil || len(d.Networks) > 8 {
			c.state.Error = "corrupt"
		} else {
			// An explicit opt-out in a pre-QUIC file covered the entire
			// service. Preserve it until the user unpins the UDP setting.
			var legacy struct {
				Config struct {
					Services []struct {
						QUIC *string `json:"quic"`
					}
				}
			}
			if json.Unmarshal(b, &legacy) == nil {
				for i, v := range legacy.Config.Services {
					if v.QUIC == nil && d.Config.Services[i].Strategy == "direct" {
						d.Config.Services[i].QUIC = "direct"
					}
				}
			}
			for key, rs := range d.Networks {
				for id, r := range rs {
					valid := slices.Contains(catalog(isQUIC(id)), r.Choice)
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
	go c.watch(ctx)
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
	var next int64
	if c.state.Running && c.data.Config.Auto {
		next = c.next.UnixMilli()
	}
	return Snapshot{c.state, c.data.Config, c.data.Networks[c.net], Strategies(), catalog(true), flowCatalog, next, Defaults().Services}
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
	if v := m[id]; v != "" {
		return v
	}
	if c.data.Config.Auto {
		return "auto"
	}
	return "direct"
}
func (c *Controller) persist(d stored) error {
	b, e := json.Marshal(d)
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
	old := arguments(c.data.Config, c.data.Networks[c.net])
	next := arguments(d.Config, d.Networks[network])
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
	if c.net == "" || c.net != c.network() {
		return errors.New("network")
	}
	quic := isQUIC(id)
	if !slices.Contains(catalog(quic), strategy) || !slices.ContainsFunc(c.data.Config.Services, func(s Service) bool {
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
		r.Choice = defaultStrategy(id)
	}
	if r.Choice != strategy {
		r.Previous, r.Choice = r.Choice, strategy
	}
	next[id] = r
	if err := c.commit(stored{c.data.Config, networks}, c.net); err != nil {
		return err
	}
	c.state.Revision++
	return nil
}
func (c *Controller) Save(rev uint64, cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || rev != c.state.Revision || c.state.Running && !cfg.Local {
		return errors.New("stale")
	}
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
	retest := !c.data.Config.Auto
	for _, s := range cfg.Services {
		if s.Enabled && (s.Strategy == "" || s.QUIC == "") && !slices.ContainsFunc(c.data.Config.Services, func(old Service) bool {
			return old.ID == s.ID && old.Enabled && slices.Equal(old.Resources, s.Resources)
		}) {
			retest = true
			break
		}
	}
	if e := c.commit(stored{cfg, networks}, c.net); e != nil {
		return e
	}
	c.state.Revision++
	c.state.Generation++
	if cfg.Auto && c.state.Running && retest {
		c.next = time.Now().Add(time.Hour)
		c.startTest("", false)
	}
	return nil
}
func (c *Controller) Start() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state.DriverUpdate != "" {
		return errors.New(c.state.DriverUpdate)
	}
	if !c.state.Local || c.closed {
		return errors.New("inactive")
	}
	if c.proc != nil {
		return nil
	}
	if key := c.network(); key != c.net {
		c.net = key
		c.state.Revision++
	}
	c.state.Version++
	if e := c.launch(arguments(c.data.Config, c.data.Networks[c.net])); e != nil {
		c.state.Error = "driver"
		return e
	}
	c.state.Error = ""
	c.next = time.Now().Add(time.Hour)
	if c.data.Config.Auto {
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
			c.state.Revision++
			c.state.Generation++
			c.state.Version++
		}
		if c.state.Running {
			if key != c.net {
				c.stopDiagnostic()
				c.cancelTest()
				if key != "" && key == pending {
					if c.commit(c.data, key) == nil {
						c.state.Revision++
						if c.data.Config.Auto {
							c.startTest("", false)
							c.next = time.Now().Add(time.Hour)
						}
					}
				}
			} else if c.data.Config.Auto && key != "" && time.Now().After(c.next) && c.cancel == nil {
				c.startTest("", false)
				c.next = time.Now().Add(time.Hour)
			}
		}
		pending = key
		c.mu.Unlock()
	}
}

func (c *Controller) cancelTest() {
	if c.cancel != nil {
		c.cancel()
		c.cancel = nil
		c.epoch++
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
	var targets []testSet
	count := 0
	for _, original := range c.data.Config.Services {
		for _, quic := range []bool{false, true} {
			s := transportService(original, quic)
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
				candidates := c.candidates(s, manual)
				targets = append(targets, testSet{s, candidates})
				count += n * len(candidates)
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
	c.state.Testing = targets[0].ID
	c.state.Done = 0
	c.state.Total = count * 2
	if !manual {
		c.rotation++
	}
	go c.run(ctx, c.epoch, targets, manual)
	return nil
}

// A candidate must preserve every working resource. Require two successful
// rounds and a material latency gain before replacing another complete result.
func winner(scores []Score, prior string) string {
	if prior == "" {
		prior = Strategies()[1]
	}
	var best, current *Score
	for i := range scores {
		s := &scores[i]
		if s.OK != s.Total || s.Total == 0 {
			continue
		}
		if s.Strategy == prior {
			current = s
		}
		if best == nil || s.MS < best.MS {
			best = s
		}
	}
	if best == nil || current != nil && best.MS*100 >= current.MS*80 {
		return prior
	}
	return best.Strategy
}

type testSet struct {
	Service
	indexes []int
}

// Always include the baseline and the previous winner. Rotate the rest of
// the quick sample, leaving the full matrix available on manual request.
func (c *Controller) candidates(s Service, manual bool) []int {
	quic := isQUIC(s.ID)
	all := catalog(quic)
	if manual {
		indexes := make([]int, len(all))
		for i := range indexes {
			indexes[i] = i
		}
		return indexes
	}
	indexes := []int{0}
	current := slices.Index(all, c.data.Networks[c.net][s.ID].Choice)
	if current < 0 {
		current = slices.Index(all, defaultStrategy(s.ID))
	}
	if current > 0 {
		indexes = append(indexes, current)
	}
	// Include Flowseal in the first run rather than waiting through
	// multiple rotations of the original split positions.
	limit, start := 6, slices.Index(all, "flow-tls-general")
	if quic {
		limit, start = 3, 1
	} else if s.ID == "youtube" {
		start = slices.Index(all, "flow-youtube-general")
	}
	for i := 0; len(indexes) < limit; i++ {
		index := 1 + (start-1+c.rotation*(limit-2)+i)%(len(all)-1)
		if index != current {
			indexes = append(indexes, index)
		}
	}
	return indexes
}

func (c *Controller) run(ctx context.Context, epoch uint64, targets []testSet, manual bool) {
	if !manual {
		var cancel context.CancelFunc
		// Six HTTPS hosts and three HTTP/3 origins take up to 180 seconds
		// at the helper deadline, plus process overhead.
		ctx, cancel = context.WithTimeout(ctx, 4*time.Minute)
		defer cancel()
	}
	results := map[string]Result{}
	defer c.finish(epoch, results)
	for i, s := range targets {
		c.mu.Lock()
		if epoch != c.epoch {
			c.mu.Unlock()
			return
		}
		c.state.Testing = s.ID
		c.state.Version++
		c.mu.Unlock()
		quic := isQUIC(s.ID)
		strategies := catalog(quic)
		scores := make([]Score, len(s.indexes))
	batches:
		for off := 0; off < len(s.indexes); off += 3 {
			for round := 0; round < 2; round++ {
				var wg sync.WaitGroup
				// Each worker owns a different score. Run at most three child processes.
				for j := off; j < min(off+3, len(s.indexes)); j++ {
					wg.Go(func() {
						i := s.indexes[j]
						v := &scores[j]
						v.Strategy = strategies[i]
						host := 0
						for _, r := range s.Resources {
							if !r.Test {
								continue
							}
							if ctx.Err() != nil {
								return
							}
							p := c.probe(ctx, i, r.Host, quic)
							if round == 0 {
								v.Hosts = append(v.Hosts, HostScore{})
							}
							h := &v.Hosts[host]
							host++
							h.Total++
							if !p.OK || h.Sample.Failure == "" {
								h.Sample = p
							}
							if p.OK {
								v.OK++
								h.OK++
								v.MS += p.MS
							}
							v.Total++
							c.mu.Lock()
							if epoch != c.epoch {
								c.mu.Unlock()
								return
							}
							c.state.Testing = s.ID
							c.state.Done++
							c.state.Version++
							c.mu.Unlock()
						}
					})
				}
				wg.Wait()
				if ctx.Err() != nil {
					// Never rank unfinished rounds. Completed batches include
					// both the control and the previous choice.
					scores = scores[:off]
					break batches
				}
			}
		}
		if len(scores) == 0 {
			return
		}
		for i := range scores {
			if scores[i].OK > 0 {
				scores[i].MS /= int64(scores[i].OK)
			}
		}
		results[s.ID] = Result{At: time.Now(), Scores: scores}
		// A full manual sweep can take many minutes. Keep finished
		// transports if the operator stops a later one.
		if manual && i+1 < len(targets) {
			if !c.publishScores(epoch, results, false) {
				clear(results)
				return
			}
			clear(results)
		}
		if ctx.Err() != nil {
			return
		}
	}
}

func (c *Controller) finish(epoch uint64, results map[string]Result) {
	c.publishScores(epoch, results, true)
}

func (c *Controller) publishScores(epoch uint64, results map[string]Result, final bool) bool {
	key := c.network()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.epoch != epoch {
		return false
	}
	if final {
		c.cancelTest()
	}
	if len(results) == 0 {
		return true
	}
	if key == "" || key != c.net {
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
				prior = defaultStrategy(id)
			}
			r.Choice = winner(r.Scores, prior)
			r.Previous = next[id].Previous
			if prior != r.Choice {
				r.Previous = prior
			}
		}
		next[id] = r
	}
	return c.commit(stored{c.data.Config, networks}, key) == nil
}
