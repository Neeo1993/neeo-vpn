package antidpi

import (
	"context"
	"slices"
	"sync"
	"time"
)

const DiagnosticSchema = 2

// Report contains only allowlisted counters and categories. It is the entire
// service response consumed by the offline Windows diagnostic tool.
type Report struct {
	Managed         bool             `json:"managed"`
	Voice           bool             `json:"voice_enabled"`
	Flowseal        string           `json:"flowseal,omitempty"`
	Schema          int              `json:"schema"`
	Version         string           `json:"version"`
	Mode            string           `json:"mode"`
	Connected       bool             `json:"connected"`
	Automatic       bool             `json:"automatic"`
	Assistance      bool             `json:"assistance"`
	NetworkKnown    bool             `json:"network_known"`
	RebootRequired  bool             `json:"reboot_required,omitempty"`
	DriverError     bool             `json:"driver_error"`
	Eligible        bool             `json:"eligible"`
	Protocol        string           `json:"protocol,omitempty"`
	Pinned          bool             `json:"pinned"`
	LastVerified    string           `json:"last_verified,omitempty"`
	Transport       *TransportStatus `json:"transport,omitempty"`
	SourceChecks    []SourceCheck    `json:"source_checks,omitempty"`
	Sources         int              `json:"sources"`
	VerifiedSources int              `json:"verified_sources"`
	Matrix          []Measurement    `json:"matrix,omitempty"`
	Testing         bool             `json:"testing,omitempty"`
	Background      bool             `json:"background,omitempty"`
	Active          *CheckCounts     `json:"active,omitempty"`
	Controls        *CheckCounts     `json:"controls,omitempty"`
	Checks          []Check          `json:"checks,omitempty"`
	Outcome         string           `json:"outcome"`
}

// SourceCheck summarizes earlier measurements. IDs, paths and hostnames
// are intentionally absent; no subscription request is made by diagnostics.
type SourceCheck struct {
	Eligible  bool   `json:"eligible"`
	Verified  string `json:"verified,omitempty"`
	Probes    [3]int `json:"probes"`
	Successes [3]int `json:"successes"`
}

func (s Snapshot) SourceCheck(id string, eligible bool) SourceCheck {
	v := SourceCheck{Eligible: eligible, Verified: s.Results["verified:"+id].Choice}
	for _, score := range s.Results["tls:"+id].Scores {
		i := modeIndex(score.Strategy)
		v.Probes[i] = score.Total
		v.Successes[i] = score.OK
	}
	return v
}

// Measurements are indexed by service and test host, never by name.
type Measurement struct {
	Transport string `json:"transport"`
	Target    int    `json:"target"`
	Variant   int    `json:"variant"`
	Host      int    `json:"host"`
	OK        int    `json:"ok"`
	Total     int    `json:"total"`
	MS        int64  `json:"ms"`
	HTTP      int    `json:"http,omitempty"`
	Stage     string `json:"stage,omitempty"`
	Failure   string `json:"failure,omitempty"`
}

func category(v string) string {
	switch v {
	case "", "tcp", "quic", "tls", "http", "content", "dns", "non_public", "certificate", "timeout", "reset", "cancelled", "helper", "request", "rejected":
		return v
	default:
		return "other"
	}
}
func (r *Report) measurements(targets []Service, results map[string]Result) {
	for i, original := range targets {
		for _, quic := range []bool{false, true} {
			s := transportService(original, quic)
			catalog := catalog(quic)
			if !s.Enabled {
				continue
			}
			scores := results[s.ID].Scores
			for _, v := range scores[:min(len(scores), len(catalog))] {
				index := slices.Index(catalog, v.Strategy)
				if index < 0 {
					continue
				}
				for j, h := range v.Hosts[:min(len(v.Hosts), len(s.Resources))] {
					p := h.Sample
					r.Matrix = append(r.Matrix, Measurement{Transport: transportName(quic), Target: i + 1, Variant: index, Host: j + 1, OK: h.OK, Total: h.Total, MS: p.MS, HTTP: p.HTTP, Stage: category(p.Stage), Failure: category(p.Failure)})
				}
			}
		}
	}
}

func transportName(quic bool) string {
	if quic {
		return "quic"
	}
	return "tcp"
}

type Check struct {
	Avatar      bool   `json:"avatar,omitempty"`
	Unconfirmed bool   `json:"unconfirmed,omitempty"`
	Selected    bool   `json:"selected,omitempty"`
	Pinned      bool   `json:"pinned,omitempty"`
	Transport   string `json:"transport,omitempty"`
	Stage       string `json:"stage,omitempty"`
	Target      int    `json:"target"`
	Variant     int    `json:"variant"`
	OK          bool   `json:"ok"`
	MS          int64  `json:"ms"`
	HTTP        int    `json:"http,omitempty"`
	Failure     string `json:"failure,omitempty"`
}

func (c *Controller) Report() Report {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Report{Schema: DiagnosticSchema, Managed: c.data.Config.Managed, Voice: c.data.Config.Voice, RebootRequired: c.state.DriverUpdate == "reboot", Automatic: c.data.Config.Auto, Assistance: c.data.Config.Assist, NetworkKnown: c.net != "", DriverError: c.state.DriverUpdate == "repair" || c.state.Error == "driver" || c.state.Error == "rollback", Outcome: "inactive"}
}

// Check a bounded sample without committing the result or changing the
// running profiles. Never run these direct probes during a VPN session.
func (c *Controller) CheckLocal(parent context.Context, report *Report) {
	c.mu.Lock()
	if !c.state.Running || c.closed || c.diagnostic != nil {
		c.mu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(parent, 35*time.Second)
	c.diagnostic = cancel
	c.diagnosticDone = make(chan struct{})
	targets := c.data.Config.profiles()
	results := c.data.Networks[c.net]
	report.Testing, report.Background = c.state.Testing != "", c.state.Background
	report.Flowseal = "2.0.0"
	c.mu.Unlock()
	report.measurements(targets, results)
	defer func() {
		cancel()
		c.mu.Lock()
		c.diagnostic = nil
		close(c.diagnosticDone)
		c.diagnosticDone = nil
		c.mu.Unlock()
	}()
	type task struct {
		host  string
		check Check
	}
	var jobs, assets []task
	for i, original := range targets {
		if !original.Enabled {
			continue
		}
		for _, r := range original.Resources {
			if !r.Test {
				continue
			}
			for _, quic := range []bool{false, true} {
				s := transportService(original, quic)
				mode := s.Strategy
				if mode == "" {
					mode = results[s.ID].Choice
				}
				if mode == "" {
					mode = defaultStrategy(s.ID)
				}
				index := slices.Index(catalog(quic), mode)
				pinned := s.Strategy != ""
				if !quic && index >= 0 && r.Host != DiscordCDN && testsAvatar(original) {
					assets = append(assets, task{DiscordCDN, Check{Target: i + 1, Transport: "tcp", Variant: index, Selected: true, Pinned: pinned, Avatar: true}})
				}
				jobs = append(jobs, task{r.Host, Check{Transport: transportName(quic), Target: i + 1, Selected: index == 0, Pinned: pinned}})
				if index > 0 {
					jobs = append(jobs, task{r.Host, Check{Transport: transportName(quic), Target: i + 1, Variant: index, Selected: true, Pinned: pinned}})
				} else if quic && !pinned && results[s.ID].Choice == "" {
					// Before the first selection, compare the untreated HTTP/3
					// connection to Flowseal general without changing the plan.
					jobs = append(jobs, task{r.Host, Check{Transport: "quic", Target: i + 1, Variant: 1}})
				}
			}
			break
		}
	}
	report.Outcome = "no_targets"
	// At most five batches of six seconds within the 35-second budget.
	sampled := len(jobs) > 12 || len(assets) > 3
	jobs = append(jobs[:min(12, len(jobs))], assets[:min(3, len(assets))]...)
	for batch := range slices.Chunk(jobs, 3) {
		var wg sync.WaitGroup
		for i := range batch {
			wg.Go(func() {
				j := &batch[i]
				v := &j.check
				p := c.probe(ctx, v.Variant, j.host, v.Transport == "quic")
				v.OK, v.MS, v.HTTP, v.Stage, v.Failure = p.OK, p.MS, p.HTTP, p.Stage, p.Failure
			})
		}
		wg.Wait()
		if ctx.Err() != nil {
			report.Outcome = "interrupted"
			return
		}
		for _, j := range batch {
			report.Checks = append(report.Checks, j.check)
		}
	}
	report.summarize(sampled)
}

type CheckCounts struct {
	OK          int `json:"ok"`
	Failed      int `json:"failed"`
	Unconfirmed int `json:"unconfirmed,omitempty"`
}

// Direct is active when selected. A comparison cannot rescue or downgrade
// the active result. Only a missing HTTP/3 handshake is optional.
func (r *Report) summarize(sampled bool) {
	r.Active, r.Controls = new(CheckCounts), new(CheckCounts)
	https := map[int]bool{}
	for _, v := range r.Checks {
		if v.Selected && !v.Avatar && v.Transport == "tcp" && v.OK {
			https[v.Target] = true
		}
	}
	for i := range r.Checks {
		v := &r.Checks[i]
		counts := r.Controls
		if v.Selected {
			counts = r.Active
		}
		switch {
		case v.OK:
			counts.OK++
		case v.Selected && https[v.Target] && v.Transport == "quic" && v.Stage == "quic" && v.Failure == "timeout":
			v.Unconfirmed = true
			counts.Unconfirmed++
		default:
			counts.Failed++
		}
	}
	switch {
	case sampled:
		r.Outcome = "sampled"
	case r.Active.OK+r.Active.Failed == 0:
		r.Outcome = "no_targets"
	case r.Active.OK == 0:
		r.Outcome = "failed"
	case r.Active.Failed > 0:
		r.Outcome = "partial"
	default:
		r.Outcome = "completed"
	}
}
