package antidpi

import (
	"context"
	"slices"
	"time"
)

// Report contains only allowlisted counters and categories. It is the entire
// service response consumed by the offline Windows diagnostic tool.
type Report struct {
	Schema          int              `json:"schema"`
	Version         string           `json:"version"`
	Mode            string           `json:"mode"`
	Connected       bool             `json:"connected"`
	Automatic       bool             `json:"automatic"`
	Assistance      bool             `json:"assistance"`
	NetworkKnown    bool             `json:"network_known"`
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
	Target  int    `json:"target"`
	Variant int    `json:"variant"`
	Host    int    `json:"host"`
	OK      int    `json:"ok"`
	Total   int    `json:"total"`
	MS      int64  `json:"ms"`
	HTTP    int    `json:"http,omitempty"`
	Stage   string `json:"stage,omitempty"`
	Failure string `json:"failure,omitempty"`
}

func category(v string) string {
	switch v {
	case "", "tcp", "tls", "http", "dns", "non_public", "certificate", "timeout", "reset", "cancelled", "helper", "request", "rejected":
		return v
	default:
		return "other"
	}
}
func (r *Report) measurements(targets []Service, results map[string]Result) {
	catalog := Strategies()
	for i, s := range targets {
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
				r.Matrix = append(r.Matrix, Measurement{Target: i + 1, Variant: index, Host: j + 1, OK: h.OK, Total: h.Total, MS: p.MS, HTTP: p.HTTP, Stage: category(p.Stage), Failure: category(p.Failure)})
			}
		}
	}
}

type Check struct {
	Stage   string `json:"stage,omitempty"`
	Target  int    `json:"target"`
	Variant int    `json:"variant"`
	OK      bool   `json:"ok"`
	MS      int64  `json:"ms"`
	HTTP    int    `json:"http,omitempty"`
	Failure string `json:"failure,omitempty"`
}

func (c *Controller) Report() Report {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Report{Schema: 1, Automatic: c.data.Config.Auto, Assistance: c.data.Config.Assist, NetworkKnown: c.net != "", DriverError: c.state.Error == "driver" || c.state.Error == "rollback", Outcome: "inactive"}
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
	targets := c.data.Config.Services
	results := c.data.Networks[c.net]
	report.Testing = c.cancel != nil
	c.mu.Unlock()
	report.measurements(targets, results)
	defer func() {
		cancel()
		c.mu.Lock()
		c.diagnostic = nil
		c.mu.Unlock()
	}()
	report.Outcome = "no_targets"
	for i, s := range targets {
		if !s.Enabled {
			continue
		}
		if len(report.Checks) >= 12 {
			report.Outcome = "sampled"
			return
		}
		for _, r := range s.Resources {
			if !r.Test {
				continue
			}
			mode := s.Strategy
			if mode == "" {
				mode = results[s.ID].Choice
			}
			index := slices.Index(Strategies(), mode)
			if index < 0 {
				index = 1
			}
			modes := []int{0}
			if index != 0 {
				modes = append(modes, index)
			}
			for _, v := range modes {
				if len(report.Checks) >= 12 {
					report.Outcome = "sampled"
					return
				}
				if ctx.Err() != nil {
					report.Outcome = "interrupted"
					return
				}
				p := c.probe(ctx, v, r.Host)
				if ctx.Err() != nil {
					report.Outcome = "interrupted"
					return
				}
				report.Checks = append(report.Checks, Check{Target: i + 1, Variant: v, OK: p.OK, MS: p.MS, HTTP: p.HTTP, Stage: p.Stage, Failure: p.Failure})
				if report.Outcome == "no_targets" {
					report.Outcome = "failed"
					if p.OK {
						report.Outcome = "completed"
					}
				} else if p.OK && report.Outcome == "failed" || !p.OK && report.Outcome == "completed" {
					report.Outcome = "partial"
				}
			}
			break
		}
	}
}
