package antidpi

import (
	"slices"
	"strings"
	"time"
)

// Count failures of the primary host only. A missing helper or DNS failure
// in either round says nothing about the particular strategy.
type primaryFailures struct{ misses, handshakes int }

func (f *primaryFailures) observe(p Probe) {
	if p.OK {
		return
	}
	switch p.Failure {
	case "cancelled", "helper", "dns", "non_public", "request":
		return
	}
	f.misses++
	if p.Stage == "quic" && p.Failure == "timeout" {
		f.handshakes++
	}
}

// Publish one observation per completed pair, regardless of how often
// the cumulative list of measurements is saved during this sweep.
func (f primaryFailures) record(v *Score, previous []Score) {
	if f.misses != 2 {
		return
	}
	v.Misses = 1
	if f.handshakes == 2 {
		v.HandshakeMisses = 1
	}
	for _, old := range previous {
		if old.Strategy != v.Strategy {
			continue
		}
		v.Misses = min(3, old.Misses+1)
		if f.handshakes == 2 {
			v.HandshakeMisses = min(2, old.HandshakeMisses+1)
		}
		break
	}
}

func recentScore(v Score, now time.Time, window time.Duration) bool {
	age := now.Sub(time.UnixMilli(v.Measured))
	return v.Measured > 0 && age >= 0 && age < window
}

func currentWorks(r Result, now time.Time) bool {
	return slices.ContainsFunc(r.Scores, func(v Score) bool {
		return v.Strategy == r.Choice && stablePrimary(v) && recentScore(v, now, 2*time.Hour)
	})
}

// A single failure, a mixed error, an incomplete catalog or a stale
// measurement cannot suppress the HTTP/3 sweep.
func quietQUIC(id string, results map[string]Result, now time.Time) bool {
	return quietQUICFor(id, results, now, catalog(true))
}
func quietQUICFor(id string, results map[string]Result, now time.Time, all []string) bool {
	if !isQUIC(id) || !currentWorks(results[strings.TrimPrefix(id, "quic:")], now) {
		return false
	}
	scores := results[id].Scores
	for _, strategy := range all {
		if !slices.ContainsFunc(scores, func(v Score) bool {
			return v.Strategy == strategy && v.HandshakeMisses >= 2 && recentScore(v, now, 12*time.Hour)
		}) {
			return false
		}
	}
	return true
}

func autoCandidates(s Service, order []int, results map[string]Result, now time.Time) []int {
	return filterCandidates(s, order, catalog(isQUIC(s.ID)), results, now)
}
func filterCandidates(s Service, order []int, all []string, results map[string]Result, now time.Time) []int {
	r := results[s.ID]
	quiet := quietQUICFor(s.ID, results, now, all)
	if !quiet && !currentWorks(r, now) {
		return order
	}

	delayed := map[string]bool{}
	for _, v := range r.Scores {
		if v.Misses < 2 {
			continue
		}
		wait := 6 * time.Hour
		if v.Misses >= 3 {
			wait = 24 * time.Hour
		}
		delayed[v.Strategy] = recentScore(v, now, wait)
	}
	return slices.DeleteFunc(slices.Clone(order), func(i int) bool {
		return i != 0 && all[i] != r.Choice && (quiet || delayed[all[i]])
	})
}
