package antidpi

import (
	"cmp"
	"context"
	"slices"
	"sync"
	"time"
)

// A working primary origin matters even when a CDN or gateway is down.
// A candidate must keep every stable host and pass both rounds on the
// primary. For equal coverage avoid switching on small timing fluctuations.
func winner(scores []Score, prior string) string {
	if prior == "" {
		prior = Strategies()[1]
	}
	var current, best *Score
	for i := range scores {
		if scores[i].Strategy == prior {
			current = &scores[i]
		}
	}
	for i := range scores {
		s := &scores[i]
		if !stablePrimary(*s) {
			continue
		}
		if current != nil && stablePrimary(*current) && !preserves(*s, *current) {
			continue
		}
		if best == nil || coverage(*s) > coverage(*best) || coverage(*s) == coverage(*best) && s.MS < best.MS {
			best = s
		}
	}
	if best == nil || current != nil && stablePrimary(*current) && coverage(*best) == coverage(*current) && best.MS*100 >= current.MS*80 {
		return prior
	}
	return best.Strategy
}

func stable(h HostScore) bool { return h.Total >= 2 && h.OK == h.Total }
func stablePrimary(s Score) bool {
	if len(s.Hosts) == 0 {
		return s.Total >= 2 && s.OK == s.Total
	}
	return stable(s.Hosts[0])
}
func preserves(s, old Score) bool {
	for i, h := range old.Hosts {
		if i > 0 && stable(h) && (i >= len(s.Hosts) || !stable(s.Hosts[i])) {
			return false
		}
	}
	return true
}
func coverage(s Score) int {
	n := 0
	for _, h := range s.Hosts {
		if stable(h) {
			n++
		}
	}
	return n
}

// Retained measurements are for display and rotation only. winner is only
// called on the current sweep, before this merge.
func mergeScores(fresh []Score, previous Result) []Score {
	out := slices.Clone(fresh)
	for _, s := range previous.Scores {
		if slices.ContainsFunc(out, func(v Score) bool { return v.Strategy == s.Strategy }) {
			continue
		}
		if s.Measured == 0 && !previous.At.IsZero() {
			s.Measured = previous.At.UnixMilli()
		}
		out = append(out, s)
	}
	return out
}

type testSet struct {
	Service
	indexes []int
}

func quickLimit(id string) int {
	if isQUIC(id) {
		return 3
	}
	return 6
}

// Test direct and the last choice first. Prefer service-specific Flowseal
// profiles among equally old measurements. Rotation survives app restarts.
func (c *Controller) candidates(s Service) []int {
	all := c.catalog(isQUIC(s.ID))
	result := c.data.Networks[c.net][s.ID]
	current := s.Strategy
	if current == "" {
		current = result.Choice
	}
	if current == "" {
		current = c.initial(s.ID)
	}
	indexes := []int{0}
	if k := slices.Index(all, current); k > 0 {
		indexes = append(indexes, k)
	}
	measured := map[string]int64{}
	for _, score := range result.Scores {
		measured[score.Strategy] = score.Measured
	}
	preferred := "flow-tls-general"
	if isQUIC(s.ID) {
		preferred = "flow-quic-general"
	} else if s.ID == "youtube" {
		preferred = "flow-youtube-general"
	}
	if c.mobile && !isQUIC(s.ID) {
		preferred = "mobile-tls-general"
	}
	from := len(indexes)
	if k := slices.Index(all, preferred); k > 0 && !slices.Contains(indexes, k) {
		indexes = append(indexes, k)
	}
	// Only Windows always reserves a slot for its preferred profile.
	if !c.mobile {
		from = len(indexes)
	}
	// Tie-break unmeasured mobile strategies. Once sampled they rotate
	// behind the rest of the catalog, including the other QUIC profiles.
	if c.mobile {
		for _, id := range []string{"bye-disorder-1", "bye-record-sni1", "combined", "bye-fake-2", "bye-sack-split", "bye-fake-sack-2", "bye-udp-1"} {
			if k := slices.Index(all, id); k > 0 && !slices.Contains(indexes, k) {
				indexes = append(indexes, k)
			}
		}
	}
	for i := 1; i < len(all); i++ {
		if !slices.Contains(indexes, i) {
			indexes = append(indexes, i)
		}
	}
	slices.SortStableFunc(indexes[from:], func(a, b int) int { return cmp.Compare(measured[all[a]], measured[all[b]]) })
	return indexes
}

func (c *Controller) run(ctx context.Context, epoch uint64, targets []testSet, manual bool) {
	defer c.finish(epoch, nil)
	if manual {
		c.sweep(ctx, epoch, targets, true)
		return
	}
	quick, stop := context.WithTimeout(ctx, 4*time.Minute)
	c.sweep(quick, epoch, targets, false)
	expired := quick.Err() == context.DeadlineExceeded
	stop()
	if expired && ctx.Err() == nil && c.mobile {
		// On Android the hourly rotation resumes with the least recently
		// measured variants. Do not start a second 50-minute sweep on battery.
		c.mu.Lock()
		if c.epoch == epoch {
			c.event("test_budget", "", "", 0, c.state.Total-c.state.Done)
			c.state.Total = c.state.Done
		}
		c.mu.Unlock()
		return
	}
	if expired && ctx.Err() == nil {
		// Leave room for the next hourly check, even on a large custom list.
		background, cancel := context.WithTimeout(ctx, 50*time.Minute)
		defer cancel()
		c.fillMissing(background, epoch, targets, 2*time.Second)
	}
}

func testsHost(s Service, host string) bool {
	return slices.ContainsFunc(s.Resources, func(r Resource) bool { return r.Test && r.Host == host })
}

func measuredResult(s Service, scores []Score) Result {
	return Result{At: time.Now(), Scores: scores, AvatarProbe: testsHost(s, DiscordCDN), ThumbnailProbe: testsHost(s, YouTubeImages)}
}

// A TCP strategy operates after connect. Stop only when both rounds
// failed before TLS on every address of the primary for all candidates.
// A single TLS response, HTTP error or successful dial keeps testing alive.
func noTCPPath(scores []Score) bool {
	if len(scores) == 0 {
		return false
	}
	for _, score := range scores {
		if len(score.Hosts) == 0 {
			return false
		}
		h := score.Hosts[0]
		if h.Total < 2 || h.BeforeTLS != h.Total || h.OK != 0 {
			return false
		}
	}
	return true
}

func (c *Controller) sweep(ctx context.Context, epoch uint64, targets []testSet, manual bool) {
	measured := map[string][]Score{}
	// Round robin across services. Never leave a whole service waiting
	// behind a slow, full sweep of another service.
	for len(targets) > 0 {
		var next []testSet
		for _, s := range targets {
			if ctx.Err() != nil {
				return
			}
			c.mu.Lock()
			if c.epoch != epoch {
				c.mu.Unlock()
				return
			}
			c.state.Testing = s.ID
			c.state.Version++
			previous := c.data.Networks[c.net]
			c.mu.Unlock()
			off := len(measured[s.ID])
			end := min(off+3, len(s.indexes))
			scores := c.measureBatch(ctx, epoch, s, s.indexes[off:end])
			if ctx.Err() != nil {
				return
			}
			measured[s.ID] = append(measured[s.ID], scores...)
			fresh := measured[s.ID]
			result := measuredResult(s.Service, fresh)
			result.WebClients = c.mobile && testsHost(s.Service, telegramWebHost)
			result.TCPUnavailable = c.mobile && !isQUIC(s.ID) && noTCPPath(fresh)
			if !c.publishScores(epoch, map[string]Result{s.ID: result}, off, false) {
				return
			}
			if !manual {
				c.mu.Lock()
				if c.epoch != epoch {
					c.mu.Unlock()
					return
				}
				results := c.data.Networks[c.net]
				limit := quickLimit(s.ID)
				budget := max(end, min(limit, len(s.indexes)))
				if result.TCPUnavailable {
					c.state.Total -= 2 * len(scores[0].Hosts) * (budget - end)
					c.event("tcp_unavailable", s.ID, "", 0, len(s.indexes)-end)
					c.mu.Unlock()
					continue
				}
				// Reopen deferred options on loss of the active primary, or
				// when the short HTTP/3 check stops timing out.
				if off == 0 && len(s.indexes) < len(c.catalog(isQUIC(s.ID))) {
					now := time.Now()
					quiet := quietQUICFor(s.ID, previous, now, c.catalog(true))
					if (quiet && !quietQUICFor(s.ID, results, now, c.catalog(true))) || (!quiet && !currentWorks(results[s.ID], now)) {
						for _, k := range c.candidates(s.Service) {
							if !slices.Contains(s.indexes, k) {
								s.indexes = append(s.indexes, k)
							}
						}
					}
				}
				complete := len(results[s.ID].Scores) >= len(c.catalog(isQUIC(s.ID)))
				stop := end >= limit && (c.mobile || complete) && slices.ContainsFunc(fresh, func(v Score) bool { return v.Total > 0 && v.OK == v.Total })
				if !stop {
					nextBudget := min(len(s.indexes), max(limit, end+3))
					c.state.Total += 2 * len(scores[0].Hosts) * (nextBudget - budget)
				}
				c.mu.Unlock()
				if stop {
					continue
				}
			}
			if end == len(s.indexes) {
				continue
			}
			next = append(next, s)
		}
		targets = next
	}
}

// Fill holes only, one helper at a time, alternating between services.
// The original epoch and context give user actions and network changes priority.
func (c *Controller) fillMissing(ctx context.Context, epoch uint64, targets []testSet, pause time.Duration) {
	c.mu.Lock()
	if c.epoch != epoch || !c.state.Running || !c.data.Config.Auto || c.state.Error != "" {
		c.mu.Unlock()
		return
	}
	var queue []testSet
	for _, s := range targets {
		known := c.data.Networks[c.net][s.ID].Scores
		all := c.catalog(isQUIC(s.ID))
		var missing []int
		for _, k := range s.indexes {
			if !slices.ContainsFunc(known, func(v Score) bool { return v.Strategy == all[k] && v.Total >= 2 }) {
				missing = append(missing, k)
			}
		}
		if len(missing) > 0 {
			queue = append(queue, testSet{s.Service, missing})
		}
	}
	c.state.Quick, c.state.Testing, c.state.Background = false, "", len(queue) > 0
	c.state.Version++
	c.mu.Unlock()
	for len(queue) > 0 {
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
		s := queue[0]
		c.mu.Lock()
		if c.epoch != epoch {
			c.mu.Unlock()
			return
		}
		if c.diagnostic != nil {
			c.mu.Unlock()
			continue
		}
		last := c.data.Networks[c.net][s.ID]
		c.mu.Unlock()
		scores := c.measureBatch(ctx, epoch, s, s.indexes[:1])
		if ctx.Err() != nil || len(scores) != 1 {
			return
		}
		current := last.Choice
		if current == "" {
			current = c.initial(s.ID)
		}
		// A single candidate must never displace a working strategy solely
		// because its previous measurement was absent or stale.
		if scores[0].Strategy != current && stablePrimary(scores[0]) {
			k := slices.Index(c.catalog(isQUIC(s.ID)), current)
			if k < 0 {
				return
			}
			scores = append(scores, c.measureBatch(ctx, epoch, s, []int{k})...)
			if ctx.Err() != nil || len(scores) != 2 {
				return
			}
		}
		r := measuredResult(s.Service, scores)
		if !c.publishScores(epoch, map[string]Result{s.ID: r}, 0, false) {
			return
		}
		queue = queue[1:]
		if len(s.indexes) > 1 {
			s.indexes = s.indexes[1:]
			queue = append(queue, s)
		}
	}
}

func (c *Controller) measureBatch(ctx context.Context, epoch uint64, s testSet, indexes []int) []Score {
	quic := isQUIC(s.ID)
	all := c.catalog(quic)
	scores := make([]Score, len(indexes))
	c.mu.Lock()
	previous := c.data.Networks[c.net][s.ID].Scores
	c.mu.Unlock()
	failures := make([]primaryFailures, len(indexes))
	for round := 0; round < 2; round++ {
		var wg sync.WaitGroup
		for j, i := range indexes {
			wg.Go(func() {
				v := &scores[j]
				v.Strategy = all[i]
				host := 0
				for _, r := range s.Resources {
					if !r.Test {
						continue
					}
					if ctx.Err() != nil {
						return
					}
					probeCtx := ctx
					web := c.mobile && r.Host == telegramWebHost
					if web {
						probeCtx = context.WithValue(ctx, telegramWebRound{}, round)
					}
					p := c.probe(probeCtx, i, r.Host, quic)
					if host == 0 {
						failures[j].observe(p)
					}
					if round == 0 {
						v.Hosts = append(v.Hosts, HostScore{})
					}
					h := &v.Hosts[host]
					if c.mobile {
						h.recordIP(p)
						if web {
							if h.Web == nil {
								h.Web = &TelegramWebChecks{}
							}
							h.Web[round] = webCheck(p)
						}
						p.paths = nil
					}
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
					if !c.state.Background {
						c.state.Done++
						c.state.Version++
					}
					c.mu.Unlock()
				}
			})
		}
		wg.Wait()
		if ctx.Err() != nil {
			return nil
		}
	}
	for i := range scores {
		failures[i].record(&scores[i], previous)
		if scores[i].OK > 0 {
			scores[i].MS /= int64(scores[i].OK)
		}
		scores[i].Measured = time.Now().UnixMilli()
	}
	return scores
}
