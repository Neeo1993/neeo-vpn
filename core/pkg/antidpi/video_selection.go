package antidpi

import (
	"slices"
	"time"
)

// These are passive observations of player traffic, not web probe results.
// Only a fresh transfer can confirm a candidate. The saved choice merely
// changes the order of the next trial on this network.
const (
	videoTLSKey  = "media:youtube"
	videoQUICKey = "quic:media:youtube"
	videoBlock   = 256 << 10
	videoIdle    = 8 * time.Second
)

type videoPath struct {
	key      string
	order    []string
	current  *videoTrial
	index    int
	switches int
	recent   []*videoTrial
}

type videoTrial struct {
	strategy                                 string
	started, firstData, lastData, lastSample time.Time
	attempts, replies, samples               int
	blocks                                   int64
	sustained                                bool
}

type VideoAttempt struct {
	Strategy    string `json:"strategy"`
	Starts      int    `json:"starts"`
	Replies     int    `json:"replies"`
	Blocks      int64  `json:"blocks_256_kib"`
	SpanSeconds int    `json:"span_seconds"`
	Sustained   bool   `json:"sustained"`
}

type VideoSelection struct {
	Recent      []VideoAttempt `json:"recent,omitempty"`
	Candidate   string         `json:"candidate,omitempty"`
	Switches    int            `json:"switches"`
	Sustained   bool           `json:"sustained"`
	SpanSeconds int            `json:"span_seconds"`
}

func (p *videoPath) snapshot() VideoSelection {
	t := p.current
	if t == nil {
		return VideoSelection{}
	}
	out := VideoSelection{Candidate: t.strategy, Switches: p.switches, Sustained: t.sustained, SpanSeconds: int(t.lastData.Sub(t.firstData) / time.Second)}
	for _, a := range p.recent {
		out.Recent = append(out.Recent, VideoAttempt{
			Strategy: a.strategy, Starts: a.attempts, Replies: a.replies, Blocks: a.blocks,
			SpanSeconds: int(a.lastData.Sub(a.firstData) / time.Second), Sustained: a.sustained,
		})
	}
	return out
}

func (v *VideoSession) managed() bool {
	c := v.c
	return c.mobile && !c.closed && c.state.Running && c.videoSession == v &&
		v.stats.Mode == "auto" && c.data.Config.Managed && c.net != "" && c.net == c.network() && v.enabled()
}

func (v *VideoSession) newPath(quic bool) videoPath {
	key := videoTLSKey
	priority := []string{"mobile-tls-alt4", "combined", "bye-disorder-1", "bye-record-sni1", "mobile-tls-general", "direct"}
	if quic {
		key = videoQUICKey
		priority = []string{"direct", "flow-quic-general", "flow-quic-alt", "bye-udp-1"}
	}
	catalog := v.c.catalog(quic)
	order := make([]string, 0, len(catalog))
	add := func(id string) {
		if slices.Contains(catalog, id) && !slices.Contains(order, id) {
			order = append(order, id)
		}
	}
	add(v.c.data.Networks[v.c.net][key].Choice)
	for _, id := range priority {
		add(id)
	}
	for _, id := range catalog {
		add(id)
	}
	return videoPath{key: key, order: order}
}

// Never cut off an established stream. On a new player request allow two
// parallel starts, then move on if no media-sized response has arrived.
func (p *videoPath) next(now time.Time) *videoTrial {
	t := p.current
	if t != nil {
		if t.lastData.IsZero() {
			age := now.Sub(t.started)
			if (t.attempts >= 2 && age >= time.Second) || age >= 3*time.Second {
				p.advance()
			}
		} else if now.Sub(t.lastData) >= videoIdle {
			if now.Sub(t.lastData) > 45*time.Second {
				// A long pause or a different video is not evidence against the profile.
				p.current = nil
			} else {
				p.advance()
			}
		}
	}
	if p.current == nil {
		p.current = &videoTrial{strategy: p.order[p.index], started: now}
		if len(p.recent) == 12 {
			p.recent = slices.Delete(p.recent, 0, 1)
		}
		p.recent = append(p.recent, p.current)
	}
	p.current.attempts++
	return p.current
}

func (p *videoPath) advance() {
	p.index = (p.index + 1) % len(p.order)
	p.switches++
	p.current = nil
}

// A short initial buffer, a TLS response or one large burst cannot qualify.
// Multiple transfers using the same candidate may contribute to the window.
func (t *videoTrial) progress(now time.Time, blocks int64) bool {
	if !t.lastData.IsZero() && now.Sub(t.lastData) >= videoIdle {
		t.sustained = false
		t.firstData = time.Time{}
		t.samples, t.blocks = 0, 0
	}
	if t.firstData.IsZero() {
		t.firstData, t.lastSample = now, now
		t.samples = 1
	} else if now.Sub(t.lastSample) >= 4*time.Second {
		t.samples++
		t.lastSample = now
	}
	t.blocks += blocks
	t.lastData = now
	if t.sustained || t.blocks < 4 || t.samples < 3 || now.Sub(t.firstData) < 12*time.Second {
		return false
	}
	t.sustained = true
	return true
}

func (v *VideoSession) observe(p *videoPath, t *videoTrial, now time.Time, blocks int64) {
	if t == nil || p.current != t || !v.managed() || !t.progress(now, blocks) {
		return
	}
	c := v.c
	if c.data.Networks[c.net][p.key].Choice == t.strategy {
		return
	}
	networks, next := c.copyNetwork(c.net)
	next[p.key] = Result{At: now, Choice: t.strategy}
	// Persist with the other network choices without touching web scores,
	// resetting the test series or changing the running tunnel.
	d := stored{c.data.Config, networks}
	if c.persist(d) != nil {
		c.event("commit_failed", "", "", 0, 0)
		return
	}
	c.data = d
}
