package antidpi

import (
	"sync/atomic"
	"time"
)

// VideoLog records transport milestones, never playback or HTTP status.
// A reply may be just a TLS alert. Even a large download need not be video.
type VideoLog struct {
	TCPSelection  VideoSelection `json:"tcp_selection"`
	QUICSelection VideoSelection `json:"quic_selection"`
	PlainQUIC     int            `json:"direct_quic_trials"`
	Mode          string         `json:"mode"`
	Fallbacks     int            `json:"tcp_trials"`
	Rejected      int            `json:"quic_rejected_auto"`
	Alternate     int            `json:"alternate_tls"`
	Connected     int            `json:"tcp_connected"`
	DialFailed    int            `json:"tcp_dial_failed"`
	TCPOnly       bool           `json:"tcp_only"`
	TCP           VideoFlows     `json:"tcp"`
	QUIC          VideoFlows     `json:"quic_forwarded"`
}
type VideoFlows struct {
	Started int `json:"started"`
	Replies int `json:"with_reply"`
	Large   int `json:"at_least_256_kib"`
}
type VideoSession struct {
	c                      *Controller
	stats                  VideoLog
	last                   time.Time
	epoch                  uint64
	tcp, quic              videoWindow
	trialUntil, retryAfter time.Time
	tlsPath, quicPath      videoPath
	now                    func() time.Time
}

func (c *Controller) BeginVideoSession(mode string) *VideoSession {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.videoSession = &VideoSession{
		c: c, now: time.Now,
		stats: VideoLog{Mode: mode, TCPOnly: mode == "tcp" && youtubeVideoEnabled(c.data.Config.Services)},
	}
	return c.videoSession
}

func (c *Controller) VideoEnabled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return youtubeVideoEnabled(c.data.Config.Services)
}

func (v *VideoSession) clear() {
	v.epoch++
	v.tlsPath, v.quicPath = videoPath{}, videoPath{}
	v.stats = VideoLog{Mode: v.stats.Mode, TCPOnly: v.stats.TCPOnly}
	v.tcp, v.quic = videoWindow{}, videoWindow{}
	v.trialUntil, v.retryAfter = time.Time{}, time.Time{}
	v.last = time.Time{}
}

// OpenFlow chooses and attaches accounting in one critical section. A
// concurrent retry cannot credit the download to a different candidate.
func (v *VideoSession) OpenFlow(quic bool, selected string) (string, func(int64), bool) {
	v.c.mu.Lock()
	defer v.c.mu.Unlock()
	now := v.now()
	if quic && v.tryTCP(now) {
		return "", nil, true
	}
	epoch := v.epoch
	flows, window, path := &v.stats.TCP, &v.tcp, &v.tlsPath
	if quic {
		flows, window, path = &v.stats.QUIC, &v.quic, &v.quicPath
	}
	var trial *videoTrial
	if v.managed() {
		if path.order == nil {
			*path = v.newPath(quic)
		}
		trial = path.next(now)
		if quic && trial.strategy == "direct" {
			v.stats.PlainQUIC++
		}
		if !quic && trial.strategy != selected {
			v.stats.Alternate++
		}
		selected = trial.strategy
	}
	window.start(now)
	flows.Started++
	v.last = now
	var total atomic.Int64
	return selected, func(n int64) {
		if n <= 0 {
			return
		}
		after := total.Add(n)
		first, large := after == n, after >= videoBlock && after-n < videoBlock
		blocks := after/videoBlock - (after-n)/videoBlock
		if !first && blocks == 0 {
			return
		}
		v.c.mu.Lock()
		defer v.c.mu.Unlock()
		if epoch != v.epoch {
			return
		}
		if first {
			if trial != nil {
				trial.replies++
			}
			flows.Replies++
		}
		v.last = v.now()
		if blocks > 0 && (trial == nil || trial == path.current) {
			v.observe(path, trial, v.last, blocks)
			*window = videoWindow{}
		}
		if large {
			flows.Large++
		}
	}, false
}

// DialObserver only retains the outcome. Errors may contain addresses.
func (v *VideoSession) DialObserver() func(error) {
	v.c.mu.Lock()
	epoch := v.epoch
	v.c.mu.Unlock()
	return func(err error) {
		v.c.mu.Lock()
		defer v.c.mu.Unlock()
		if epoch != v.epoch {
			return
		}
		if err == nil {
			v.stats.Connected++
		} else {
			v.stats.DialFailed++
		}
		v.last = v.now()
	}
}

// Observe only player-initiated flows. Two attempts within a short window
// without substantial progress allow a trial on the next connection.
type videoWindow struct {
	first    time.Time
	attempts int
}

func (w *videoWindow) start(now time.Time) {
	if w.first.IsZero() || now.Sub(w.first) > 30*time.Second {
		*w = videoWindow{first: now}
	}
	w.attempts++
}
func (w videoWindow) stalled(now time.Time) bool {
	age := now.Sub(w.first)
	return w.attempts >= 2 && age >= 4*time.Second && age <= 30*time.Second
}
func (v *VideoSession) tryTCP(now time.Time) bool {
	if !v.managed() {
		return false
	}
	if v.tcp.stalled(now) {
		v.trialUntil = time.Time{}
		v.retryAfter = now.Add(45 * time.Second)
		return false
	}
	if !now.Before(v.trialUntil) {
		if now.Before(v.retryAfter) || !v.quic.stalled(now) || v.quicPath.switches < 2 {
			return false
		}
		v.quic = videoWindow{}
		v.trialUntil = now.Add(12 * time.Second)
		v.retryAfter = now.Add(45 * time.Second)
		v.stats.Fallbacks++
	}
	v.stats.Rejected++
	return true
}

func youtubeVideoEnabled(services []Service) bool {
	for _, s := range services {
		if s.ID != "youtube" || !s.Enabled {
			continue
		}
		for _, r := range s.Resources {
			if r.Host == "googlevideo.com" && r.Suffix {
				return true
			}
		}
	}
	return false
}

func (v *VideoSession) enabled() bool {
	return youtubeVideoEnabled(v.c.data.Config.Services)
}
