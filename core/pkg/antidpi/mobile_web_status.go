package antidpi

import (
	"bytes"
	"io"
	"mime"
	"net/http"
	"slices"
)

const telegramWebHost = "web.telegram.org"

type telegramWebRound struct{}

// The two existing rounds check WebA and WebK respectively. Never follow
// redirects, execute scripts, or retain any portion of the public app shell.
func telegramHTML(res *http.Response) bool {
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || media != "text/html" {
		return false
	}
	// Stop as soon as the identifying markers appear. A shell can be much
	// smaller than the 1 KiB minimum used for other built-in sites.
	var buf [16384]byte
	for n := 0; n < len(buf); {
		k, err := io.ReadFull(res.Body, buf[n:n+1024])
		n += k
		b := bytes.ToLower(buf[:n])
		_, rest, found := bytes.Cut(b, []byte("<title>"))
		title, _, closed := bytes.Cut(rest, []byte("</title>"))
		if found && closed && bytes.Contains(b, []byte("<html")) && bytes.Contains(b, []byte("<script")) {
			switch string(bytes.TrimSpace(title)) {
			case "telegram", "telegram web":
				return true
			}
		}
		if err != nil {
			break
		}
	}
	return false
}

type WebCheck struct {
	OK      bool   `json:"ok"`
	Stage   string `json:"stage,omitempty"`
	Failure string `json:"failure,omitempty"`
	HTTP    int    `json:"http,omitempty"`
}
type TelegramWebChecks [2]WebCheck

func webCheck(p Probe) WebCheck {
	return WebCheck{p.OK, category(p.Stage), category(p.Failure), p.HTTP}
}

func (w *TelegramWebChecks) sanitized() *TelegramWebChecks {
	if w == nil {
		return nil
	}
	out := *w
	for i, v := range out {
		out[i].Stage = category(v.Stage)
		out[i].Failure = category(v.Failure)
	}
	return &out
}

// Connectivity refers to the primary origin, across this sweep's candidates.
// Validation refers only to the selection, including any manual override.
// Previously retained scores are for inspection, not proof of success.
type WebStatus struct {
	Connectivity string `json:"connectivity"`
	Validation   string `json:"validation"`
}

func webStatus(r Result, selected string) WebStatus {
	v := WebStatus{"unknown", "untested"}
	if r.TCPUnavailable {
		v.Connectivity = "unavailable"
	}
	for _, score := range r.Scores[:max(0, min(r.Fresh, len(r.Scores)))] {
		if len(score.Hosts) > 0 && (score.Hosts[0].Connected || score.Hosts[0].OK > 0) {
			v.Connectivity = "connected"
		}
		if score.Strategy == selected && score.Total > 0 {
			switch {
			case score.OK == 0:
				v.Validation = "failed"
			case stablePrimary(score) && score.Total == score.OK:
				v.Validation = "passed"
			default:
				v.Validation = "partial"
			}
		}
	}
	return v
}

func (c *Controller) webStatusLocked() map[string]WebStatus {
	out := make(map[string]WebStatus)
	for _, origin := range c.data.Config.profiles() {
		if !origin.Enabled {
			continue
		}
		for _, q := range []bool{false, true} {
			s := transportService(origin, q)
			r := c.data.Networks[c.net][s.ID]
			selected := r.Choice
			if slices.Contains(c.catalog(q), s.Strategy) {
				selected = s.Strategy
			}
			if selected == "" {
				selected = c.initial(s.ID)
			}
			out[s.ID] = webStatus(r, selected)
		}
	}
	return out
}
