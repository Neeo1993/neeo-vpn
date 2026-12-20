package antidpi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

type webFixture func(*http.Request) (*http.Response, error)

func (f webFixture) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestMobileTelegramWebRoutes(t *testing.T) {
	var requests atomic.Int32
	p := &mobilePlatform{wake: make(chan struct{}, 1)}
	p.check = func(ctx context.Context, h, mode string, q bool) Probe {
		var stage atomic.Int32
		stage.Store(2)
		tr := webFixture(func(req *http.Request) (*http.Response, error) {
			n := requests.Add(1)
			if req.Method != "GET" || req.URL.Host != telegramWebHost || req.URL.Scheme != "https" || len(req.Header) != 0 || req.URL.Path != []string{"/a/", "/k/"}[n-1] {
				t.Errorf("wrong web probe %v", req)
			}
			body := "<html><title>\n   Telegram\n </title><script></script></html>"
			if n == 2 {
				body = "<html>intercepted</html>"
			}
			return &http.Response{StatusCode: 200, ProtoMajor: 2, Header: http.Header{"Content-Type": {"text/html; charset=UTF-8"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		return ProbeResponse(ctx, h, tr, q, &stage)
	}
	c := open(t.Context(), t.TempDir(), p)
	defer c.Stop(true)
	s := Defaults().Services[2]
	scores := c.measureBatch(t.Context(), 0, testSet{Service: s}, []int{0})
	h := scores[0].Hosts[0]
	if requests.Load() != 2 || h.Web == nil || !h.Web[0].OK || h.Web[1].Failure != "content" || h.OK != 1 || !h.Connected {
		t.Fatal(h)
	}
	r := Result{Fresh: 1, Scores: scores}
	if v := webStatus(r, "direct"); v != (WebStatus{"connected", "partial"}) {
		t.Fatal(v)
	}
	var out Report
	out.measurements([]Service{s}, map[string]Result{"telegram": r}, c.catalog)
	if len(out.Matrix) != 1 || !out.Matrix[0].Fresh || out.Matrix[0].Web == nil || *out.Matrix[0].Web != *h.Web {
		t.Fatal(out.Matrix)
	}
	for _, title := range []string{"Telegram Web", "\n    Telegram\n  "} {
		res := &http.Response{Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(strings.NewReader("<html><title>" + title + "</title>" + strings.Repeat("x", 2800) + "<script></script>"))}
		if !telegramHTML(res) {
			t.Fatal("valid Telegram client shell rejected")
		}
	}
	for _, tc := range []struct {
		code        int
		ctype, html string
	}{
		{302, "text/html", "<html>Telegram</html>"}, {200, "text/plain", "<html>Telegram</html>"}, {200, "text/html", strings.Repeat("x", 16384) + "<html>Telegram</html>"}, {200, "text/html", "<html>Telegram blocked</html>"},
	} {
		tr := webFixture(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: tc.code, Header: http.Header{"Content-Type": {tc.ctype}, "Location": {"https://example.org/"}}, Body: io.NopCloser(strings.NewReader(tc.html))}, nil
		})
		if ProbeResponse(context.WithValue(t.Context(), telegramWebRound{}, 0), telegramWebHost, tr, false, new(atomic.Int32)).OK {
			t.Fatal("unverified page accepted")
		}
	}
}

func TestMobileWebStatusExcludesOldScores(t *testing.T) {
	r := Result{Fresh: 1, TCPUnavailable: true, Scores: []Score{
		{Strategy: "direct", Total: 2, Hosts: []HostScore{{Total: 2, BeforeTLS: 2}}},
		{Strategy: "record", OK: 2, Total: 2, Hosts: []HostScore{{OK: 2, Total: 2}}},
	}}
	if got := webStatus(r, "record"); got != (WebStatus{"unavailable", "untested"}) {
		t.Fatal(got)
	}
	if got := webStatus(r, "direct"); got != (WebStatus{"unavailable", "failed"}) {
		t.Fatal(got)
	}
	r.TCPUnavailable = false
	r.Scores[0].Hosts[0].recordIP(Probe{Stage: "tls", Failure: "timeout"})
	if got := webStatus(r, "direct"); got != (WebStatus{"connected", "failed"}) {
		t.Fatal(got)
	}
	r.Fresh = 2
	if got := webStatus(r, "record"); got != (WebStatus{"connected", "passed"}) {
		t.Fatal(got)
	}
}

func TestMobileTelegramSessionHistory(t *testing.T) {
	c := open(t.Context(), t.TempDir(), &mobilePlatform{wake: make(chan struct{}, 1)})
	defer c.Stop(true)
	cfg := Defaults()
	cfg.Local, cfg.Managed, cfg.Auto = true, false, false
	if err := c.Save(c.State().Revision, cfg); err != nil {
		t.Fatal(err)
	}
	c.MobileNetwork("private-network")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("149.154.167.28")
	c.telegramLimit = rate.NewLimiter(0, 1)
	if matched, cb := c.TelegramScope(netip.MustParseAddr("1.1.1.1"), true); matched || cb == nil {
		t.Fatal("outside-range observation unavailable")
	} else {
		cb(TelegramOutside, nil)
	}
	if _, cb := c.TelegramScope(ip, false); cb != nil {
		t.Fatal("sampling bypass")
	}
	matched, cb := c.TelegramScope(ip, true)
	if !matched || cb == nil {
		t.Fatal("rate limit interferes with native rule")
	}
	cb(TelegramMatched, nil)
	cb(TelegramFailed, context.DeadlineExceeded)
	c.MobileNetwork("mobile")
	c.MobileNetwork("mobile-next")
	cb(TelegramConnected, nil)
	c.TelegramObserver(ip)(TelegramPort, nil)
	c.Stop(false)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	r := c.LogReport("1", 0)
	if len(r.TelegramHistory) != 2 || r.TelegramHistory[0].End != "network_changed" || r.TelegramHistory[1].End != "restarted" || r.TelegramHistory[1].Stats.IPv4.Port != 1 || r.Telegram.Last != 0 {
		t.Fatal(r.TelegramHistory)
	}
	v := r.TelegramHistory[0].Stats
	if !v.Limited || v.IPv4.Matched != 1 || v.IPv4.Outside != 1 || v.IPv4.Timeout != 1 || v.Established != 0 {
		t.Fatal(v)
	}
	b, _ := json.Marshal(r)
	for _, secret := range []string{"private-network", "mobile-next", "149.154.", "org.telegram.", "1.1.1.1"} {
		if strings.Contains(string(b), secret) {
			t.Fatal("sensitive history")
		}
	}
	for i := range telegramHistoryLimit + 3 {
		c.TelegramObserver(ip)(TelegramUDP, nil)
		c.MobileNetwork(strings.Repeat("n", i+1))
	}
	if len(c.Snapshot().TelegramHistory) != telegramHistoryLimit || r.TelegramHistory[0].Stats.IPv4.Timeout != 1 {
		t.Fatal("history limit or alias")
	}
	c.PruneLog(time.Now().Add(time.Hour))
	if len(c.Snapshot().TelegramHistory) > 0 {
		t.Fatal("retention")
	}
	c.TelegramObserver(ip)(TelegramWeb, nil)
	c.MobileNetwork("new")
	c.ClearLog()
	if len(c.LogReport("1", 0).TelegramHistory) > 0 {
		t.Fatal("clear")
	}
}
