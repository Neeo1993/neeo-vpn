package antidpi

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestProfileScope(t *testing.T) {
	c := Defaults()
	if !c.Auto || !c.Assist || c.Local || c.Validate() != nil {
		t.Fatal("defaults")
	}
	for _, bad := range []string{"127.0.0.1", "example.org/path", "com", "co.uk", "*.example.org", "user@example.org", "--new", "foo.local", "example.org:443", "example.org,malicious.org", "foo..org", "https://example.org"} {
		if _, err := Domain(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if h, e := Domain(" Пример.РФ. "); e != nil || h != "xn--e1afmkfd.xn--p1ai" {
		t.Fatalf("IDNA: %s %v", h, e)
	}
	c.Services[1].Resources[0].Host = "cdn.googlevideo.com"
	if err := c.Validate(); err == nil || err.Error() != "overlap" {
		t.Fatal("suffix conflict")
	}
	c = Defaults()
	c.Services[1].Strategy = "--new"
	if err := c.Validate(); err == nil {
		t.Fatal("untrusted preset")
	}
	c.Services[1].Strategy = "direct"
	args := arguments(c, nil)
	if !slices.Contains(args, "--hostlist-domains=^www.youtube.com,^i.ytimg.com,googlevideo.com,^youtube.com,^youtu.be,^youtubei.googleapis.com,^yt3.ggpht.com,^s.ytimg.com") ||
		!slices.Contains(args, "--filter-applist-neg") || !slices.Contains(args, "--applist=probe12:neeo-probe-12.exe") ||
		strings.Contains(strings.Join(args, " "), "discord.com") || len(Strategies()) != 13 {
		t.Fatalf("scope %v", args)
	}
}
func TestWinner(t *testing.T) {
	a, b := Strategies()[1], Strategies()[2]
	for _, tc := range []struct {
		ok   int
		ms   int64
		want string
	}{{1, 1, a}, {2, 90, a}, {2, 50, b}} {
		if got := winner([]Score{{Strategy: a, OK: 2, Total: 2, MS: 100}, {Strategy: b, OK: tc.ok, Total: 2, MS: tc.ms}}, a); got != tc.want {
			t.Fatal(got)
		}
	}
}

type fakeProc struct{ done chan struct{} }

func (p *fakeProc) Close()                { close(p.done) }
func (p *fakeProc) Done() <-chan struct{} { return p.done }

type fakePlatform struct {
	fail  int
	calls int
	block chan struct{}
}

func (p *fakePlatform) launch([]string) (process, error) {
	p.calls++
	if p.fail == p.calls {
		return nil, errors.New("mock")
	}
	return &fakeProc{make(chan struct{})}, nil
}
func (p *fakePlatform) network() string { return "mock" }
func (p *fakePlatform) probe(ctx context.Context, i int, _ string) Probe {
	if p.block != nil {
		select {
		case <-ctx.Done():
			return Probe{Failure: "cancelled"}
		case <-p.block:
		}
	}
	if i == 4 {
		return Probe{OK: true, MS: 20, HTTP: 200}
	}
	return Probe{Failure: "reset", Stage: "tls", MS: 30}
}
func newTest(t *testing.T, p *fakePlatform, dir string) *Controller {
	c := open(t.Context(), dir, p)
	t.Cleanup(func() { c.Stop(true) })
	return c
}
func TestPersistenceManualAndRollback(t *testing.T) {
	p := &fakePlatform{}
	dir := t.TempDir()
	c := newTest(t, p, dir)
	cfg := Defaults()
	cfg.Local = true
	cfg.Auto = false
	cfg.Assist = false
	if err := c.Save(1, cfg); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	if err := c.Test("telegram", false); err != nil {
		t.Fatal(err)
	}
	limit := time.Now().Add(2 * time.Second)
	for c.State().Testing != "" && time.Now().Before(limit) {
		time.Sleep(time.Millisecond)
	}
	s := c.Snapshot()
	if !s.Running || s.Done != 26 || s.Results["telegram"].Choice != Strategies()[4] || len(s.Results) != 1 {
		t.Fatalf("test %+v", s.State)
	}
	if err := c.Save(1, cfg); err == nil {
		t.Fatal("accepted obsolete revision")
	}
	changed := Defaults()
	changed.Local = true
	changed.Services[2].Strategy = "direct"
	p.fail = p.calls + 1
	if err := c.Save(2, changed); err == nil || !c.State().Running || c.Snapshot().Config.Assist {
		t.Fatal("failed rollback")
	}
	c.Stop(false)
	saved := newTest(t, &fakePlatform{}, dir).Snapshot()
	if saved.Config.Auto || saved.Config.Assist || !saved.Local || saved.Results["telegram"].Choice != Strategies()[4] {
		t.Fatal("lost explicit false or persisted a failed plan")
	}
}
func TestCancelAndLock(t *testing.T) {
	p := &fakePlatform{block: make(chan struct{})}
	c := newTest(t, p, t.TempDir())
	cfg := Defaults()
	cfg.Local = true
	for i := range cfg.Services {
		cfg.Services[i].Strategy = "direct"
	}
	if err := c.Save(1, cfg); err != nil {
		t.Fatal(err)
	}
	if c.Start() != nil || c.State().Testing != "" {
		t.Fatal("locked profiles in automatic check")
	}
	if c.Test("", false) != nil || c.State().Testing == "" {
		t.Fatal("manual test")
	}
	c.Stop(false)
	close(p.block)
	if c.State().Running || c.State().Testing != "" || len(c.Snapshot().Results) != 0 {
		t.Fatal("stale test published")
	}
}
func TestCorruptAndTransport(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "antidpi.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	c := newTest(t, &fakePlatform{}, dir)
	if c.State().Error != "corrupt" || c.Assist(true, "x") != "direct" {
		t.Fatal("unsafe fallback")
	}
	if _, ok := Source("x", "http://example.org"); ok {
		t.Fatal("HTTP intercepted")
	}
	if _, ok := Source("x", "https://127.0.0.1"); ok {
		t.Fatal("IP intercepted")
	}
}

func TestChooseAndPin(t *testing.T) {
	dir := t.TempDir()
	c := newTest(t, &fakePlatform{}, dir)
	cfg := Defaults()
	cfg.Auto = false
	cfg.Local = true
	if c.Save(1, cfg) != nil || c.Start() != nil {
		t.Fatal("start")
	}
	for _, bad := range []struct{ id, v string }{{"youtube", "--new"}, {"tls:node", "direct"}, {"missing", "direct"}} {
		if c.Choose(2, bad.id, bad.v) == nil {
			t.Fatal("untrusted choice")
		}
	}
	if c.Choose(2, "youtube", Strategies()[5]) != nil || c.Choose(2, "youtube", "direct") == nil {
		t.Fatal("revision")
	}
	r := c.Snapshot().Results["youtube"]
	if r.Previous != Strategies()[1] || len(r.Scores) != 0 || !r.At.IsZero() {
		t.Fatal("fabricated a test", r)
	}
	cfg.Services[0].Strategy = "direct"
	if c.Save(3, cfg) != nil || c.Choose(4, "youtube", Strategies()[4]) == nil {
		t.Fatal("pin ignored")
	}
	cfg.Services[0].Strategy = ""
	if c.Save(4, cfg) != nil {
		t.Fatal("unpin")
	}
	c.Stop(false)
	if newTest(t, &fakePlatform{}, dir).Snapshot().Results["youtube"].Choice != Strategies()[5] {
		t.Fatal("choice lost")
	}
}

func TestLocalMeasurements(t *testing.T) {
	c := newTest(t, &fakePlatform{}, t.TempDir())
	cfg := Defaults()
	cfg.Auto = false
	cfg.Local = true
	if c.Save(1, cfg) != nil || c.Start() != nil || c.Test("youtube", false) != nil {
		t.Fatal("start")
	}
	limit := time.Now().Add(2 * time.Second)
	for c.State().Testing != "" && time.Now().Before(limit) {
		time.Sleep(time.Millisecond)
	}
	report := c.Report()
	c.CheckLocal(t.Context(), &report)
	if report.Outcome != "partial" || len(report.Matrix) != 26 || report.Testing {
		t.Fatalf("report %s %d", report.Outcome, len(report.Matrix))
	}
	for _, m := range report.Matrix {
		if m.Total != 2 || (m.Variant == 4 && (m.OK != 2 || m.HTTP != 200)) || (m.Variant != 4 && (m.OK != 0 || m.Failure != "reset" || m.Stage != "tls" || m.MS <= 0)) {
			t.Fatal(m)
		}
	}
	if report.Checks[0].MS != 30 || report.Checks[0].Failure != "reset" || report.Checks[1].Variant != 4 || !report.Checks[1].OK {
		t.Fatal(report.Checks)
	}
}

type interruptedPlatform struct {
	fakePlatform
	cancel context.CancelFunc
}

func (p *interruptedPlatform) probe(_ context.Context, i int, _ string) Probe {
	if i >= 3 {
		p.cancel()
	}
	return Probe{OK: true, MS: 20, HTTP: 200}
}

func TestInterruptedBatchRetainsCompleteRounds(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := open(t.Context(), t.TempDir(), &interruptedPlatform{cancel: cancel})
	defer c.Stop(true)
	s := Defaults().Services[0]
	c.run(ctx, 0, []testSet{{s, []int{0, 1, 2, 3, 4, 5}}}, false)
	scores := c.Snapshot().Results[s.ID].Scores
	if len(scores) != 3 {
		t.Fatalf("got %d scores after interruption", len(scores))
	}
	for _, score := range scores {
		if score.Total != 4 || score.OK != 4 || len(score.Hosts) != 2 {
			t.Fatal("incomplete rounds", score)
		}
	}
}
