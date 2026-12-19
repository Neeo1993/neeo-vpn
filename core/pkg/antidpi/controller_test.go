package antidpi

import (
	"context"
	"errors"
	"fmt"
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
	c.Managed = false
	c.Services[1].Strategy = "direct"
	args := arguments(c, nil)
	if !slices.Contains(args, "--hostlist-domains=^www.youtube.com,^i.ytimg.com,googlevideo.com,^youtube.com,^youtu.be,^youtubei.googleapis.com,^yt3.ggpht.com,^s.ytimg.com") ||
		!slices.Contains(args, "--filter-applist-neg") || !slices.Contains(args, "--applist=p12:neeo-probe-12.exe") ||
		strings.Contains(strings.Join(args, " "), "discord.com") || len(Strategies()) != 58 {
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

type pendingPlatform struct{ *fakePlatform }

func (p pendingPlatform) driverUpdate() string { return "reboot" }

func TestPendingDriver(t *testing.T) {
	dir := t.TempDir()
	p := &fakePlatform{}
	c := open(t.Context(), dir, pendingPlatform{p})
	t.Cleanup(func() { c.Stop(true) })
	cfg := Defaults()
	cfg.Managed, cfg.Local, cfg.Auto = false, true, false
	if err := c.Save(1, cfg); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err == nil || err.Error() != "reboot" || p.calls != 0 ||
		c.State().DriverUpdate != "reboot" || !c.Report().RebootRequired || c.State().Running {
		t.Fatal(err, c.State())
	}
	cfg.Local = false
	if err := c.Save(c.State().Revision, cfg); err != nil || c.State().Local {
		t.Fatal("cannot switch to VPN", err)
	}
	cfg.Local = true
	if err := c.Save(c.State().Revision, cfg); err != nil {
		t.Fatal(err)
	}
	c.Stop(true)
	after := newTest(t, p, dir)
	if after.State().DriverUpdate != "" || !after.State().Local {
		t.Fatal(after.State())
	}
	if err := after.Start(); err != nil || p.calls != 1 {
		t.Fatal(err)
	}
}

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
func (p *fakePlatform) video(ctx context.Context, i int) Probe {
	return p.probe(ctx, i, "", false)
}
func (p *fakePlatform) probe(ctx context.Context, i int, _ string, _ bool) Probe {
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
	cfg.Managed, cfg.Auto = false, false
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
	if !s.Running || s.Done != 2*len(Strategies()) || s.Results["telegram"].Choice != Strategies()[4] || len(s.Results) != 1 {
		t.Fatalf("test %+v", s.State)
	}
	if err := c.Save(1, cfg); err == nil {
		t.Fatal("accepted obsolete revision")
	}
	changed := Defaults()
	changed.Managed = false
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
	cfg.Managed = false
	for i := range cfg.Services {
		cfg.Services[i].Strategy = "direct"
		cfg.Services[i].QUIC = "direct"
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
	cfg.Managed, cfg.Auto = false, false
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
	if r.Previous != defaultStrategy("youtube") || len(r.Scores) != 0 || !r.At.IsZero() {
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
	cfg.Managed, cfg.Auto = false, false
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
	if report.Outcome != "partial" || len(report.Matrix) != 2*len(Strategies()) || report.Testing {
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

func (p *interruptedPlatform) probe(_ context.Context, i int, _ string, _ bool) Probe {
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

func TestFlowScopeAndSize(t *testing.T) {
	cfg := Defaults()
	tcp, udp := catalog(false), catalog(true)
	if len(tcp) != 58 || len(udp) != 14 {
		t.Fatal("probe counts", len(tcp), len(udp))
	}
	cfg.Managed = false
	cfg.Services = nil
	for i := 0; i < 32; i++ {
		id := fmt.Sprintf("s%d", i)
		s := Service{ID: id, Name: id, Enabled: true, Strategy: tcp[i+13], QUIC: udp[1+i%13]}
		for j := 0; j < 4; j++ {
			s.Resources = append(s.Resources, Resource{Host: fmt.Sprintf("%02d%d.%s.%s.com", i, j, strings.Repeat("a", 40), strings.Repeat("b", 42)), Test: true})
		}
		cfg.Services = append(cfg.Services, s)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		config Config
		ports  string
	}{
		{Defaults(), "--wf-udp-out=443,19294-19344,50000-50100"},
		{cfg, "--wf-udp-out=443"},
	} {
		c := tc.config
		args := arguments(c, nil)
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "data"), 0700); err != nil {
			t.Fatal(err)
		}
		args, cleanup, err := compactHostlists(dir, args)
		if err != nil {
			t.Fatal(err)
		}
		size := len(strings.Join(args, " "))
		if len(c.Services) == 32 {
			for _, arg := range args {
				if path, ok := strings.CutPrefix(arg, "--hostlist="); ok {
					data, err := os.ReadFile(filepath.Join(dir, path))
					if err != nil || !strings.HasPrefix(string(data), "^") || strings.Count(string(data), "\n") != 4 {
						t.Fatal("host scope lost", err)
					}
				}
			}
		}
		cleanup()
		if entries, err := os.ReadDir(filepath.Join(dir, "data")); err != nil || len(entries) != 0 {
			t.Fatal("hostlists left behind")
		}
		t.Logf("%d services, %d bytes", len(c.Services), size)
		if size > 32000 {
			t.Error("exceeds Win32 command line budget")
		}
		if !slices.Contains(args, tc.ports) || !slices.Contains(args, "--payload=quic_initial") || !slices.Contains(args, "--filter-l7=quic") {
			t.Fatal("missing QUIC scope")
		}
	}
}

func TestQUICSelectionIndependent(t *testing.T) {
	dir := t.TempDir()
	c := newTest(t, &fakePlatform{}, dir)
	cfg := Defaults()
	cfg.Managed, cfg.Auto = false, false
	cfg.Local = true
	cfg.Services[0].Strategy = "flow-youtube-general"
	if c.Save(1, cfg) != nil || c.Start() != nil {
		t.Fatal("start")
	}
	if c.Choose(2, "quic:youtube", cfg.Services[0].Strategy) == nil || c.Choose(2, "discord", "flow-quic-general") == nil {
		t.Fatal("wrong catalog")
	}
	if c.Test("quic:youtube", false) != nil {
		t.Fatal("manual QUIC test")
	}
	limit := time.Now().Add(2 * time.Second)
	for c.State().Testing != "" && time.Now().Before(limit) {
		time.Sleep(time.Millisecond)
	}
	d := c.Snapshot()
	r := d.Results["quic:youtube"]
	if d.Done != 28 || len(r.Scores) != 14 || r.Choice != catalog(true)[4] || len(d.Results) != 1 || d.Config.Services[0].Strategy != "flow-youtube-general" {
		t.Fatalf("unexpected result %+v", d.State)
	}
	report := c.Report()
	c.CheckLocal(t.Context(), &report)
	if len(report.Matrix) != 14 || report.Matrix[0].Transport != "quic" || report.Matrix[0].Host != 1 || report.Checks[3].Transport != "quic" || report.Checks[3].Variant != 4 {
		t.Fatalf("missing HTTP/3 results %+v", report.Checks)
	}
	if err := c.Choose(d.Revision, "quic:youtube", "flow-quic-alt"); err != nil {
		t.Fatal(err)
	}
	c.Stop(false)
	reloaded := newTest(t, &fakePlatform{}, dir).Snapshot()
	if reloaded.Results["quic:youtube"].Choice != "flow-quic-alt" || reloaded.Config.Services[0].Strategy != "flow-youtube-general" {
		t.Fatal("lost choices")
	}
}
func TestFlowCatalog(t *testing.T) {
	seen := map[string]bool{}
	sources := map[string]bool{}
	for _, r := range flowCatalog {
		if seen[r.ID] || !idPattern.MatchString(r.ID) || len(r.Steps) == 0 {
			t.Fatal(r.ID)
		}
		seen[r.ID] = true
		for _, s := range r.Sources {
			sources[s] = true
		}
	}
	if len(sources) != 24 || len(seen) != 58 {
		t.Fatal("incorrect source mapping")
	}
	cfg := Defaults()
	cfg.Services[0].Strategy = "flow-quic-alt"
	if cfg.Validate() == nil {
		t.Fatal("UDP strategy on TCP")
	}
	cfg.Services[0].Strategy = ""
	cfg.Services[0].QUIC = "--new"
	if cfg.Validate() == nil {
		t.Fatal("raw command accepted")
	}
}

// Expand the fixed winws2 templates and check the effective match conditions,
// including profiles shared by both transports and the helper processes.
func TestEffectiveProfiles(t *testing.T) {
	cfg := Defaults()
	cfg.Voice = false // Voice profiles have their own process and payload checks in TestVoiceScopes.
	cfg.Managed = false
	cfg.Services = cfg.Services[:2]
	cfg.Services[0].Strategy = "flow-youtube-general"
	cfg.Services[0].QUIC = "flow-quic-alt"
	cfg.Services[1].Strategy = "direct"
	cfg.Services[1].QUIC = "direct"
	args := arguments(cfg, nil)
	templates := map[string][]string{}
	var current []string
	var name string
	probes := 0
	apps := 0
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "--template="):
			name = strings.TrimPrefix(a, "--template=")
			current = nil
		case strings.HasPrefix(a, "--import="):
			v, ok := templates[strings.TrimPrefix(a, "--import=")]
			if !ok {
				t.Fatal("undefined template", a)
			}
			current = append(current, v...)
		case a != "--new":
			current = append(current, a)
		case name != "":
			templates[name] = current
			current = nil
			name = ""
		default:
			row := strings.Join(current, " ")
			tcp := slices.Contains(current, "--filter-tcp=443")
			if tcp == slices.Contains(current, "--filter-udp=443") || tcp != slices.Contains(current, "--payload=tls_client_hello") || tcp == slices.Contains(current, "--payload=quic_initial") || !strings.Contains(row, "--lua-desync=") {
				t.Fatal("bad transport or payload", row)
			}
			if slices.Contains(current, "--filter-applist=own") {
				apps++
				if !slices.Contains(current, "--filter-applist-neg") || !strings.Contains(row, "--hostlist-domains=^www.youtube.com,") || strings.Contains(row, "discord") {
					t.Fatal("scope", row)
				}
				if !tcp && !strings.Contains(row, "--lua-desync=fake:blob=quic_google2:repeats=4 --lua-desync=fake:blob=quic_google3:repeats=1 --lua-desync=send:repeats=1:dir=out") {
					t.Fatal("QUIC sequence", row)
				}
			} else {
				probes++
				if !strings.Contains(row, "--filter-applist=p") || strings.Contains(row, "--filter-applist=p0") || strings.Contains(row, "--filter-applist-neg") {
					t.Fatal("probe scope", row)
				}
			}
			current = nil
		}
	}
	if apps != 2 || probes != 70 || !strings.Contains(strings.Join(args, " "), "--applist=own:neeo-vpn.exe,neeo-probe-0.exe,") {
		t.Fatal("wrong number or scope of profiles", apps, probes)
	}
}

func TestLegacyDirectStaysUnprocessed(t *testing.T) {
	dir := t.TempDir()
	data := `{"Config":{"services":[{"id":"youtube","enabled":true,"name":"YouTube","strategy":"direct","resources":[{"host":"youtube.com","test":true}]}]},"Networks":{}}`
	if err := os.WriteFile(filepath.Join(dir, "antidpi.json"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	c := newTest(t, &fakePlatform{}, dir)
	if got := c.Snapshot().Config.Services[0].QUIC; got != "direct" {
		t.Fatal("lost direct setting", got)
	}
}
