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
	if !slices.Contains(args, "--hostlist-domains=^www.youtube.com,^i.ytimg.com,googlevideo.com") ||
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
		if got := winner([]Score{{a, 2, 2, 100}, {b, tc.ok, 2, tc.ms}}, a); got != tc.want {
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
func (p *fakePlatform) probe(ctx context.Context, i int, _ string) (time.Duration, bool) {
	if p.block != nil {
		select {
		case <-ctx.Done():
			return 0, false
		case <-p.block:
		}
	}
	return time.Millisecond * 20, i == 4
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
