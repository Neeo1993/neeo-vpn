package antidpi

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type stalledSweep struct {
	fakePlatform
	stalled atomic.Bool
}

func (p *stalledSweep) probe(ctx context.Context, i int, _ string, _ bool) Probe {
	switch i {
	case 1:
		return Probe{OK: true, MS: 100}
	case 2:
		if !p.stalled.Swap(true) {
			<-ctx.Done()
			return Probe{Failure: "cancelled"}
		}
		return Probe{OK: true, MS: 90}
	case 3:
		return Probe{OK: true, MS: 40}
	}
	return Probe{Failure: "timeout"}
}

func TestBackgroundAfterBudget(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c := open(ctx, dir, &stalledSweep{})
		defer c.Stop(true)
		cfg := Defaults()
		cfg.Local, cfg.Managed = true, false
		cfg.Services = cfg.Services[2:]
		cfg.Services[0].QUIC = "direct"
		if c.Save(1, cfg) != nil || c.Start() != nil {
			t.Fatal(c.State())
		}
		time.Sleep(4*time.Minute + time.Second)
		synctest.Wait()
		d := c.Snapshot()
		if !d.Background || d.Testing != "" || len(d.Results["telegram"].Scores) != 3 {
			t.Fatalf("background not resumed after interrupted group: %+v", d.State)
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if r := c.Snapshot().Results["telegram"]; r.Choice != Strategies()[1] || len(r.Scores) != 4 {
			t.Fatal("small improvement should not switch", r)
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if r := c.Snapshot().Results["telegram"]; r.Choice != Strategies()[3] || r.Previous != Strategies()[1] {
			t.Fatal("confirmed faster strategy not applied", r)
		}
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		if d := c.Snapshot(); d.Background || len(d.Results["telegram"].Scores) != len(Strategies()) || len(d.Results) != 1 {
			t.Fatal("missing measurements or pin lost", d.State)
		}
	})
}

func TestActiveDiagnosticSummary(t *testing.T) {
	tcp := Check{Target: 1, Transport: "tcp", Selected: true, OK: true}
	h3 := Check{Target: 1, Transport: "quic", Selected: true, Stage: "quic", Failure: "timeout"}
	control := Check{Target: 1, Transport: "tcp", Failure: "timeout"}
	r := Report{Checks: []Check{tcp, h3, control}}
	r.summarize(false)
	if r.Outcome != "completed" || r.Active.OK != 1 || r.Active.Failed != 0 || r.Active.Unconfirmed != 1 || !r.Checks[1].Unconfirmed || r.Controls.Failed != 1 {
		t.Fatal(r)
	}
	for _, bad := range []Check{
		{Target: 1, Transport: "tcp", Selected: true, Avatar: true, Failure: "content"},
		{Target: 1, Transport: "quic", Selected: true, Stage: "quic", Failure: "certificate"},
		{Target: 1, Transport: "quic", Selected: true, Stage: "http", Failure: "timeout"},
		{Target: 2, Transport: "quic", Selected: true, Stage: "quic", Failure: "timeout"},
	} {
		r = Report{Checks: []Check{tcp, bad}}
		r.summarize(false)
		if r.Outcome != "partial" || r.Active.Failed != 1 {
			t.Fatal(r)
		}
	}
	control.OK = true
	control.Failure = ""
	tcp.OK = false
	r = Report{Checks: []Check{tcp, h3, control}}
	r.summarize(false)
	if r.Outcome != "failed" || r.Controls.OK != 1 || r.Active.Failed != 2 {
		t.Fatal(r)
	}
	r.summarize(true)
	if r.Outcome != "sampled" {
		t.Fatal(r)
	}
}

func TestAvatarMigrationAndChecks(t *testing.T) {
	dir := t.TempDir()
	cfg := Defaults()
	cfg.Local, cfg.Managed, cfg.Auto = true, false, false
	cfg.Services = cfg.Services[1:2]
	c := newTest(t, &fakePlatform{}, dir)
	if c.Save(1, cfg) != nil {
		t.Fatal(c.State())
	}
	old := Result{Choice: Strategies()[4], Scores: []Score{{Strategy: Strategies()[4], Total: 6, OK: 4}}}
	if err := c.persist(stored{cfg, map[string]map[string]Result{"mock": {"discord": old}}}); err != nil {
		t.Fatal(err)
	}
	c.Stop(true)
	c = newTest(t, &fakePlatform{}, dir)
	if r := c.Snapshot().Results["discord"]; r.Choice != old.Choice || len(r.Scores) != 0 {
		t.Fatal("legacy root checks must not influence the new CDN check", r)
	}
	if err := c.StartTest("discord"); err != nil {
		t.Fatal(err)
	}
	d := waitTest(t, c)
	report := c.Report()
	c.CheckLocal(t.Context(), &report)
	var assets int
	for _, v := range report.Checks {
		if v.Avatar {
			assets++
			if !v.Selected || !v.OK || v.Target != 1 || v.Variant != 4 || v.Transport != "tcp" {
				t.Fatal(v)
			}
		}
	}
	if assets != 1 || report.Active.OK != 2 {
		t.Fatal(report.Checks)
	}
	c.Stop(true)
	c = newTest(t, &fakePlatform{}, dir)
	if r := c.Snapshot().Results["discord"]; !r.AvatarProbe || len(r.Scores) != len(Strategies()) {
		t.Fatal("new CDN measurements did not persist")
	}
	cfg = d.Config
	cfg.Services[0].Resources[2].Test = false
	if c.Save(1, cfg) != nil || c.Start() != nil {
		t.Fatal(c.State())
	}
	report = c.Report()
	c.CheckLocal(t.Context(), &report)
	for _, v := range report.Checks {
		if v.Avatar {
			t.Fatal("disabled CDN tested")
		}
	}
}
