package antidpi

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type watchPlatform struct {
	*fakePlatform
	key atomic.Value
}

func (p *watchPlatform) network() string { return p.key.Load().(string) }

func TestWindowsWatchInterruptedSweep(t *testing.T) {
	for _, tc := range []struct {
		name   string
		resume bool
	}{
		{"quick", true}, {"background", true}, {"before poll", true},
		{"manual", false}, {"cancel during outage", false}, {"cancel before outage", false},
		{"stop", false}, {"auto disabled", false}, {"other network", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				p := &watchPlatform{fakePlatform: &fakePlatform{block: make(chan struct{})}}
				p.key.Store("home")
				c := open(ctx, dir, p)
				defer c.Stop(true)
				cfg := Defaults()
				cfg.Local = true
				if err := c.Save(1, cfg); err != nil {
					t.Fatal(err)
				}
				if err := c.Start(); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if !c.State().Quick {
					t.Fatal("missing initial sweep")
				}
				switch tc.name {
				case "background":
					time.Sleep(4*time.Minute + 3*time.Second)
					synctest.Wait()
					if !c.State().Background {
						t.Fatal("missing background sweep")
					}
				case "manual":
					if err := c.Test("youtube", false); err != nil {
						t.Fatal(err)
					}
				case "cancel before outage":
					if err := c.Test("", true); err != nil {
						t.Fatal(err)
					}
				}
				synctest.Wait()
				p.key.Store("")
				if tc.name == "before poll" {
					close(p.block)
					synctest.Wait()
					if c.State().Testing != "" {
						t.Fatal("expected network mismatch during publication")
					}
					p.block = make(chan struct{})
				}
				time.Sleep(9 * time.Second)
				synctest.Wait()
				if s := c.State(); s.Testing != "" || s.Background {
					t.Fatal("old test still running", s)
				}
				switch tc.name {
				case "cancel during outage":
					if err := c.Test("", true); err != nil {
						t.Fatal(err)
					}
				case "stop":
					c.Stop(false)
				case "auto disabled":
					cfg.Managed, cfg.Auto = false, false
					if err := c.Save(c.State().Revision, cfg); err != nil {
						t.Fatal(err)
					}
				}
				key := "home"
				if tc.name == "other network" {
					key = "office"
				}
				p.key.Store(key)
				time.Sleep(4 * time.Second)
				synctest.Wait()
				if c.State().Testing != "" {
					t.Fatal("did not wait for stable network")
				}
				time.Sleep(4 * time.Second)
				synctest.Wait()
				state := c.State()
				if (state.Testing != "") != tc.resume || state.Quick != tc.resume || state.Done != 0 {
					t.Fatal("unexpected restart", state)
				}
				c.mu.Lock()
				epoch := c.epoch
				c.mu.Unlock()
				time.Sleep(12 * time.Second)
				synctest.Wait()
				c.mu.Lock()
				defer c.mu.Unlock()
				if c.epoch != epoch || c.net != key {
					t.Fatal("duplicate sweep or wrong network", c.epoch, c.net)
				}
			})
		})
	}
}
