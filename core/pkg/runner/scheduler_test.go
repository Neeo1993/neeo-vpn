package runner

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestSchedulerTimingAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s scheduler
		defer s.close()
		var ticks atomic.Int32
		run := func(context.Context) { ticks.Add(1) }
		expect := func(n int32) {
			t.Helper()
			synctest.Wait()
			if got := ticks.Load(); got != n {
				t.Fatalf("calls = %d, want %d", got, n)
			}
		}
		s.updates.set(time.Hour, 3*time.Second, run)
		time.Sleep(2 * time.Second)
		expect(0)
		s.updates.set(time.Hour, 3*time.Second, run)
		time.Sleep(time.Second)
		expect(1)
		time.Sleep(time.Hour)
		expect(2)
		s.updates.set(2*time.Hour, -1, run)
		time.Sleep(time.Hour)
		expect(2)
		time.Sleep(time.Hour)
		expect(3)
		s.updates.set(0, 0, run)
		s.cleanup.set(time.Hour, 0, run)
		expect(4)
		s.close()
		time.Sleep(24 * time.Hour)
		expect(4)
	})
}

func TestScheduleChangesAfterClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := &Manager{}
		m.cfg = defaultConfig()
		m.cfg.LogRetentionDays = 0
		m.syncSchedulersLocked()
		m.cfg.Theme = "dark"
		m.syncSchedulersLocked()
		if m.jobs.updates.period != 24*time.Hour {
			t.Fatal("unexpected update interval")
		}
		m.Close()
		m.Close()
		m.cfg.UpdateCheckInterval = "weekly"
		m.syncSchedulersLocked()
		for _, j := range []*periodicJob{&m.jobs.profiles, &m.jobs.subscriptions, &m.jobs.geo, &m.jobs.updates, &m.jobs.cleanup} {
			if j.cancel != nil {
				t.Fatal("job active after close")
			}
		}
	})
}
