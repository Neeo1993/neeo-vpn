package runner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// All schedule changes (including shutdown) run under Manager.mu.
// A zero period disables a job. A negative initial delay means ticker only.
type periodicJob struct {
	period time.Duration
	cancel context.CancelFunc
}

func (j *periodicJob) set(period, initial time.Duration, run func(context.Context)) {
	if period == j.period {
		return
	}
	j.stop()
	if period <= 0 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	j.period, j.cancel = period, cancel
	go func() {
		if initial >= 0 {
			if initial > 0 {
				timer := time.NewTimer(initial)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			if ctx.Err() != nil {
				return
			}
			run(ctx)
		}
		ticker := time.NewTicker(period)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if ctx.Err() != nil {
					return
				}
				run(ctx)
			}
		}
	}()
}

func (j *periodicJob) stop() {
	if j.cancel != nil {
		j.cancel()
	}
	*j = periodicJob{}
}

type scheduler struct {
	profiles, subscriptions, geo, updates, cleanup periodicJob
	retention                                      int
	closed                                         bool
}

func (s *scheduler) close() {
	s.closed = true
	s.profiles.stop()
	s.subscriptions.stop()
	s.geo.stop()
	s.updates.stop()
	s.cleanup.stop()
}

// Close stops all background auto-refresh schedulers cleanly.
func (m *Manager) Close() {
	if m.lifeCancel != nil {
		m.lifeCancel()
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if d := m.dpi.State(); d.Mobile && d.Running {
		_, _ = m.stopLocked()
	}
	m.dpi.Stop(true)
	m.stopRecoveryLocked()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.jobs.close()
}

// Both timers default to 24 h. Avoid downloading two snapshots that race
// to publish the same profile. This lock never blocks a user operation.
func (m *Manager) scheduledRoutes(ctx context.Context, op routeEdit) error {
	m.backgroundRoutes.Lock()
	defer m.backgroundRoutes.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	op.background = true
	_, err := m.changeRoutes(ctx, op)
	return err
}

func (m *Manager) syncSchedulersLocked() {
	s := &m.jobs
	if s.closed {
		return
	}
	refresh := func(job *periodicJob, hours int, name, failure string, run func(context.Context) error) {
		h := clampInt(hours, 0, maxRefreshHours)
		job.set(time.Duration(h)*time.Hour, -1, func(ctx context.Context) {
			m.orch.Logs().Ingest("INFO", "updater", fmt.Sprintf("periodic %s refresh triggered (every %dh)", name, h))
			if err := run(ctx); err != nil {
				m.orch.Logs().Ingest("WARN", "updater", failure+err.Error())
			}
		})
	}
	refresh(&s.profiles, m.cfg.ConfRefreshHours, "config", "periodic config refresh failed: ", func(ctx context.Context) error { return m.scheduledRoutes(ctx, routeEdit{refresh: true}) })
	refresh(&s.subscriptions, m.cfg.SubRefreshHours, "subscription", "periodic subscription refresh failed: ", func(ctx context.Context) error {
		nodes, _, err := m.refreshSubscription(ctx, "", true)
		if err == nil {
			m.orch.Logs().Ingest("INFO", "updater", fmt.Sprintf("subscriptions refreshed: %d nodes", len(nodes)))
		}
		return err
	})
	refresh(&s.geo, m.cfg.GeoRefreshHours, "GeoLite2", "periodic GeoLite2 refresh: ", func(ctx context.Context) error { return m.scheduledRoutes(ctx, routeEdit{geo: true}) })
	var period time.Duration
	if m.cfg.AutoCheckUpdates {
		period = updateIntervalDuration(m.cfg.UpdateCheckInterval)
	}
	s.updates.set(period, 3*time.Second, func(ctx context.Context) { m.CheckForUpdates(ctx) })
	if days := m.cfg.LogRetentionDays; days != s.retention {
		s.cleanup.stop()
		s.retention = days
		if days > 0 {
			dpi := m.dpi
			s.cleanup.set(time.Hour, 0, func(context.Context) {
				dpi.PruneLog(time.Now().AddDate(0, 0, -days))
				m.pruneOldLogs(days)
			})
		}
	}
}

func (m *Manager) pruneOldLogs(days int) {
	if days <= 0 {
		return
	}
	cutoff := time.Now().AddDate(0, 0, -days)
	if removed := m.orch.Logs().PruneOlderThan(cutoff); removed > 0 {
		m.orch.Logs().Ingest("INFO", "service", fmt.Sprintf("auto-cleaned %d log entries older than %d days", removed, days))
	}
	logsDir := filepath.Join(m.dataDir, "logs")
	entries, err := os.ReadDir(logsDir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		info, err := ent.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(logsDir, ent.Name()))
		}
	}
}
