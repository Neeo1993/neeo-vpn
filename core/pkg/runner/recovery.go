package runner

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
)

// One observer per applied tunnel. Activation, disabling recovery, Close and
// Stop invalidate it under opMu, including already-fired timers.
type recoverySession struct {
	done              chan struct{}
	changed, failures chan struct{}
	online            func() bool
	detach            func()
}

var recoveryDelays = [...]time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second, 20 * time.Second, 60 * time.Second}

func (m *Manager) stopRecoveryLocked() {
	if s := m.recovery; s != nil {
		m.recovery = nil
		close(s.done)
		s.detach()
	}
}

func (m *Manager) watchRecoveryLocked(attempt int, retry bool) {
	m.mu.Lock()
	enabled := m.cfg.AutoRecover && !m.jobs.closed
	m.mu.Unlock()
	if !enabled || m.appliedInput.ActiveNode == nil || m.applied().State != engine.StateConnected {
		return
	}
	s := &recoverySession{done: make(chan struct{}), changed: make(chan struct{}, 1), failures: make(chan struct{}, 3)}
	s.online, s.detach = m.orch.WatchNetwork(s.changed, s.failures)
	if s.online == nil {
		return
	}
	m.recovery = s
	go m.observeRecovery(s, attempt, retry)
}

// No periodic health check. Debounce a handoff, or require three transport
// failures within 15s followed by a quiet receive counter before restarting.
func (m *Manager) observeRecovery(s *recoverySession, attempt int, retry bool) {
	// DNS debounce and transport backoff are independent. In particular the
	// initial DNS check must not consume a partial burst of transport errors.
	var networkTick, failureTick <-chan time.Time
	var first, second time.Time
	var down int64
	lastFailure := time.Now()
	resetBudget := func() {
		if attempt > 0 && time.Since(lastFailure) >= 2*time.Minute {
			attempt = 0
		}
	}
	armNetwork := func() {
		if attempt < len(recoveryDelays) {
			networkTick = time.After(recoveryDelays[attempt])
		} else {
			// Retain a handoff during the cooldown without probing any server.
			networkTick = time.After(time.Until(lastFailure.Add(2 * time.Minute)))
		}
	}
	if attempt == 0 {
		armNetwork()
	}
	if retry && attempt < len(recoveryDelays) {
		failureTick = time.After(recoveryDelays[attempt])
	}
	tryRecovery := func(failed bool) bool {
		if !m.lockRecovery(s) {
			return true
		}
		defer m.opMu.Unlock()
		// Traffic may have resumed while a manual operation was preparing.
		if failed && !retry {
			_, now, _ := m.orch.Traffic()
			if now > down {
				attempt = 0
				return false
			}
		}
		return m.recoverSessionLocked(s, attempt, failed)
	}
	for {
		select {
		case <-s.done:
			return
		case <-s.changed:
			resetBudget()
			if !s.online() {
				networkTick, failureTick = nil, nil
				first, second = time.Time{}, time.Time{}
				continue
			}
			armNetwork()
			if retry && failureTick == nil && attempt < len(recoveryDelays) {
				failureTick = time.After(recoveryDelays[attempt])
			}
		case <-s.failures:
			resetBudget()
			lastFailure = time.Now()
			if !s.online() || failureTick != nil || attempt >= len(recoveryDelays) {
				continue
			}
			_, received, _ := m.orch.Traffic()
			if received > down {
				first, second = time.Time{}, time.Time{}
			}
			down = received
			// The last two errors and this one form a sliding 15s window.
			if !first.IsZero() && lastFailure.Sub(first) <= 15*time.Second {
				failureTick = time.After(recoveryDelays[attempt])
			}
			first, second = second, lastFailure
		case <-networkTick:
			networkTick = nil
			resetBudget()
			if attempt >= len(recoveryDelays) {
				armNetwork()
				continue
			}
			if tryRecovery(false) {
				return
			}
		case <-failureTick:
			failureTick = nil
			first, second = time.Time{}, time.Time{}
			if tryRecovery(true) {
				return
			}
			retry = false
		}
	}
}

// A failed manual preparation leaves this observer alive. Wait without
// opMu and return with the lock held only if we still own the session.
func (m *Manager) lockRecovery(s *recoverySession) bool {
	for {
		m.opMu.Lock()
		if m.recovery != s {
			m.opMu.Unlock()
			return false
		}
		if m.pending == nil {
			return true
		}
		done := m.pending.done
		m.opMu.Unlock()
		select {
		case <-done:
		case <-s.done:
			return false
		}
	}
}

// Recompile only the previously applied input. A subscription may already
// point at a different server for the next manual start. Never publish that
// selection, reload a remote profile or write settings during recovery.
func (m *Manager) recoverSessionLocked(s *recoverySession, attempt int, failed bool) bool {
	if !s.online() || attempt >= len(recoveryDelays) {
		return false
	}
	st := m.applied()
	in := m.appliedInput
	if m.liveNode(st) == nil {
		return false
	}
	m.mu.Lock()
	hooks := m.androidHooks
	m.mu.Unlock()
	if in.AndroidMode && hooks != nil && hooks.GetSystemDNS != nil {
		dns := hooks.GetSystemDNS()
		if addr, err := netip.ParseAddr(dns); err == nil && addr.Is4() && !addr.IsLoopback() && !addr.IsUnspecified() && !netip.MustParsePrefix("172.19.0.0/24").Contains(addr) && dns != in.SystemDNSServer {
			in.SystemDNSServer = dns
			failed = true
		}
	}
	if !failed {
		return false
	}
	m.stopRecoveryLocked()
	m.orch.Logs().Ingest("INFO", "service", "Восстановление соединения с текущим сервером")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := m.startPlan(ctx, in, st.KillSwitchActive, m.activePlanHash, nil)
	retry := false
	if err != nil {
		var temporary net.Error
		retry = errors.As(err, &temporary) && temporary.Timeout()
		m.orch.Logs().Ingest("WARN", "service", "Не удалось восстановить подключение. "+engine.RedactSecrets(err.Error()))
		if st.State != engine.StateConnected && hooks != nil && hooks.AfterStop != nil {
			hooks.AfterStop()
		}
	}
	m.watchRecoveryLocked(attempt+1, retry)
	m.notifyStatus()
	return true
}
