package engine

import "strings"

// Only network failures of the proxy path count. Do not retry credential,
// certificate, routing policy or target-specific application failures.
func (b *LogBus) signalFailureLocked(detail string) {
	if b.failures == nil {
		return
	}
	msg := strings.ToLower(detail)
	for _, s := range []string{"certificate", "authentication", "unauthorized", "handshake failure", "invalid", "rejected", "context canceled"} {
		if strings.Contains(msg, s) {
			return
		}
	}
	for _, s := range []string{"network is unreachable", "no route to host", "connection timed out", "i/o timeout", "connection refused", "network is down", "wsarecv: an existing connection"} {
		if strings.Contains(msg, s) {
			select {
			case b.failures <- struct{}{}:
			default:
			}
			return
		}
	}
}

// Subscribe to the running tunnel only. No polling and no external probe.
// Callbacks must not acquire engine or manager locks.
func (o *Orchestrator) WatchNetwork(changed chan<- struct{}, failures chan<- struct{}) (online func() bool, unsubscribe func()) {
	observer, ok := o.backend.(interface {
		WatchNetwork(chan<- struct{}) (func() bool, func())
	})
	if !ok {
		return nil, nil
	}
	online, detach := observer.WatchNetwork(changed)
	if online == nil {
		return nil, nil
	}
	b := o.logBus
	b.mu.Lock()
	b.failures = failures
	b.mu.Unlock()
	return online, func() {
		b.mu.Lock()
		if b.failures == failures {
			b.failures = nil
		}
		b.mu.Unlock()
		detach()
	}
}
