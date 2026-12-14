package runner

import (
	"context"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
)

// The desired selection lives in UserConfig. Never cache a second copy: a
// subscription refresh may rebind the next connection while the old one runs.
type connectionSelection struct {
	nodeID, nodeName, sourceID string
	mode, profileID            string
	selectionRequired          bool
}

func (cfg UserConfig) desired() connectionSelection {
	return connectionSelection{
		nodeID: cfg.ActiveNodeID, nodeName: cfg.ActiveNodeName, sourceID: cfg.ActiveNodeSourceID,
		mode: cfg.RoutingMode, profileID: cfg.ActiveConfigID, selectionRequired: cfg.NodeSelectionRequired,
	}
}

func (s connectionSelection) store(cfg *UserConfig) {
	cfg.ActiveNodeID, cfg.ActiveNodeName, cfg.ActiveNodeSourceID = s.nodeID, s.nodeName, s.sourceID
	cfg.RoutingMode, cfg.ActiveConfigID, cfg.NodeSelectionRequired = s.mode, s.profileID, s.selectionRequired
}

// Applied state comes directly from the engine, including failed rollbacks.
// Call without Manager.mu. A candidate is never visible as a live connection.
func (c *connectionController) applied() engine.StatusSnapshot { return c.orch.Status() }

// Only the current operation may publish a result after dropping opMu.
// Its target exists solely in memory. All fields are protected by opMu.
type connectionOperation struct {
	id, stopEpoch uint64
	target        connectionSelection
	automatic     bool
	preparing     bool
	cancel        context.CancelFunc
	done          chan struct{}
}

func (c *connectionController) beginConnection(ctx context.Context, cfg UserConfig, automatic bool) (context.Context, *connectionOperation) {
	c.invalidateConnection()
	ctx, cancel := context.WithCancel(ctx)
	op := &connectionOperation{
		id: c.operationID, stopEpoch: c.stopEpoch,
		target: cfg.desired(), automatic: automatic,
		cancel: cancel, done: make(chan struct{}),
	}
	c.pending = op
	return ctx, op
}

func (c *connectionController) invalidateConnection() {
	c.operationID++
	if c.pending != nil {
		c.finishConnection(c.pending)
	}
}

func (c *connectionController) finishConnection(op *connectionOperation) {
	if c.pending == op {
		c.pending = nil
		op.cancel()
		close(op.done)
	}
}

func (c *connectionController) checkConnection(ctx context.Context, op *connectionOperation) error {
	if c.pending != op || c.operationID != op.id || c.stopEpoch != op.stopEpoch {
		return context.Canceled
	}
	return ctx.Err()
}

// Background results may finish downloading during a switch. Publish only
// after it finishes and revalidate the original snapshot under opMu. Never
// wait during initial node discovery: Start can be a waiter on that very job.
// On success the caller owns opMu.
func (m *Manager) lockPublication(ctx context.Context, background bool) error {
	for {
		m.opMu.Lock()
		if err := ctx.Err(); err != nil {
			m.opMu.Unlock()
			return err
		}
		op := m.pending
		if !background || op == nil || !op.preparing {
			return nil
		}
		m.opMu.Unlock()
		select {
		case <-op.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
