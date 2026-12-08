//go:build !windows

package killswitch

import "sync"

type noopController struct {
	mu      sync.Mutex
	enabled bool
}

func NewController() Controller {
	return &noopController{}
}

func (n *noopController) Enable(policy Policy) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.enabled = true
	return nil
}

func (n *noopController) Disable() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.enabled = false
	return nil
}

func (n *noopController) IsEnabled() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.enabled
}
