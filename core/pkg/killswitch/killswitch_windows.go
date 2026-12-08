//go:build windows

package killswitch

import "sync"

// windowsWFPController implements OS-level Kill Switch via Windows Filtering Platform (WFP).
// Production implementation registers filters inside a dynamic WFP session
// (FWPM_SESSION_FLAG_DYNAMIC) so Windows automatically tears down all block rules
// if neeo-service crashes or exits unexpectedly.
type windowsWFPController struct {
	mu      sync.Mutex
	enabled bool
	policy  Policy
}

func NewController() Controller {
	return &windowsWFPController{}
}

func (w *windowsWFPController) Enable(policy Policy) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	// TODO(stage-3): Open dynamic WFP engine handle (FwpmEngineOpen0),
	// add sublayer, permit loopback/LAN/DHCP/VPNServerHost/NeeoTUN/ExcludedProcessPaths,
	// and block all remaining outbound traffic.
	w.policy = policy
	w.enabled = true
	return nil
}

func (w *windowsWFPController) Disable() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	// TODO(stage-3): Close dynamic WFP engine handle (FwpmEngineClose0).
	w.enabled = false
	return nil
}

func (w *windowsWFPController) IsEnabled() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.enabled
}
