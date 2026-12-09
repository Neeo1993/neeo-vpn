//go:build windows

package killswitch

import (
	"errors"
	"sync"
)

// windowsWFPController implements OS-level Kill Switch via Windows Filtering Platform (WFP).
// Until WFP filters are implemented and verified, Enable returns an explicit error instead
// of reporting false protection (H05).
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
	w.enabled = false
	return errors.New("Windows Kill Switch (WFP) отключён: сетевые фильтры не реализованы")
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
