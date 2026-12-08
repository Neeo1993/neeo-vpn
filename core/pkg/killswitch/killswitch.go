package killswitch

// Policy defines what traffic remains permitted while Kill Switch is engaged.
type Policy struct {
	VPNServerHost        string
	ExcludedProcessPaths []string
}

// Controller manages OS-level leak prevention (WFP on Windows, pf/nftables on macOS/Linux).
type Controller interface {
	Enable(policy Policy) error
	Disable() error
	IsEnabled() bool
}
