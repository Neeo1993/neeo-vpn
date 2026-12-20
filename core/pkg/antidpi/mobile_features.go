package antidpi

import "slices"

// Per core process, not per network. The catalog order must be identical
// for the UI, the probe index and the live selector.
type DeviceFeatures struct {
	TCPFake  bool `json:"tcp_fake"`
	DropSACK bool `json:"drop_sack"`
}

var optionalBye = []byePreset{
	{ID: "bye-fake-2", Method: "fake", Position: "11", TTL: 2},
	{ID: "bye-fake-5", Method: "fake", Position: "11", TTL: 5},
	{ID: "bye-fake-8", Method: "fake", Position: "11", TTL: 8},
	{ID: "bye-sack-split", Method: "split", Position: "1+s", DropSACK: true},
	{ID: "bye-fake-sack-2", Method: "fake", Position: "11", TTL: 2, DropSACK: true},
	{ID: "bye-fake-sack-5", Method: "fake", Position: "11", TTL: 5, DropSACK: true},
}

func (p *mobilePlatform) configure(features DeviceFeatures) {
	p.features = features
	p.tcp = slices.Clone(mobileStrategies)
	p.presets = slices.Clone(byePresets)
	for _, v := range optionalBye {
		if (v.Method == "fake" && !features.TCPFake) || (v.DropSACK && !features.DropSACK) {
			continue
		}
		p.tcp = append(p.tcp, v.ID)
		p.presets = append(p.presets, v)
	}
}

func optionalMode(id string) (byePreset, bool) {
	for _, v := range optionalBye {
		if id == v.ID {
			return v, true
		}
	}
	return byePreset{}, false
}

// Keep configuration portable if an OS update changes available socket
// options. An unavailable pin stays stored, but is never executed.
func (c *Controller) available(id string) bool {
	_, extra := optionalMode(id)
	return !extra || c.mobile && slices.Contains(c.catalog(false), id)
}
