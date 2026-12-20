package antidpi

import (
	"slices"
	"strings"
	"time"
)

// This journal is separate from route logs. Never keep addresses, labels,
// free-form error messages, network IDs, subscription IDs or packet bytes.
const maxEvents = 256

type LogEvent struct {
	At        int64  `json:"at_ms"`
	Event     string `json:"event"`
	Service   string `json:"service,omitempty"`
	Transport string `json:"transport,omitempty"`
	Strategy  string `json:"strategy,omitempty"`
	OK        int    `json:"ok,omitempty"`
	Total     int    `json:"total,omitempty"`
}

type ServiceLog struct {
	Target    int    `json:"target"`
	Service   string `json:"service"`
	Transport string `json:"transport"`
	Enabled   bool   `json:"enabled"`
	Selected  string `json:"selected"`
	Pinned    bool   `json:"pinned"`
	Measured  int64  `json:"measured_ms,omitempty"`
}

type NativeTelegram struct {
	// These are Android app-owner observations, not proof of MTProto or login.
	UnknownOwner    int `json:"unknown_owner"`
	Responses       int `json:"received_data"`
	UnclassifiedTCP int `json:"non_tls_tcp"`
	Established     int `json:"tcp_connected"`
	Failed          int `json:"tcp_failed"`
}

type LogReport struct {
	Schema       int             `json:"schema"`
	Version      string          `json:"version"`
	Platform     string          `json:"platform"`
	Mode         string          `json:"mode"`
	Running      bool            `json:"antidpi_running"`
	NetworkKnown bool            `json:"network_known"`
	Managed      bool            `json:"managed"`
	Auto         bool            `json:"automatic"`
	Voice        bool            `json:"voice"`
	Assist       bool            `json:"assist"`
	Testing      bool            `json:"testing"`
	Done         int             `json:"done"`
	Total        int             `json:"total"`
	Error        string          `json:"error,omitempty"`
	Driver       string          `json:"driver,omitempty"`
	Device       *DeviceFeatures `json:"device,omitempty"`
	Telegram     *NativeTelegram `json:"telegram_android,omitempty"`
	TCP          []string        `json:"tcp_variants"`
	QUIC         []string        `json:"quic_variants"`
	Services     []ServiceLog    `json:"services"`
	Events       []LogEvent      `json:"events"`
	Matrix       []Measurement   `json:"matrix,omitempty"`
}

func safeService(id string) string {
	switch strings.TrimPrefix(id, "quic:") {
	case "youtube":
		return "youtube"
	case "discord":
		return "discord"
	case "telegram":
		return "telegram_web"
	default:
		return "custom"
	}
}

func (c *Controller) event(kind, id, mode string, ok, total int) {
	// Called with Controller.mu held.
	e := LogEvent{At: time.Now().UnixMilli(), Event: kind, OK: ok, Total: total}
	if id != "" {
		e.Service = safeService(id)
		e.Transport = transportName(isQUIC(id))
		if slices.Contains(c.catalog(isQUIC(id)), mode) {
			e.Strategy = mode
		}
	}
	if len(c.events) == maxEvents {
		c.events = c.events[1:]
	}
	c.events = append(c.events, e)
}

func (c *Controller) PruneLog(cutoff time.Time) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = slices.DeleteFunc(c.events, func(e LogEvent) bool { return e.At < cutoff.UnixMilli() })
}

func (c *Controller) ClearLog() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = nil
	c.telegram = NativeTelegram{}
}

type TelegramObservation uint8

const (
	TelegramUnknownOwner TelegramObservation = iota
	TelegramConnected
	TelegramFailed
	TelegramReceived
)

// Only count outcomes. No address, package name or payload enters the log.
func (c *Controller) ObserveTelegram(observation TelegramObservation) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.mobile || !c.state.Running {
		return
	}
	switch observation {
	case TelegramUnknownOwner:
		c.telegram.UnknownOwner++
	case TelegramConnected:
		c.telegram.UnclassifiedTCP++
		c.telegram.Established++
	case TelegramFailed:
		c.telegram.UnclassifiedTCP++
		c.telegram.Failed++
	case TelegramReceived:
		c.telegram.Responses++
	}
}

func (c *Controller) LogReport(version string, days int) LogReport {
	c.mu.Lock()
	s := c.snapshotLocked()
	networkKnown := c.net != ""
	events := slices.Clone(c.events)
	native := c.telegram
	c.mu.Unlock()
	if days > 0 {
		cutoff := time.Now().AddDate(0, 0, -days).UnixMilli()
		events = slices.DeleteFunc(events, func(e LogEvent) bool { return e.At < cutoff })
	}
	out := LogReport{Schema: 1, Version: version, Platform: "windows", Mode: "vpn", Running: s.Running, NetworkKnown: networkKnown, Managed: s.Config.Managed, Auto: s.Config.Auto, Voice: s.Config.Voice, Assist: s.Config.Assist, Testing: s.Testing != "" || s.Background, Done: s.Done, Total: s.Total, Device: s.Device, TCP: s.Strategies, QUIC: s.QUICStrategies, Events: events}
	if s.Local {
		out.Mode = "antidpi"
	}
	if s.Mobile {
		out.Platform = "android"
		out.Telegram = &native
	}
	switch s.Error {
	case "write", "driver", "rollback", "corrupt", "network":
		out.Error = s.Error
	}
	switch s.DriverUpdate {
	case "repair", "reboot":
		out.Driver = s.DriverUpdate
	}
	profiles := s.Config.profiles()
	for i, origin := range profiles {
		for _, q := range []bool{false, true} {
			svc := transportService(origin, q)
			modes := s.Strategies
			if q {
				modes = s.QUICStrategies
			}
			r := s.Results[svc.ID]
			v := ServiceLog{Target: i + 1, Service: safeService(svc.ID), Transport: transportName(q), Enabled: svc.Enabled}
			switch {
			case slices.Contains(modes, svc.Strategy):
				v.Selected = svc.Strategy
				v.Pinned = true
			case slices.Contains(modes, r.Choice):
				v.Selected = r.Choice
			default:
				v.Selected = c.initial(svc.ID)
			}
			if !r.At.IsZero() {
				v.Measured = r.At.UnixMilli()
			}
			out.Services = append(out.Services, v)
		}
	}
	var r Report
	r.measurements(profiles, s.Results, c.catalog)
	out.Matrix = r.Matrix
	return out
}
