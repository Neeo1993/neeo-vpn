package antidpi

import (
	"net/netip"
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
	*WebStatus
	TCPUnavailable bool   `json:"tcp_unavailable,omitempty"`
	Target         int    `json:"target"`
	Service        string `json:"service"`
	Transport      string `json:"transport"`
	Enabled        bool   `json:"enabled"`
	Selected       string `json:"selected"`
	Pinned         bool   `json:"pinned"`
	Measured       int64  `json:"measured_ms,omitempty"`
}

type TelegramSession struct {
	End   string         `json:"end"`
	Stats NativeTelegram `json:"stats"`
}

type TelegramFamily struct {
	Matched      int `json:"matched"`
	Outside      int `json:"outside_ranges"`
	Port         int `json:"other_port"`
	Web          int `json:"tls_http"`
	UDP          int `json:"udp"`
	OtherOwner   int `json:"other_owner"`
	Established  int `json:"tcp_connected"`
	Failed       int `json:"tcp_failed"`
	Responses    int `json:"received_data"`
	UnknownOwner int `json:"unknown_owner"`
	Timeout      int `json:"timeout"`
	Reset        int `json:"reset"`
	Refused      int `json:"refused"`
	Unreachable  int `json:"unreachable"`
	Cancelled    int `json:"cancelled"`
	Denied       int `json:"denied"`
	Other        int `json:"other"`
}

type NativeTelegram struct {
	Last    int64          `json:"last_ms,omitempty"`
	Limited bool           `json:"sample_limited,omitempty"`
	Enabled bool           `json:"enabled"`
	IPv4    TelegramFamily `json:"ipv4"`
	IPv6    TelegramFamily `json:"ipv6"`
	// These are Android app-owner observations, not proof of MTProto or login.
	UnknownOwner    int `json:"unknown_owner"`
	Responses       int `json:"received_data"`
	UnclassifiedTCP int `json:"non_tls_tcp"`
	Established     int `json:"tcp_connected"`
	Failed          int `json:"tcp_failed"`
}

type LogReport struct {
	Route           *RouteReport      `json:"telegram_route,omitempty"`
	TelegramHistory []TelegramSession `json:"telegram_history,omitempty"`
	Schema          int               `json:"schema"`
	Version         string            `json:"version"`
	Platform        string            `json:"platform"`
	Mode            string            `json:"mode"`
	Running         bool              `json:"antidpi_running"`
	NetworkKnown    bool              `json:"network_known"`
	Managed         bool              `json:"managed"`
	Auto            bool              `json:"automatic"`
	Voice           bool              `json:"voice"`
	Assist          bool              `json:"assist"`
	Testing         bool              `json:"testing"`
	Done            int               `json:"done"`
	Total           int               `json:"total"`
	Error           string            `json:"error,omitempty"`
	Driver          string            `json:"driver,omitempty"`
	Device          *DeviceFeatures   `json:"device,omitempty"`
	Telegram        *NativeTelegram   `json:"telegram_android,omitempty"`
	TCP             []string          `json:"tcp_variants"`
	QUIC            []string          `json:"quic_variants"`
	Services        []ServiceLog      `json:"services"`
	Events          []LogEvent        `json:"events"`
	Matrix          []Measurement     `json:"matrix,omitempty"`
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
	if c.state.Route != nil && c.state.Route.At < cutoff.UnixMilli() {
		c.endRouteLocked("expired")
		c.state.Route = nil
	}
	before := len(c.telegramHistory)
	c.telegramHistory = pruneTelegram(c.telegramHistory, cutoff.UnixMilli())
	if before != len(c.telegramHistory) {
		c.state.TelegramVersion++
	}
	if c.telegram.Last > 0 && c.telegram.Last < cutoff.UnixMilli() {
		c.resetTelegram()
	}
}

func (c *Controller) ClearLog() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.endRouteLocked("cancelled")
	c.state.Route = nil
	c.events = nil
	c.telegramHistory = nil
	c.resetTelegram()
}

type TelegramObservation uint8

const (
	TelegramUnknownOwner TelegramObservation = iota
	TelegramConnected
	TelegramFailed
	TelegramReceived
	TelegramMatched
	TelegramOutside
	TelegramPort
	TelegramWeb
	TelegramUDP
	TelegramOtherOwner
)

type TelegramObserver func(TelegramObservation, error)

// Obtain a session-bound callback before dialing. Only the address family
// survives in the callback. Late completions cannot pollute a new network.
func (c *Controller) TelegramObserver(ip netip.Addr) TelegramObserver {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.telegramObserverLocked(ip)
}

func (c *Controller) telegramObserverLocked(ip netip.Addr) TelegramObserver {
	ipv4 := ip.Unmap().Is4()
	epoch := c.telegramEpoch
	return func(observation TelegramObservation, err error) {
		reason := dialFailure(err)
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.mobile || !c.state.Running || epoch != c.telegramEpoch {
			return
		}
		n := &c.telegram
		family := &n.IPv6
		if ipv4 {
			family = &n.IPv4
		}
		switch observation {
		case TelegramMatched:
			family.Matched++
		case TelegramOutside:
			family.Outside++
		case TelegramPort:
			family.Port++
		case TelegramWeb:
			family.Web++
		case TelegramUDP:
			family.UDP++
		case TelegramOtherOwner:
			family.OtherOwner++
		case TelegramUnknownOwner:
			n.UnknownOwner++
			family.UnknownOwner++
		case TelegramConnected:
			n.UnclassifiedTCP++
			n.Established++
			family.Established++
		case TelegramFailed:
			n.UnclassifiedTCP++
			n.Failed++
			family.Failed++
			switch reason {
			case "timeout":
				family.Timeout++
			case "reset":
				family.Reset++
			case "refused":
				family.Refused++
			case "unreachable":
				family.Unreachable++
			case "cancelled":
				family.Cancelled++
			case "denied":
				family.Denied++
			default:
				family.Other++
			}
		case TelegramReceived:
			n.Responses++
			family.Responses++
		}
		n.Last = time.Now().UnixMilli()
		c.state.TelegramVersion++
	}
}

const telegramHistoryLimit = 16

func pruneTelegram(history []TelegramSession, cutoff int64) []TelegramSession {
	return slices.DeleteFunc(history, func(v TelegramSession) bool { return v.Stats.Last < cutoff })
}

// Keep completed intervals separate from live counters. Empty handover
// notifications must not push useful observations out of the ring.
func (c *Controller) rotateTelegram(reason string) {
	if c.telegram.Last != 0 {
		if len(c.telegramHistory) >= telegramHistoryLimit {
			c.telegramHistory = slices.Delete(c.telegramHistory, 0, 1)
		}
		stats := c.telegram
		stats.Enabled = true // Observations are collected only while the rule is enabled.
		c.telegramHistory = append(c.telegramHistory, TelegramSession{reason, stats})
	}
	c.resetTelegram()
}

func (c *Controller) resetTelegram() {
	c.telegramEpoch++
	c.telegram = NativeTelegram{}
	c.state.TelegramVersion++
}

func (c *Controller) LogReport(version string, days int) LogReport {
	c.mu.Lock()
	s := c.snapshotLocked()
	networkKnown := c.net != ""
	events := slices.Clone(c.events)
	c.mu.Unlock()
	if days > 0 {
		cutoff := time.Now().AddDate(0, 0, -days).UnixMilli()
		events = slices.DeleteFunc(events, func(e LogEvent) bool { return e.At < cutoff })
		if s.Route != nil && s.Route.At < cutoff {
			s.Route = nil
		}
		s.TelegramHistory = pruneTelegram(s.TelegramHistory, cutoff)
		if s.Telegram != nil && s.Telegram.Last < cutoff {
			s.Telegram = &NativeTelegram{Enabled: s.Telegram.Enabled}
		}
	}
	out := LogReport{Schema: 1, Version: version, Platform: "windows", Mode: "vpn", Running: s.Running, NetworkKnown: networkKnown, Managed: s.Config.Managed, Auto: s.Config.Auto, Voice: s.Config.Voice, Assist: s.Config.Assist, Testing: s.Testing != "" || s.Background, Done: s.Done, Total: s.Total, Device: s.Device, TCP: s.Strategies, QUIC: s.QUICStrategies, Events: events}
	if s.Local {
		out.Mode = "antidpi"
	}
	if s.Mobile {
		out.Platform = "android"
		out.Route = s.Route
		out.Telegram = s.Telegram
		out.TelegramHistory = s.TelegramHistory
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
			v := ServiceLog{TCPUnavailable: r.TCPUnavailable, Target: i + 1, Service: safeService(svc.ID), Transport: transportName(q), Enabled: svc.Enabled}
			if status, ok := s.WebStatus[svc.ID]; ok {
				v.WebStatus = &status
			}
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
