package engine

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// ProxyLogEntry is a structured proxy routing log entry separated by route decision.
type ProxyLogEntry struct {
	Seq      uint64    `json:"seq"`
	Time     string    `json:"time"`
	Level    string    `json:"level"`    // INFO / WARN / ERROR / DEBUG
	Route    string    `json:"route"`    // PROXY / DIRECT / REJECT
	Protocol string    `json:"protocol"` // TCP / UDP
	Outbound string    `json:"outbound"` // vless / hysteria2 / naive / socks / direct / xray
	Target   string    `json:"target"`   // host:port or ip:port
	Latency  string    `json:"latency,omitempty"`
	Detail   string    `json:"detail"`
	at       time.Time `json:"-"`
}

// DNSLogEntry is a structured DNS query/response log entry.
type DNSLogEntry struct {
	Seq     uint64    `json:"seq"`
	Time    string    `json:"time"`
	Level   string    `json:"level"`  // INFO / ERROR / DEBUG
	Status  string    `json:"status"` // RESOLVED / CACHED / ERROR
	Domain  string    `json:"domain"`
	QType   string    `json:"qtype"` // A / AAAA / CNAME / HTTPS / ...
	Answer  string    `json:"answer"`
	Latency string    `json:"latency,omitempty"`
	Detail  string    `json:"detail"`
	at      time.Time `json:"-"`
}

// SystemLogEntry captures core lifecycle, Xray bridge, and debug/error messages.
type SystemLogEntry struct {
	Seq     uint64    `json:"seq"`
	Time    string    `json:"time"`
	Level   string    `json:"level"`
	Source  string    `json:"source"`
	Message string    `json:"message"`
	at      time.Time `json:"-"`
}

// LogSnapshot bundles the latest Proxy, DNS, and System logs for the UI.
type LogSnapshot struct {
	Proxy  []ProxyLogEntry  `json:"proxy"`
	DNS    []DNSLogEntry    `json:"dns"`
	System []SystemLogEntry `json:"system"`
}

// LogBus captures and categorizes sing-box, xray-core, and service log messages into
// dedicated Proxy Routing, DNS, and System ring buffers.
type LogBus struct {
	mu       sync.RWMutex
	failures chan<- struct{}
	cursorID string
	seq      uint64
	maxSize  int
	proxy    []ProxyLogEntry
	dns      []DNSLogEntry
	system   []SystemLogEntry
	xray     []SystemLogEntry
}

func NewLogBus(maxSize int) *LogBus {
	if maxSize <= 0 {
		maxSize = 800
	}
	return &LogBus{maxSize: maxSize, cursorID: newCursorID()}
}

var (
	ansiRegex          = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)
	leadingPrefixRegex = regexp.MustCompile(`^(?:[+-]\d{4}\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+)?(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|PANIC)(?:\[\d+\])?\s+`)
	connMetaRegex      = regexp.MustCompile(`^\[(\d+)\s+([^\]]+)\]\s*(.*)$`)
	outboundRegex      = regexp.MustCompile(`outbound/([a-z0-9_-]+)\[([^\]]+)\]:\s+outbound\s+(packet\s+)?connection\s+to\s+(\S+)`)
	dnsExchRegex       = regexp.MustCompile(`dns:\s+(exchanged|cached)\s+([A-Z0-9]+)\s+(\S+)\s+\d+\s+IN\s+[A-Z0-9]+\s+(.+)$`)
	dnsExchFailRegex   = regexp.MustCompile(`dns:\s+exchange\s+failed\s+for\s+(\S+)\s+IN\s+([A-Z0-9]+):\s*(.+)$`)
	dnsLookupRegex     = regexp.MustCompile(`dns:\s+lookup\s+(\S+)\s+(.*)$`)
	connErrRegex       = regexp.MustCompile(`connection:\s+open\s+(packet\s+)?connection\s+to\s+(\S+)\s+using\s+outbound/([a-z0-9_-]+)\[([^\]]+)\]:\s*(.+)$`)
)

// Ingest parses a single sing-box/xray/service log line and routes it to Proxy, DNS, or System logs.
func (b *LogBus) Ingest(level string, source string, rawMsg string) {
	// Fast-path drop high-frequency per-packet debug spam before regex parsing or mutex locking.
	if strings.Contains(rawMsg, "XtlsPadding") ||
		strings.Contains(rawMsg, "Xtls Unpadding") ||
		strings.Contains(rawMsg, "XtlsFilterTls") ||
		strings.Contains(rawMsg, "XtlsRead") ||
		strings.Contains(rawMsg, "pre-match[") ||
		strings.Contains(rawMsg, "writing back UDP response") ||
		strings.Contains(rawMsg, "send packet to udp:") ||
		strings.Contains(rawMsg, "dispatch request to:") {
		return
	}

	clean := strings.TrimSpace(ansiRegex.ReplaceAllString(rawMsg, ""))
	if clean == "" {
		return
	}
	// Strip sing-box PlatformLogWriter leading timestamp + level prefix so anchored regexes match cleanly.
	clean = strings.TrimSpace(leadingPrefixRegex.ReplaceAllString(clean, ""))

	now := time.Now().Format("15:04:05")
	level = strings.ToUpper(strings.TrimSpace(level))
	if level == "" {
		level = "INFO"
	}

	latency := ""
	body := clean
	if m := connMetaRegex.FindStringSubmatch(clean); len(m) == 4 {
		latency = m[2]
		body = strings.TrimSpace(m[3])
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	b.seq++
	seq := b.seq

	// 1. DNS logs (exchanged / cached / exchange failed / lookup / dns errors)
	if m := dnsExchRegex.FindStringSubmatch(body); len(m) == 5 {
		status := "RESOLVED"
		if strings.EqualFold(m[1], "cached") {
			status = "CACHED"
		}
		b.appendDNSLocked(DNSLogEntry{
			Seq:     seq,
			Time:    now,
			Level:   level,
			Status:  status,
			QType:   m[2],
			Domain:  strings.TrimSuffix(m[3], "."),
			Answer:  strings.TrimSpace(m[4]),
			Latency: latency,
			Detail:  body,
		})
		return
	}
	if m := dnsExchFailRegex.FindStringSubmatch(body); len(m) == 4 {
		b.appendDNSLocked(DNSLogEntry{
			Seq:     seq,
			Time:    now,
			Level:   "ERROR",
			Status:  "ERROR",
			QType:   m[2],
			Domain:  strings.TrimSuffix(m[1], "."),
			Answer:  strings.TrimSpace(m[3]),
			Latency: latency,
			Detail:  body,
		})
		return
	}
	if m := dnsLookupRegex.FindStringSubmatch(body); len(m) == 3 {
		status := "RESOLVED"
		if level == "ERROR" || strings.Contains(strings.ToLower(m[2]), "fail") || strings.Contains(strings.ToLower(m[2]), "error") {
			status = "ERROR"
		}
		b.appendDNSLocked(DNSLogEntry{
			Seq:     seq,
			Time:    now,
			Level:   level,
			Status:  status,
			QType:   "LOOKUP",
			Domain:  strings.TrimSuffix(m[1], "."),
			Answer:  strings.TrimSpace(m[2]),
			Latency: latency,
			Detail:  body,
		})
		return
	}
	if strings.Contains(body, "dns:") {
		// Skip noisy intermediate debug lines and NOERROR summary headers
		// (concrete A/AAAA/CNAME answer lines follow immediately).
		lower := strings.ToLower(body)
		if strings.Contains(body, "inbound DNS packet") ||
			strings.HasPrefix(body, "dns: exchange ") ||
			strings.HasPrefix(body, "dns: match[") ||
			strings.HasPrefix(body, "dns: lookup_domain") ||
			strings.Contains(lower, "noerror") {
			return
		}
		if level == "ERROR" || strings.Contains(lower, "error") || strings.Contains(lower, "failed") {
			b.appendDNSLocked(DNSLogEntry{
				Seq:     seq,
				Time:    now,
				Level:   "ERROR",
				Status:  "ERROR",
				Detail:  body,
				Latency: latency,
			})
		}
		return
	}

	// 2. Proxy route logs (outbound connections & errors)
	if m := connErrRegex.FindStringSubmatch(body); len(m) == 6 {
		if source == "sing-box" && m[4] == "proxy" {
			b.signalFailureLocked(m[5])
		}
		proto := "TCP"
		if strings.TrimSpace(m[1]) != "" {
			proto = "UDP"
		}
		b.appendProxyLocked(ProxyLogEntry{
			Seq:      seq,
			Time:     now,
			Level:    "ERROR",
			Route:    tagToRoute(m[4]),
			Protocol: proto,
			Outbound: m[3],
			Target:   m[2],
			Latency:  latency,
			Detail:   m[5],
		})
		return
	}

	if m := outboundRegex.FindStringSubmatch(body); len(m) == 5 {
		proto := "TCP"
		if strings.TrimSpace(m[3]) != "" {
			proto = "UDP"
		}
		b.appendProxyLocked(ProxyLogEntry{
			Seq:      seq,
			Time:     now,
			Level:    level,
			Route:    tagToRoute(m[2]),
			Protocol: proto,
			Outbound: m[1],
			Target:   m[4],
			Latency:  latency,
			Detail:   body,
		})
		return
	}

	if strings.Contains(body, "rejected") {
		b.appendProxyLocked(ProxyLogEntry{
			Seq:      seq,
			Time:     now,
			Level:    level,
			Route:    "REJECT",
			Protocol: "TCP",
			Detail:   body,
			Latency:  latency,
		})
		return
	}

	// Skip duplicate inbound/tun boilerplate at INFO level (keep in DEBUG mode)
	if level != "DEBUG" && strings.HasPrefix(body, "inbound/tun[") &&
		(strings.Contains(body, "inbound connection") || strings.Contains(body, "inbound packet connection") || strings.Contains(body, "inbound DNS packet")) {
		return
	}

	// 3. System / Xray / Debug logs
	entry := SystemLogEntry{
		Seq:     seq,
		Time:    now,
		Level:   level,
		Source:  source,
		Message: body,
	}
	b.appendSystemLocked(entry)
	if source == "xray" {
		b.appendXrayLocked(entry)
		if level == "ERROR" || level == "WARN" {
			b.signalFailureLocked(body)
		}
	}
}

func tagToRoute(tag string) string {
	switch strings.ToLower(strings.TrimSpace(tag)) {
	case "direct":
		return "DIRECT"
	case "block", "reject":
		return "REJECT"
	default:
		return "PROXY"
	}
}

func (b *LogBus) appendProxyLocked(e ProxyLogEntry) {
	if e.at.IsZero() {
		e.at = time.Now()
	}
	b.proxy = append(b.proxy, e)
	if len(b.proxy) > b.maxSize {
		b.proxy = b.proxy[len(b.proxy)-b.maxSize:]
	}
}

func (b *LogBus) appendDNSLocked(e DNSLogEntry) {
	if e.at.IsZero() {
		e.at = time.Now()
	}
	b.dns = append(b.dns, e)
	if len(b.dns) > b.maxSize {
		b.dns = b.dns[len(b.dns)-b.maxSize:]
	}
}

func (b *LogBus) appendSystemLocked(e SystemLogEntry) {
	if e.at.IsZero() {
		e.at = time.Now()
	}
	b.system = append(b.system, e)
	if len(b.system) > b.maxSize {
		b.system = b.system[len(b.system)-b.maxSize:]
	}
}

func (b *LogBus) appendXrayLocked(e SystemLogEntry) {
	if e.at.IsZero() {
		e.at = time.Now()
	}
	b.xray = append(b.xray, e)
	maxXray := b.maxSize / 2
	if maxXray < 200 {
		maxXray = 200
	}
	if len(b.xray) > maxXray {
		b.xray = b.xray[len(b.xray)-maxXray:]
	}
}

// PruneOlderThan removes all buffered log entries recorded before cutoff and returns how many were removed.
func (b *LogBus) PruneOlderThan(cutoff time.Time) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	removed := 0

	keepProxy := b.proxy[:0]
	for _, e := range b.proxy {
		if !e.at.IsZero() && e.at.Before(cutoff) {
			removed++
			continue
		}
		keepProxy = append(keepProxy, e)
	}
	b.proxy = keepProxy

	keepDNS := b.dns[:0]
	for _, e := range b.dns {
		if !e.at.IsZero() && e.at.Before(cutoff) {
			removed++
			continue
		}
		keepDNS = append(keepDNS, e)
	}
	b.dns = keepDNS

	keepSys := b.system[:0]
	for _, e := range b.system {
		if !e.at.IsZero() && e.at.Before(cutoff) {
			removed++
			continue
		}
		keepSys = append(keepSys, e)
	}
	b.system = keepSys

	keepXray := b.xray[:0]
	for _, e := range b.xray {
		if !e.at.IsZero() && e.at.Before(cutoff) {
			removed++
			continue
		}
		keepXray = append(keepXray, e)
	}
	b.xray = keepXray

	if removed > 0 {
		b.cursorID = newCursorID()
	}
	return removed
}

// Clear empties all log ring buffers.
func (b *LogBus) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cursorID = newCursorID()
	b.proxy = nil
	b.dns = nil
	b.system = nil
	b.xray = nil
}

// Snapshot returns copies of the latest Proxy, DNS, and System logs (newest first).
func (b *LogBus) Snapshot() LogSnapshot {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.snapshotAfter(0)
}

func newCursorID() string {
	var id [12]byte
	rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

func newestAfter[T any](items []T, since uint64, seq func(T) uint64) []T {
	pos := sort.Search(len(items), func(i int) bool { return seq(items[i]) > since })
	result := make([]T, len(items)-pos)
	for i := range result {
		result[i] = items[len(items)-1-i]
	}
	return result
}

func (b *LogBus) snapshotAfter(since uint64) LogSnapshot {
	return LogSnapshot{
		Proxy:  newestAfter(b.proxy, since, func(e ProxyLogEntry) uint64 { return e.Seq }),
		DNS:    newestAfter(b.dns, since, func(e DNSLogEntry) uint64 { return e.Seq }),
		System: newestAfter(b.system, since, func(e SystemLogEntry) uint64 { return e.Seq }),
	}
}

type LogCounts struct {
	Proxy  int `json:"proxy"`
	DNS    int `json:"dns"`
	System int `json:"system"`
}

func (b *LogBus) counts() LogCounts { return LogCounts{len(b.proxy), len(b.dns), len(b.system)} }
func (b *LogBus) Counts() LogCounts { b.mu.RLock(); defer b.mu.RUnlock(); return b.counts() }

type LogDelta struct {
	LogSnapshot
	Counts LogCounts `json:"counts"`
	Cursor string    `json:"cursor"`
	Seq    uint64    `json:"seq"`
	Reset  bool      `json:"reset"`
}

// The client prepends new entries then truncates each list to Counts.
// This also handles a slow reader overtaken by a full ring of newer entries.
func (b *LogBus) Since(cursor string, since uint64) LogDelta {
	b.mu.RLock()
	defer b.mu.RUnlock()
	reset := cursor != b.cursorID || since > b.seq
	if reset {
		since = 0
	}
	return LogDelta{b.snapshotAfter(since), b.counts(), b.cursorID, b.seq, reset}
}

// FormatDebugReport builds a shareable diagnostic text bundle (chronological order).
func (b *LogBus) FormatDebugReport(st StatusSnapshot, sbJSON, xrayJSON string) string {
	b.mu.RLock()
	defer b.mu.RUnlock()

	var sb strings.Builder
	sb.WriteString("=== NEEO VPN DEBUG REPORT ===\n")
	sb.WriteString(fmt.Sprintf("Generated: %s\n", time.Now().Format(time.RFC3339)))
	sb.WriteString(fmt.Sprintf("State: %s | Node: %s | Conf: %s | XrayBridge: %v\n",
		st.State, RedactSecrets(st.ActiveNodeName), RedactSecrets(st.ActiveConfName), st.XrayBridgeActive))
	if st.LastError != "" {
		sb.WriteString("LastError: " + RedactSecrets(st.LastError) + "\n")
	}

	if sbJSON != "" {
		sb.WriteString("\n--- COMPILED SING-BOX CONFIG (SECRETS MASKED) ---\n")
		sb.WriteString(redactConfig(sbJSON) + "\n")
	}
	if xrayJSON != "" {
		sb.WriteString("\n--- COMPILED XRAY-CORE CONFIG (SECRETS MASKED) ---\n")
		sb.WriteString(redactConfig(xrayJSON) + "\n")
	}

	if len(b.xray) > 0 {
		sb.WriteString(fmt.Sprintf("\n--- XRAY-CORE LOGS (%d) ---\n", len(b.xray)))
		for _, e := range b.xray {
			sb.WriteString(fmt.Sprintf("[%s] %-5s [%s] %s\n", e.Time, e.Level, e.Source, RedactSecrets(e.Message)))
		}
	}

	sb.WriteString(fmt.Sprintf("\n--- SYSTEM & CORE LOGS (%d) ---\n", len(b.system)))
	for _, e := range b.system {
		sb.WriteString(fmt.Sprintf("[%s] %-5s [%s] %s\n", e.Time, e.Level, e.Source, RedactSecrets(e.Message)))
	}

	sb.WriteString(fmt.Sprintf("\n--- PROXY ROUTE LOGS (%d) ---\n", len(b.proxy)))
	for _, e := range b.proxy {
		sb.WriteString(fmt.Sprintf("[%s] %-5s %-6s %-3s %-10s %s (%s) %s\n",
			e.Time, e.Level, e.Route, e.Protocol, e.Outbound, RedactSecrets(e.Target), e.Latency, RedactSecrets(e.Detail)))
	}

	sb.WriteString(fmt.Sprintf("\n--- DNS LOGS (%d) ---\n", len(b.dns)))
	for _, e := range b.dns {
		sb.WriteString(fmt.Sprintf("[%s] %-8s %-6s %s -> %s (%s) %s\n",
			e.Time, e.Status, e.QType, e.Domain, e.Answer, e.Latency, RedactSecrets(e.Detail)))
	}
	return sb.String()
}

// Configs are JSON objects. Replace entire credential values, including
// escaped strings and arrays, before rendering the report. Never fall back
// to the original bytes if decoding or re-encoding fails.
func redactConfig(raw string) string {
	const omitted = "[конфигурация скрыта]"
	var config map[string]any
	if err := json.Unmarshal([]byte(raw), &config); err != nil || config == nil {
		return omitted
	}
	redactValues(config)
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return omitted
	}
	return string(data)
}

func redactValues(value any) any {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if secretKeyRegex.MatchString(key) {
				v[key] = "***REDACTED***"
			} else {
				v[key] = redactValues(child)
			}
		}
	case []any:
		for i, child := range v {
			v[i] = redactValues(child)
		}
	case string:
		return RedactSecrets(v)
	}
	return value
}

const secretKeys = `(?:uuid|password|pass|id|private_key|pre_shared_key|secret|token|authorization|username|user|raw_uri|ech_config_list)`

var (
	secretKeyRegex   = regexp.MustCompile(`(?i)^` + secretKeys + `$`)
	secretFieldRegex = regexp.MustCompile(`(?i)("` + secretKeys + `"\s*:\s*")((?:[^"\\]|\\.)*)(")`)
	proxyURIRegex    = regexp.MustCompile(`(?i)\b(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic|naive\+https|naive\+quic|wireguard|wg)://[^\s"'<>]+`)
	urlCredsRegex    = regexp.MustCompile(`(?i)(https?://)([^/\s@"'<>]+)@`)
	urlQueryRegex    = regexp.MustCompile(`(?i)(https?://[^\s?"'<>]+)\?[^\s"'<>]+`)
	bearerRegex      = regexp.MustCompile(`(?i)\b(Bearer\s+|X-Neeo-Token:\s*)([^\s"'<>]+)`)
	uuidRegex        = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
)

// RedactSecrets strips credentials, tokens, proxy URIs, URL query strings, and UUIDs from logs and exports (H09, L03).
func RedactSecrets(s string) string {
	s = secretFieldRegex.ReplaceAllString(s, `${1}***REDACTED***${3}`)
	s = proxyURIRegex.ReplaceAllString(s, `***REDACTED_URI***`)
	s = urlCredsRegex.ReplaceAllString(s, `${1}***@`)
	s = urlQueryRegex.ReplaceAllString(s, `${1}?***REDACTED***`)
	s = bearerRegex.ReplaceAllString(s, `${1}***REDACTED***`)
	s = uuidRegex.ReplaceAllString(s, `***REDACTED_UUID***`)
	return s
}

func maskSecrets(s string) string {
	return RedactSecrets(s)
}
