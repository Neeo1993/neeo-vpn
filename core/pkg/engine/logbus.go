package engine

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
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
	proxy    logRing[ProxyLogEntry]
	dns      logRing[DNSLogEntry]
	system   logRing[SystemLogEntry]
	xray     logRing[SystemLogEntry]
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

	clean := rawMsg
	if strings.ContainsRune(clean, '\x1b') {
		clean = ansiRegex.ReplaceAllString(clean, "")
	}
	clean = strings.TrimSpace(clean)
	if clean == "" {
		return
	}
	// Strip sing-box PlatformLogWriter leading timestamp + level prefix so anchored regexes match cleanly.
	if prefix := leadingPrefixRegex.FindStringIndex(clean); prefix != nil {
		clean = strings.TrimSpace(clean[prefix[1]:])
	}

	level = strings.ToUpper(strings.TrimSpace(level))
	if level == "" {
		level = "INFO"
	}

	latency := ""
	body := clean
	if clean[0] == '[' {
		if m := connMetaRegex.FindStringSubmatch(clean); len(m) == 4 {
			latency = m[2]
			body = strings.TrimSpace(m[3])
		}
	}

	// Classify, parse, and drop noisy lines before taking b.mu.Lock() or calling time.Now().
	if source == "xray" {
		ts := time.Now()
		entry := SystemLogEntry{
			Time:    ts.Format("15:04:05"),
			Level:   level,
			Source:  source,
			Message: body,
			at:      ts,
		}
		b.mu.Lock()
		b.seq++
		entry.Seq = b.seq
		b.appendSystemLocked(entry)
		b.appendXrayLocked(entry)
		if level == "ERROR" || level == "WARN" {
			b.signalFailureLocked(body)
		}
		b.mu.Unlock()
		return
	}

	// 1. DNS logs (exchanged / cached / exchange failed / lookup / dns errors)
	if strings.Contains(body, "dns:") {
		var entry DNSLogEntry
		matched := false
		if m := dnsExchRegex.FindStringSubmatch(body); len(m) == 5 {
			status := "RESOLVED"
			if strings.EqualFold(m[1], "cached") {
				status = "CACHED"
			}
			entry = DNSLogEntry{
				Level:   level,
				Status:  status,
				QType:   m[2],
				Domain:  strings.TrimSuffix(m[3], "."),
				Answer:  strings.TrimSpace(m[4]),
				Latency: latency,
				Detail:  body,
			}
			matched = true
		} else if m := dnsExchFailRegex.FindStringSubmatch(body); len(m) == 4 {
			entry = DNSLogEntry{
				Level:   "ERROR",
				Status:  "ERROR",
				QType:   m[2],
				Domain:  strings.TrimSuffix(m[1], "."),
				Answer:  strings.TrimSpace(m[3]),
				Latency: latency,
				Detail:  body,
			}
			matched = true
		} else if m := dnsLookupRegex.FindStringSubmatch(body); len(m) == 3 {
			status := "RESOLVED"
			if level == "ERROR" || strings.Contains(strings.ToLower(m[2]), "fail") || strings.Contains(strings.ToLower(m[2]), "error") {
				status = "ERROR"
			}
			entry = DNSLogEntry{
				Level:   level,
				Status:  status,
				QType:   "LOOKUP",
				Domain:  strings.TrimSuffix(m[1], "."),
				Answer:  strings.TrimSpace(m[2]),
				Latency: latency,
				Detail:  body,
			}
			matched = true
		} else {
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
				entry = DNSLogEntry{
					Level:   "ERROR",
					Status:  "ERROR",
					Detail:  body,
					Latency: latency,
				}
				matched = true
			}
		}
		if !matched {
			return
		}
		ts := time.Now()
		entry.Time = ts.Format("15:04:05")
		entry.at = ts
		b.mu.Lock()
		b.seq++
		entry.Seq = b.seq
		b.appendDNSLocked(entry)
		b.mu.Unlock()
		return
	}

	// Skip duplicate inbound/tun boilerplate at INFO level (keep in DEBUG mode)
	if level != "DEBUG" && strings.HasPrefix(body, "inbound/tun[") &&
		(strings.Contains(body, "inbound connection") || strings.Contains(body, "inbound packet connection") || strings.Contains(body, "inbound DNS packet")) {
		return
	}

	// 2. Proxy route logs (outbound connections & errors)
	if strings.Contains(body, "connection:") {
		if m := connErrRegex.FindStringSubmatch(body); len(m) == 6 {
			proto := "TCP"
			if strings.TrimSpace(m[1]) != "" {
				proto = "UDP"
			}
			ts := time.Now()
			entry := ProxyLogEntry{
				Time:     ts.Format("15:04:05"),
				Level:    "ERROR",
				Route:    tagToRoute(m[4]),
				Protocol: proto,
				Outbound: m[3],
				Target:   m[2],
				Latency:  latency,
				Detail:   m[5],
				at:       ts,
			}
			signalProxyFailure := source == "sing-box" && m[4] == "proxy"
			b.mu.Lock()
			if signalProxyFailure {
				b.signalFailureLocked(m[5])
			}
			b.seq++
			entry.Seq = b.seq
			b.appendProxyLocked(entry)
			b.mu.Unlock()
			return
		}
	}

	if strings.Contains(body, "outbound/") {
		if m := outboundRegex.FindStringSubmatch(body); len(m) == 5 {
			proto := "TCP"
			if strings.TrimSpace(m[3]) != "" {
				proto = "UDP"
			}
			ts := time.Now()
			entry := ProxyLogEntry{
				Time:     ts.Format("15:04:05"),
				Level:    level,
				Route:    tagToRoute(m[2]),
				Protocol: proto,
				Outbound: m[1],
				Target:   m[4],
				Latency:  latency,
				Detail:   body,
				at:       ts,
			}
			b.mu.Lock()
			b.seq++
			entry.Seq = b.seq
			b.appendProxyLocked(entry)
			b.mu.Unlock()
			return
		}
	}

	if strings.Contains(body, "rejected") {
		ts := time.Now()
		entry := ProxyLogEntry{
			Time:     ts.Format("15:04:05"),
			Level:    level,
			Route:    "REJECT",
			Protocol: "TCP",
			Detail:   body,
			Latency:  latency,
			at:       ts,
		}
		b.mu.Lock()
		b.seq++
		entry.Seq = b.seq
		b.appendProxyLocked(entry)
		b.mu.Unlock()
		return
	}

	// 3. System / Debug logs
	ts := time.Now()
	entry := SystemLogEntry{
		Time:    ts.Format("15:04:05"),
		Level:   level,
		Source:  source,
		Message: body,
		at:      ts,
	}
	b.mu.Lock()
	b.seq++
	entry.Seq = b.seq
	b.appendSystemLocked(entry)
	b.mu.Unlock()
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
	b.proxy.push(e, b.maxSize)
}

func (b *LogBus) appendDNSLocked(e DNSLogEntry) {
	if e.at.IsZero() {
		e.at = time.Now()
	}
	b.dns.push(e, b.maxSize)
}

func (b *LogBus) appendSystemLocked(e SystemLogEntry) {
	if e.at.IsZero() {
		e.at = time.Now()
	}
	b.system.push(e, b.maxSize)
}

func (b *LogBus) appendXrayLocked(e SystemLogEntry) {
	if e.at.IsZero() {
		e.at = time.Now()
	}
	b.xray.push(e, max(200, b.maxSize/2))
}

// PruneOlderThan removes all buffered log entries recorded before cutoff and returns how many were removed.
func (b *LogBus) PruneOlderThan(cutoff time.Time) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	expired := func(at time.Time) bool { return !at.IsZero() && at.Before(cutoff) }
	systemExpired := func(e SystemLogEntry) bool { return expired(e.at) }
	removed := b.proxy.removeIf(func(e ProxyLogEntry) bool { return expired(e.at) })
	removed += b.dns.removeIf(func(e DNSLogEntry) bool { return expired(e.at) })
	removed += b.system.removeIf(systemExpired)
	removed += b.xray.removeIf(systemExpired)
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
	b.proxy = logRing[ProxyLogEntry]{}
	b.dns = logRing[DNSLogEntry]{}
	b.system = logRing[SystemLogEntry]{}
	b.xray = logRing[SystemLogEntry]{}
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

func (b *LogBus) snapshotAfter(since uint64) LogSnapshot {
	return LogSnapshot{
		Proxy:  b.proxy.newestAfter(since, func(e ProxyLogEntry) uint64 { return e.Seq }),
		DNS:    b.dns.newestAfter(since, func(e DNSLogEntry) uint64 { return e.Seq }),
		System: b.system.newestAfter(since, func(e SystemLogEntry) uint64 { return e.Seq }),
	}
}

type LogCounts struct {
	Proxy  int `json:"proxy"`
	DNS    int `json:"dns"`
	System int `json:"system"`
}

func (b *LogBus) counts() LogCounts {
	return LogCounts{len(b.proxy.items), len(b.dns.items), len(b.system.items)}
}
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
	proxy := b.proxy.chronological()
	dns := b.dns.chronological()
	system := b.system.chronological()
	xray := b.xray.chronological()
	b.mu.RUnlock()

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

	if len(xray) > 0 {
		sb.WriteString(fmt.Sprintf("\n--- XRAY-CORE LOGS (%d) ---\n", len(xray)))
		for _, e := range xray {
			sb.WriteString(fmt.Sprintf("[%s] %-5s [%s] %s\n", e.Time, e.Level, e.Source, RedactSecrets(e.Message)))
		}
	}

	sb.WriteString(fmt.Sprintf("\n--- SYSTEM & CORE LOGS (%d) ---\n", len(system)))
	for _, e := range system {
		sb.WriteString(fmt.Sprintf("[%s] %-5s [%s] %s\n", e.Time, e.Level, e.Source, RedactSecrets(e.Message)))
	}

	sb.WriteString(fmt.Sprintf("\n--- PROXY ROUTE LOGS (%d) ---\n", len(proxy)))
	for _, e := range proxy {
		sb.WriteString(fmt.Sprintf("[%s] %-5s %-6s %-3s %-10s %s (%s) %s\n",
			e.Time, e.Level, e.Route, e.Protocol, e.Outbound, RedactSecrets(e.Target), e.Latency, RedactSecrets(e.Detail)))
	}

	sb.WriteString(fmt.Sprintf("\n--- DNS LOGS (%d) ---\n", len(dns)))
	for _, e := range dns {
		sb.WriteString(fmt.Sprintf("[%s] %-8s %-6s %s -> %s (%s) %s\n",
			e.Time, e.Status, e.QType, RedactSecrets(e.Domain), RedactSecrets(e.Answer), e.Latency, RedactSecrets(e.Detail)))
	}
	return sb.String()
}

// RedactConfig masks credential fields in a JSON configuration object using
// AST traversal, failing closed if the payload cannot be decoded.
func RedactConfig(raw string) string {
	return redactConfig(raw)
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
			} else if strings.EqualFold(key, "encryption") {
				if s, ok := child.(string); !ok || (strings.TrimSpace(s) != "" && !strings.EqualFold(strings.TrimSpace(s), "none")) {
					v[key] = "***REDACTED***"
				}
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

const secretKeys = `(?:uuid|password|pass|id|private_key|privatekey|pre_shared_key|presharedkey|secret|secret_key|secretkey|token|authorization|proxy-authorization|cookie|x-api-key|x-auth-token|x-neeo-token|username|user|raw_uri|ech_config_list|echconfiglist|short_id|shortid|obfs_password|obfspassword)`

var (
	secretKeyRegex   = regexp.MustCompile(`(?i)^` + secretKeys + `$`)
	secretFieldRegex = regexp.MustCompile(`(?i)("` + secretKeys + `"\s*:\s*")((?:[^"\\]|\\.)*)(")`)
	proxyURIRegex    = regexp.MustCompile(`(?i)\b(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic|naive\+https|naive\+quic|wireguard|wg)://[^\s"'<>]+`)
	urlCredsRegex    = regexp.MustCompile(`(?i)((?:https?|socks5?)://)([^/\s@"'<>]+)@`)
	urlQueryRegex    = regexp.MustCompile(`(?i)(https?://[^\s?"'<>]+)\?[^\s"'<>]+`)
	bearerRegex      = regexp.MustCompile(`(?i)\b((?:(?:Proxy-)?Authorization:\s*(?:Bearer|Basic)|Bearer|X-Neeo-Token:)\s+)([^\s"'<>]+)`)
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
