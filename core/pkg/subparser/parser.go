package subparser

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

var errWireGuard = errors.New("протокол WireGuard пока не поддерживается ядром")

// ParseSubscription parses both HTTP headers (optional) and body payload
// (Base64-encoded URI list, plain URI lines, or JSON Xray-core subscription array/object).
func ParseSubscription(headers http.Header, body []byte) (*Subscription, error) {
	sub := &Subscription{}
	if headers != nil {
		parseHeaders(headers, sub)
	}

	if handled, err := tryParseXrayJSONSubscription(body, sub); handled {
		if err != nil {
			return nil, err
		}
		return sub, nil
	}

	lines := decodePayloadLines(body)
	if len(lines) == 0 {
		return nil, errors.New("subscription payload is empty")
	}

	skippedWG := 0
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if sub.Title == "" && strings.HasPrefix(strings.ToLower(line), "#profile-title:") {
				rawTitle := strings.TrimSpace(line[len("#profile-title:"):])
				if strings.HasPrefix(strings.ToLower(rawTitle), "base64:") {
					if dec, err := decodeFlexibleBase64(rawTitle[7:]); err == nil {
						sub.Title = strings.TrimSpace(string(dec))
					}
				} else {
					sub.Title = rawTitle
				}
			}
			continue
		}
		node, err := ParseNodeURI(line)
		if errors.Is(err, errWireGuard) {
			skippedWG++
			continue
		}
		if err != nil {
			sub.Warnings = append(sub.Warnings, fmt.Sprintf("line %d skipped: %v", i+1, err))
			continue
		}
		sub.Nodes = append(sub.Nodes, node)
	}

	if skippedWG > 0 {
		if len(sub.Nodes) == 0 {
			return nil, errWireGuard
		}
		sub.Warnings = append(sub.Warnings, fmt.Sprintf("WireGuard пока не поддерживается. Пропущено узлов — %d.", skippedWG))
	}
	if len(sub.Nodes) == 0 {
		return nil, errors.New("no valid proxy nodes found in subscription")
	}
	return sub, nil
}

func parseHeaders(h http.Header, sub *Subscription) {
	if raw := strings.TrimSpace(h.Get("Profile-Update-Interval")); raw != "" {
		if hours, err := strconv.Atoi(raw); err == nil && hours > 0 {
			sub.UpdateIntervalHours = hours
		}
	}

	if raw := strings.TrimSpace(h.Get("Subscription-Userinfo")); raw != "" {
		for _, part := range strings.Split(raw, ";") {
			kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
			if len(kv) != 2 {
				continue
			}
			val, err := strconv.ParseInt(strings.TrimSpace(kv[1]), 10, 64)
			if err != nil {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(kv[0])) {
			case "upload":
				sub.UserInfo.Upload = val
			case "download":
				sub.UserInfo.Download = val
			case "total":
				sub.UserInfo.Total = val
			case "expire":
				sub.UserInfo.Expire = val
			}
		}
	}

	if title := strings.TrimSpace(h.Get("Profile-Title")); title != "" {
		if strings.HasPrefix(strings.ToLower(title), "base64:") {
			if dec, err := decodeFlexibleBase64(title[7:]); err == nil {
				sub.Title = strings.TrimSpace(string(dec))
			}
		} else {
			sub.Title = title
		}
	}

	if sub.Title == "" {
		if cd := h.Get("Content-Disposition"); cd != "" {
			lowerCD := strings.ToLower(cd)
			var rawName string
			// Prefer RFC 5987 filename*=UTF-8''... when present (common in Marzban / Remnawave / 3x-ui).
			if idx := strings.Index(lowerCD, "filename*="); idx >= 0 {
				val := strings.TrimSpace(cd[idx+len("filename*="):])
				if semi := strings.IndexByte(val, ';'); semi >= 0 {
					val = strings.TrimSpace(val[:semi])
				}
				val = strings.Trim(val, `"'`)
				if q := strings.Index(val, "''"); q >= 0 {
					val = val[q+2:]
				}
				if unescaped, err := url.QueryUnescape(val); err == nil {
					rawName = unescaped
				} else {
					rawName = val
				}
			} else if idx := strings.Index(lowerCD, "filename="); idx >= 0 {
				val := strings.TrimSpace(cd[idx+len("filename="):])
				if semi := strings.IndexByte(val, ';'); semi >= 0 {
					val = strings.TrimSpace(val[:semi])
				}
				val = strings.Trim(val, `"'`)
				if unescaped, err := url.QueryUnescape(val); err == nil {
					rawName = unescaped
				} else {
					rawName = val
				}
			}
			rawName = strings.TrimSpace(rawName)
			for _, ext := range []string{".txt", ".conf", ".yaml", ".yml", ".json"} {
				if strings.HasSuffix(strings.ToLower(rawName), ext) && len(rawName) > len(ext) {
					rawName = strings.TrimSpace(rawName[:len(rawName)-len(ext)])
					break
				}
			}
			if rawName != "" {
				sub.Title = rawName
			}
		}
	}
}

func decodePayloadLines(body []byte) []string {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil
	}

	// If payload already contains known URI schemes directly, treat as plain text.
	if looksLikePlainURIList(trimmed) {
		return splitLines(trimmed)
	}

	if decoded, err := decodeFlexibleBase64(trimmed); err == nil {
		text := strings.TrimSpace(string(decoded))
		if looksLikePlainURIList(text) {
			return splitLines(text)
		}
	}

	return splitLines(trimmed)
}

func looksLikePlainURIList(s string) bool {
	prefixes := []string{
		"vless://", "vmess://", "trojan://", "ss://",
		"hysteria2://", "hy2://", "tuic://",
		"naive+https://", "naive+quic://", "http2://",
		"wireguard://", "wg://",
	}
	lower := strings.ToLower(s)
	for _, p := range prefixes {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.Split(s, "\n")
}

func decodeFlexibleBase64(raw string) ([]byte, error) {
	cleaned := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, raw)

	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(cleaned); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64 payload")
}

// ParseNodeURI parses a single proxy URI into a canonical Node.
func ParseNodeURI(rawURI string) (*Node, error) {
	rawURI = strings.TrimSpace(rawURI)
	if rawURI == "" {
		return nil, errors.New("empty URI")
	}

	idx := strings.Index(rawURI, "://")
	if idx <= 0 {
		return nil, fmt.Errorf("missing scheme in URI: %q", rawURI)
	}
	scheme := strings.ToLower(rawURI[:idx])

	var (
		node *Node
		err  error
	)

	switch scheme {
	case "vless":
		node, err = parseVLESS(rawURI)
	case "hysteria2", "hy2":
		node, err = parseHysteria2(rawURI)
	case "naive+https", "naive+quic", "http2":
		node, err = parseNaive(rawURI, scheme)
	case "trojan":
		node, err = parseTrojan(rawURI)
	case "vmess":
		node, err = parseVMess(rawURI)
	case "ss":
		node, err = parseShadowsocks(rawURI)
	case "tuic":
		node, err = parseTUIC(rawURI)
	case "wireguard", "wg":
		return nil, errWireGuard
	default:
		return nil, fmt.Errorf("unsupported protocol scheme: %s", scheme)
	}
	if err != nil {
		return nil, err
	}

	node.RawURI = rawURI
	if node.Name == "" {
		node.Name = fmt.Sprintf("%s:%d", node.Server, node.Port)
	}
	node.ID = stableNodeID(rawURI)
	return node, nil
}

func stableNodeID(rawURI string) string {
	sum := sha256.Sum256([]byte(rawURI))
	return hex.EncodeToString(sum[:8])
}

func parsePort(u *url.URL, defaultPort uint16) (uint16, error) {
	p := u.Port()
	if p == "" {
		return defaultPort, nil
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q", p)
	}
	return uint16(n), nil
}

func splitCSV(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func isTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func isQueryInsecure(q url.Values) bool {
	return isTruthy(q.Get("allowInsecure")) ||
		isTruthy(q.Get("allow_insecure")) ||
		isTruthy(q.Get("insecure")) ||
		isTruthy(q.Get("skip-cert-verify")) ||
		isTruthy(q.Get("skip_cert_verify"))
}

func parseVLESS(rawURI string) (*Node, error) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return nil, fmt.Errorf("vless parse: %w", err)
	}
	port, err := parsePort(u, 443)
	if err != nil {
		return nil, err
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, errors.New("vless: missing uuid")
	}

	q := u.Query()
	transportType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if transportType == "" {
		transportType = "tcp"
	}
	if transportType == "splithttp" {
		transportType = "xhttp"
	}

	security := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if security == "" {
		security = "none"
	}

	encryption := strings.TrimSpace(q.Get("encryption"))
	if encryption == "" {
		encryption = "none"
	}

	node := &Node{
		Name:       unescapeFragment(u.Fragment),
		Protocol:   ProtocolVLESS,
		Server:     u.Hostname(),
		Port:       port,
		UUID:       u.User.Username(),
		Flow:       strings.TrimSpace(q.Get("flow")),
		Encryption: encryption,
		TLS: TLSConfig{
			Enabled:              security == "tls" || security == "reality",
			Security:             security,
			ServerName:           firstNonEmpty(q.Get("sni"), q.Get("peer")),
			ALPN:                 splitCSV(q.Get("alpn")),
			Fingerprint:          strings.TrimSpace(q.Get("fp")),
			Insecure:             isQueryInsecure(q),
			PinnedCertSHA256:     firstNonEmpty(q.Get("pcs"), q.Get("pinnedPeerCertSha256"), q.Get("pinnedPeerCertificateChainSha256")),
			VerifyPeerCertByName: firstNonEmpty(q.Get("vcn"), q.Get("verifyPeerCertByName")),
			ECHConfigList:        strings.ReplaceAll(strings.TrimSpace(q.Get("ech")), " ", "+"),
			PublicKey:            strings.TrimSpace(q.Get("pbk")),
			ShortID:              strings.TrimSpace(q.Get("sid")),
			SpiderX:              strings.TrimSpace(q.Get("spx")),
		},
		Transport: TransportConfig{
			Type:          transportType,
			Path:          q.Get("path"),
			Host:          q.Get("host"),
			ServiceName:   q.Get("serviceName"),
			Mode:          strings.TrimSpace(q.Get("mode")),
			XPaddingBytes: firstNonEmpty(q.Get("x_padding_bytes"), q.Get("xPaddingBytes")),
		},
	}

	// Parse XHTTP extra JSON if present (e.g. extra={"mode":"packet-up","xPaddingBytes":"100-1000"}).
	if extraRaw := strings.TrimSpace(q.Get("extra")); extraRaw != "" {
		var extra map[string]any
		if err := json.Unmarshal([]byte(extraRaw), &extra); err == nil {
			node.Transport.Extra = extra
			if node.Transport.Mode == "" {
				if m, ok := extra["mode"].(string); ok {
					node.Transport.Mode = m
				}
			}
			if node.Transport.XPaddingBytes == "" {
				if p, ok := extra["xPaddingBytes"].(string); ok {
					node.Transport.XPaddingBytes = p
				}
			}
		}
	}

	// Parse Xray finalmask JSON if present (e.g. fm={"tcp":[{"type":"fragment","settings":{"length":"10-20","packets":"tlshello","interval":"10-20"}}]}).
	if fmRaw := firstNonEmpty(q.Get("fm"), q.Get("finalmask")); fmRaw != "" {
		var fm map[string]any
		if err := json.Unmarshal([]byte(fmRaw), &fm); err == nil && len(fm) > 0 {
			node.Transport.FinalMask = fm
		}
	}

	// XHTTP/SplitHTTP, Xray finalmask (TLS-Hello fragmentation / masks), Xray-specific TLS cert
	// verification (vcn/pcs), and non-standard VLESS encryption require the embedded Xray-core bridge.
	if transportType == "xhttp" ||
		len(node.Transport.FinalMask) > 0 ||
		node.TLS.PinnedCertSHA256 != "" ||
		node.TLS.VerifyPeerCertByName != "" ||
		(encryption != "" && encryption != "none") {
		node.RequiresXray = true
	}

	return node, nil
}

func parseHysteria2(rawURI string) (*Node, error) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return nil, fmt.Errorf("hysteria2 parse: %w", err)
	}
	port, err := parsePort(u, 443)
	if err != nil {
		return nil, err
	}
	q := u.Query()

	password := ""
	if u.User != nil {
		if p, ok := u.User.Password(); ok {
			password = u.User.Username() + ":" + p
		} else {
			password = u.User.Username()
		}
	}

	upMbps, _ := strconv.Atoi(strings.TrimSuffix(strings.ToLower(q.Get("upmbps")), "mbps"))
	downMbps, _ := strconv.Atoi(strings.TrimSuffix(strings.ToLower(q.Get("downmbps")), "mbps"))

	return &Node{
		Name:     unescapeFragment(u.Fragment),
		Protocol: ProtocolHysteria2,
		Server:   u.Hostname(),
		Port:     port,
		Password: password,
		TLS: TLSConfig{
			Enabled:     true,
			Security:    "tls",
			ServerName:  firstNonEmpty(q.Get("sni"), q.Get("peer"), u.Hostname()),
			ALPN:        splitCSV(q.Get("alpn")),
			Fingerprint: strings.TrimSpace(q.Get("fp")),
			Insecure:    isQueryInsecure(q),
		},
		Transport: TransportConfig{Type: "quic"},
		Hysteria2: &Hysteria2Config{
			Password:     password,
			ObfsType:     strings.TrimSpace(q.Get("obfs")),
			ObfsPassword: strings.TrimSpace(q.Get("obfs-password")),
			UpMbps:       upMbps,
			DownMbps:     downMbps,
			PortHopping:  strings.TrimSpace(q.Get("mport")),
		},
	}, nil
}

func parseNaive(rawURI string, scheme string) (*Node, error) {
	// Normalize scheme so net/url parses userinfo/host/port/query consistently.
	norm := "https://" + rawURI[len(scheme)+3:]
	u, err := url.Parse(norm)
	if err != nil {
		return nil, fmt.Errorf("naive parse: %w", err)
	}
	port, err := parsePort(u, 443)
	if err != nil {
		return nil, err
	}
	q := u.Query()

	username := ""
	password := ""
	if u.User != nil {
		username = u.User.Username()
		password, _ = u.User.Password()
	}

	network := "h2"
	if scheme == "naive+quic" || strings.EqualFold(q.Get("proto"), "quic") {
		network = "quic"
	}

	padding := true
	if rawPad := strings.TrimSpace(q.Get("padding")); rawPad != "" {
		padding = isTruthy(rawPad)
	}

	concurrency, _ := strconv.Atoi(firstNonEmpty(q.Get("insecure-concurrency"), q.Get("insecure_concurrency")))

	extraHeaders := map[string]string{}
	if eh := strings.TrimSpace(q.Get("extra-headers")); eh != "" {
		for _, line := range splitLines(eh) {
			kv := strings.SplitN(line, ":", 2)
			if len(kv) == 2 {
				extraHeaders[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
			}
		}
	}

	return &Node{
		Name:     unescapeFragment(u.Fragment),
		Protocol: ProtocolNaive,
		Server:   u.Hostname(),
		Port:     port,
		TLS: TLSConfig{
			Enabled:    true,
			Security:   "tls",
			ServerName: firstNonEmpty(q.Get("sni"), q.Get("host"), u.Hostname()),
			Insecure:   isQueryInsecure(q),
		},
		Transport: TransportConfig{Type: network},
		Naive: &NaiveConfig{
			Network:             network,
			Username:            username,
			Password:            password,
			Padding:             padding,
			InsecureConcurrency: concurrency,
			ExtraHeaders:        extraHeaders,
		},
	}, nil
}

func parseTrojan(rawURI string) (*Node, error) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return nil, fmt.Errorf("trojan parse: %w", err)
	}
	port, err := parsePort(u, 443)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	password := ""
	if u.User != nil {
		password = u.User.Username()
	}
	transportType := firstNonEmpty(strings.ToLower(q.Get("type")), "tcp")

	return &Node{
		Name:     unescapeFragment(u.Fragment),
		Protocol: ProtocolTrojan,
		Server:   u.Hostname(),
		Port:     port,
		Password: password,
		TLS: TLSConfig{
			Enabled:     true,
			Security:    firstNonEmpty(strings.ToLower(q.Get("security")), "tls"),
			ServerName:  firstNonEmpty(q.Get("sni"), q.Get("peer"), u.Hostname()),
			ALPN:        splitCSV(q.Get("alpn")),
			Fingerprint: strings.TrimSpace(q.Get("fp")),
			Insecure:    isQueryInsecure(q),
		},
		Transport: TransportConfig{
			Type:        transportType,
			Path:        q.Get("path"),
			Host:        q.Get("host"),
			ServiceName: q.Get("serviceName"),
		},
	}, nil
}

func parseVMess(rawURI string) (*Node, error) {
	payload := strings.TrimPrefix(rawURI, "vmess://")
	decoded, err := decodeFlexibleBase64(payload)
	if err != nil {
		return nil, fmt.Errorf("vmess base64 decode: %w", err)
	}

	var v struct {
		PS   string `json:"ps"`
		Add  string `json:"add"`
		Port any    `json:"port"`
		ID   string `json:"id"`
		Aid  any    `json:"aid"`
		Scy  string `json:"scy"`
		Net  string `json:"net"`
		Type string `json:"type"`
		Host string `json:"host"`
		Path string `json:"path"`
		TLS  string `json:"tls"`
		SNI  string `json:"sni"`
		ALPN string `json:"alpn"`
		FP   string `json:"fp"`
	}
	if err := json.Unmarshal(decoded, &v); err != nil {
		return nil, fmt.Errorf("vmess json parse: %w", err)
	}

	portInt := parseAnyInt(v.Port)
	if portInt < 1 || portInt > 65535 {
		return nil, fmt.Errorf("vmess invalid port: %v", v.Port)
	}

	tlsEnabled := strings.EqualFold(v.TLS, "tls")
	return &Node{
		Name:     v.PS,
		Protocol: ProtocolVMess,
		Server:   v.Add,
		Port:     uint16(portInt),
		UUID:     v.ID,
		AlterID:  parseAnyInt(v.Aid),
		Method:   firstNonEmpty(v.Scy, "auto"),
		TLS: TLSConfig{
			Enabled:     tlsEnabled,
			Security:    v.TLS,
			ServerName:  firstNonEmpty(v.SNI, v.Host),
			ALPN:        splitCSV(v.ALPN),
			Fingerprint: v.FP,
		},
		Transport: TransportConfig{
			Type: firstNonEmpty(strings.ToLower(v.Net), "tcp"),
			Host: v.Host,
			Path: v.Path,
		},
	}, nil
}

func parseShadowsocks(rawURI string) (*Node, error) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return nil, fmt.Errorf("ss parse: %w", err)
	}

	var method, password, server string
	var port uint16

	if u.Host != "" && u.User != nil {
		// SIP002 format: ss://base64(method:password)@host:port#name
		server = u.Hostname()
		port, err = parsePort(u, 8388)
		if err != nil {
			return nil, err
		}
		if p, ok := u.User.Password(); ok {
			method = u.User.Username()
			password = p
		} else {
			dec, err := decodeFlexibleBase64(u.User.Username())
			if err != nil {
				return nil, fmt.Errorf("ss userinfo decode: %w", err)
			}
			parts := strings.SplitN(string(dec), ":", 2)
			if len(parts) != 2 {
				return nil, errors.New("ss invalid method:password")
			}
			method, password = parts[0], parts[1]
		}
	} else {
		// Legacy format: ss://base64(method:password@host:port)#name
		body := strings.TrimPrefix(rawURI, "ss://")
		if hash := strings.IndexByte(body, '#'); hash >= 0 {
			body = body[:hash]
		}
		dec, err := decodeFlexibleBase64(body)
		if err != nil {
			return nil, fmt.Errorf("ss legacy decode: %w", err)
		}
		lu, err := url.Parse("ss://" + string(dec))
		if err != nil {
			return nil, err
		}
		server = lu.Hostname()
		port, err = parsePort(lu, 8388)
		if err != nil {
			return nil, err
		}
		if lu.User != nil {
			method = lu.User.Username()
			password, _ = lu.User.Password()
		}
	}

	return &Node{
		Name:      unescapeFragment(u.Fragment),
		Protocol:  ProtocolShadowsocks,
		Server:    server,
		Port:      port,
		Method:    method,
		Password:  password,
		Transport: TransportConfig{Type: "tcp"},
	}, nil
}

func parseTUIC(rawURI string) (*Node, error) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return nil, fmt.Errorf("tuic parse: %w", err)
	}
	port, err := parsePort(u, 443)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	uuid, pass := "", ""
	if u.User != nil {
		uuid = u.User.Username()
		pass, _ = u.User.Password()
	}

	return &Node{
		Name:       unescapeFragment(u.Fragment),
		Protocol:   ProtocolTUIC,
		Server:     u.Hostname(),
		Port:       port,
		UUID:       uuid,
		Password:   pass,
		Congestion: firstNonEmpty(q.Get("congestion_control"), "bbr"),
		UDPRelay:   firstNonEmpty(q.Get("udp_relay_mode"), "native"),
		TLS: TLSConfig{
			Enabled:    true,
			Security:   "tls",
			ServerName: firstNonEmpty(q.Get("sni"), u.Hostname()),
			ALPN:       splitCSV(q.Get("alpn")),
			Insecure:   isQueryInsecure(q),
		},
		Transport: TransportConfig{Type: "quic"},
	}, nil
}

func parseWireGuard(rawURI string) (*Node, error) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return nil, fmt.Errorf("wireguard parse: %w", err)
	}
	port, err := parsePort(u, 51820)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	privKey := ""
	if u.User != nil {
		privKey = u.User.Username()
	}
	mtu, _ := strconv.Atoi(q.Get("mtu"))

	var reserved []uint8
	for _, s := range splitCSV(q.Get("reserved")) {
		if n, err := strconv.Atoi(s); err == nil && n >= 0 && n <= 255 {
			reserved = append(reserved, uint8(n))
		}
	}

	return &Node{
		Name:      unescapeFragment(u.Fragment),
		Protocol:  ProtocolWireGuard,
		Server:    u.Hostname(),
		Port:      port,
		Transport: TransportConfig{Type: "udp"},
		WireGuard: &WireGuardConfig{
			PrivateKey:   privKey,
			PeerPubKey:   q.Get("publickey"),
			PreSharedKey: q.Get("presharedkey"),
			LocalAddress: splitCSV(q.Get("address")),
			Reserved:     reserved,
			MTU:          mtu,
		},
	}, nil
}

func unescapeFragment(f string) string {
	if u, err := url.PathUnescape(f); err == nil {
		return strings.TrimSpace(u)
	}
	return strings.TrimSpace(f)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func parseAnyInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}
