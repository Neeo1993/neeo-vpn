package subparser

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type xraySubConfig struct {
	Remarks   string            `json:"remarks"`
	Outbounds []xraySubOutbound `json:"outbounds"`
}

type xraySubOutbound struct {
	Tag            string               `json:"tag"`
	Protocol       string               `json:"protocol"`
	Settings       json.RawMessage      `json:"settings"`
	StreamSettings *xraySubStreamConfig `json:"streamSettings"`
}

type xraySubStreamConfig struct {
	Network             string         `json:"network"`
	Security            string         `json:"security"`
	TLSSettings         *xraySubTLS    `json:"tlsSettings"`
	RealitySettings     *xraySubReal   `json:"realitySettings"`
	XHTTPSettings       *xraySubXHTTP  `json:"xhttpSettings"`
	SplitHTTPSettings   *xraySubXHTTP  `json:"splithttpSettings"`
	WSSettings          *xraySubWS     `json:"wsSettings"`
	GRPCSettings        *xraySubGRPC   `json:"grpcSettings"`
	HTTPUpgradeSettings *xraySubWS     `json:"httpupgradeSettings"`
	FinalMask           map[string]any `json:"finalmask"`
}

type xraySubTLS struct {
	ServerName           string   `json:"serverName"`
	ALPN                 []string `json:"alpn"`
	Fingerprint          string   `json:"fingerprint"`
	AllowInsecure        bool     `json:"allowInsecure"`
	ECHConfigList        string   `json:"echConfigList"`
	PinnedPeerCertSha256 string   `json:"pinnedPeerCertSha256"`
	VerifyPeerCertByName string   `json:"verifyPeerCertByName"`
}

type xraySubReal struct {
	ServerName  string `json:"serverName"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"publicKey"`
	ShortID     string `json:"shortId"`
	SpiderX     string `json:"spiderX"`
}

type xraySubXHTTP struct {
	Path  string         `json:"path"`
	Host  string         `json:"host"`
	Mode  string         `json:"mode"`
	Extra map[string]any `json:"extra"`
}

type xraySubWS struct {
	Path    string            `json:"path"`
	Host    string            `json:"host"`
	Headers map[string]string `json:"headers"`
}

type xraySubGRPC struct {
	ServiceName string `json:"serviceName"`
}

// tryParseXrayJSONSubscription detects and parses JSON Xray-core subscriptions
// (either an array of Xray configs or a single Xray config object).
func tryParseXrayJSONSubscription(body []byte, sub *Subscription) (bool, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return false, nil
	}
	if trimmed[0] != '[' && trimmed[0] != '{' {
		// Also check if body is base64-encoded JSON.
		if dec, err := decodeFlexibleBase64(string(trimmed)); err == nil {
			decTrim := bytes.TrimSpace(dec)
			if len(decTrim) > 0 && (decTrim[0] == '[' || decTrim[0] == '{') {
				trimmed = decTrim
			} else {
				return false, nil
			}
		} else {
			return false, nil
		}
	}

	var configs []xraySubConfig
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &configs); err != nil {
			return false, nil
		}
	} else {
		var single xraySubConfig
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return false, nil
		}
		if len(single.Outbounds) == 0 {
			return false, nil
		}
		configs = []xraySubConfig{single}
	}

	var singleProfiles []xraySubConfig
	var multiProfiles []xraySubConfig
	for _, cfg := range configs {
		proxyOuts := filterProxyOutbounds(cfg.Outbounds)
		if len(proxyOuts) == 0 {
			continue
		}
		if len(proxyOuts) > 2 {
			multiProfiles = append(multiProfiles, cfg)
		} else {
			singleProfiles = append(singleProfiles, cfg)
		}
	}

	seenID := map[string]bool{}
	addNode := func(n *Node) {
		if n == nil || seenID[n.ID] {
			return
		}
		seenID[n.ID] = true
		sub.Nodes = append(sub.Nodes, n)
	}

	for i, cfg := range singleProfiles {
		proxyOuts := filterProxyOutbounds(cfg.Outbounds)
		chosen := pickPrimaryXrayOutbound(proxyOuts)
		node, err := convertXrayOutboundToNode(chosen, cfg.Remarks)
		if err != nil {
			sub.Warnings = append(sub.Warnings, fmt.Sprintf("json profile %d (%s) skipped: %v", i+1, strings.TrimSpace(cfg.Remarks), err))
			continue
		}
		addNode(node)
	}

	// If the subscription ONLY contained multi-outbound balancer configs, emit their individual outbounds.
	if len(sub.Nodes) == 0 && len(multiProfiles) > 0 {
		for _, cfg := range multiProfiles {
			for _, out := range filterProxyOutbounds(cfg.Outbounds) {
				name := strings.TrimSpace(out.Tag)
				if name == "" {
					name = strings.TrimSpace(cfg.Remarks)
				}
				if node, err := convertXrayOutboundToNode(out, name); err == nil {
					addNode(node)
				}
			}
		}
	}

	if len(sub.Nodes) == 0 {
		return true, errors.New("no valid proxy nodes found in JSON Xray subscription")
	}
	return true, nil
}

func filterProxyOutbounds(outs []xraySubOutbound) []xraySubOutbound {
	var res []xraySubOutbound
	for _, o := range outs {
		switch strings.ToLower(strings.TrimSpace(o.Protocol)) {
		case "vless", "vmess", "trojan", "shadowsocks":
			res = append(res, o)
		}
	}
	return res
}

func pickPrimaryXrayOutbound(outs []xraySubOutbound) xraySubOutbound {
	if len(outs) == 1 {
		return outs[0]
	}
	// Prefer whitelist-bypass outbounds (e.g. proxy-wl-*) over decoy outbounds (proxy-decoy-*).
	for _, o := range outs {
		lt := strings.ToLower(o.Tag)
		if strings.Contains(lt, "wl") && !strings.Contains(lt, "decoy") {
			return o
		}
	}
	for _, o := range outs {
		if strings.EqualFold(strings.TrimSpace(o.Tag), "proxy") {
			return o
		}
	}
	for _, o := range outs {
		if !strings.Contains(strings.ToLower(o.Tag), "decoy") {
			return o
		}
	}
	return outs[0]
}

func convertXrayOutboundToNode(out xraySubOutbound, remarks string) (*Node, error) {
	proto := strings.ToLower(strings.TrimSpace(out.Protocol))
	name := strings.TrimSpace(remarks)

	node := &Node{
		Name: name,
	}

	switch proto {
	case "vless":
		var s struct {
			VNext []struct {
				Address string `json:"address"`
				Port    int    `json:"port"`
				Users   []struct {
					ID         string `json:"id"`
					Flow       string `json:"flow"`
					Encryption string `json:"encryption"`
				} `json:"users"`
			} `json:"vnext"`
		}
		if err := json.Unmarshal(out.Settings, &s); err != nil {
			return nil, fmt.Errorf("vless settings: %w", err)
		}
		if len(s.VNext) == 0 || len(s.VNext[0].Users) == 0 {
			return nil, errors.New("vless: missing vnext/users")
		}
		v := s.VNext[0]
		u := v.Users[0]
		if v.Address == "" || v.Port < 1 || v.Port > 65535 || u.ID == "" {
			return nil, errors.New("vless: invalid address/port/id")
		}
		node.Protocol = ProtocolVLESS
		node.Server = strings.TrimSpace(v.Address)
		node.Port = uint16(v.Port)
		node.UUID = strings.TrimSpace(u.ID)
		node.Flow = strings.TrimSpace(u.Flow)
		node.Encryption = firstNonEmpty(u.Encryption, "none")

	case "vmess":
		var s struct {
			VNext []struct {
				Address string `json:"address"`
				Port    int    `json:"port"`
				Users   []struct {
					ID       string `json:"id"`
					AlterID  int    `json:"alterId"`
					Security string `json:"security"`
				} `json:"users"`
			} `json:"vnext"`
		}
		if err := json.Unmarshal(out.Settings, &s); err != nil {
			return nil, fmt.Errorf("vmess settings: %w", err)
		}
		if len(s.VNext) == 0 || len(s.VNext[0].Users) == 0 {
			return nil, errors.New("vmess: missing vnext/users")
		}
		v := s.VNext[0]
		u := v.Users[0]
		if v.Address == "" || v.Port < 1 || v.Port > 65535 || u.ID == "" {
			return nil, errors.New("vmess: invalid address/port/id")
		}
		node.Protocol = ProtocolVMess
		node.Server = strings.TrimSpace(v.Address)
		node.Port = uint16(v.Port)
		node.UUID = strings.TrimSpace(u.ID)
		node.AlterID = u.AlterID
		node.Method = firstNonEmpty(u.Security, "auto")

	case "trojan":
		var s struct {
			Servers []struct {
				Address  string `json:"address"`
				Port     int    `json:"port"`
				Password string `json:"password"`
			} `json:"servers"`
		}
		if err := json.Unmarshal(out.Settings, &s); err != nil {
			return nil, fmt.Errorf("trojan settings: %w", err)
		}
		if len(s.Servers) == 0 {
			return nil, errors.New("trojan: missing servers")
		}
		v := s.Servers[0]
		if v.Address == "" || v.Port < 1 || v.Port > 65535 || v.Password == "" {
			return nil, errors.New("trojan: invalid address/port/password")
		}
		node.Protocol = ProtocolTrojan
		node.Server = strings.TrimSpace(v.Address)
		node.Port = uint16(v.Port)
		node.Password = v.Password

	case "shadowsocks":
		var s struct {
			Servers []struct {
				Address  string `json:"address"`
				Port     int    `json:"port"`
				Method   string `json:"method"`
				Password string `json:"password"`
			} `json:"servers"`
		}
		if err := json.Unmarshal(out.Settings, &s); err != nil {
			return nil, fmt.Errorf("shadowsocks settings: %w", err)
		}
		if len(s.Servers) == 0 {
			return nil, errors.New("shadowsocks: missing servers")
		}
		v := s.Servers[0]
		if v.Address == "" || v.Port < 1 || v.Port > 65535 || v.Method == "" {
			return nil, errors.New("shadowsocks: invalid address/port/method")
		}
		node.Protocol = ProtocolShadowsocks
		node.Server = strings.TrimSpace(v.Address)
		node.Port = uint16(v.Port)
		node.Method = strings.TrimSpace(v.Method)
		node.Password = v.Password
		node.Transport.Type = "tcp"

	default:
		return nil, fmt.Errorf("unsupported xray outbound protocol: %s", proto)
	}

	if ss := out.StreamSettings; ss != nil {
		netType := strings.ToLower(strings.TrimSpace(ss.Network))
		if netType == "" || netType == "raw" {
			netType = "tcp"
		}
		if netType == "splithttp" {
			netType = "xhttp"
		}
		node.Transport.Type = netType

		sec := strings.ToLower(strings.TrimSpace(ss.Security))
		if sec == "" {
			sec = "none"
		}
		node.TLS.Security = sec
		node.TLS.Enabled = sec == "tls" || sec == "reality"

		if sec == "tls" && ss.TLSSettings != nil {
			node.TLS.ServerName = strings.TrimSpace(ss.TLSSettings.ServerName)
			node.TLS.ALPN = ss.TLSSettings.ALPN
			node.TLS.Fingerprint = strings.TrimSpace(ss.TLSSettings.Fingerprint)
			node.TLS.Insecure = ss.TLSSettings.AllowInsecure
			node.TLS.ECHConfigList = strings.TrimSpace(ss.TLSSettings.ECHConfigList)
			node.TLS.PinnedCertSHA256 = strings.TrimSpace(ss.TLSSettings.PinnedPeerCertSha256)
			node.TLS.VerifyPeerCertByName = strings.TrimSpace(ss.TLSSettings.VerifyPeerCertByName)
		} else if sec == "reality" && ss.RealitySettings != nil {
			node.TLS.ServerName = strings.TrimSpace(ss.RealitySettings.ServerName)
			node.TLS.Fingerprint = strings.TrimSpace(ss.RealitySettings.Fingerprint)
			node.TLS.PublicKey = strings.TrimSpace(ss.RealitySettings.PublicKey)
			node.TLS.ShortID = strings.TrimSpace(ss.RealitySettings.ShortID)
			node.TLS.SpiderX = strings.TrimSpace(ss.RealitySettings.SpiderX)
		}

		xhttp := ss.XHTTPSettings
		if xhttp == nil {
			xhttp = ss.SplitHTTPSettings
		}
		if xhttp != nil {
			node.Transport.Path = xhttp.Path
			node.Transport.Host = xhttp.Host
			node.Transport.Mode = strings.TrimSpace(xhttp.Mode)
			if len(xhttp.Extra) > 0 {
				node.Transport.Extra = xhttp.Extra
				if p, ok := xhttp.Extra["xPaddingBytes"].(string); ok {
					node.Transport.XPaddingBytes = p
				}
			}
		}
		if ss.WSSettings != nil {
			node.Transport.Path = ss.WSSettings.Path
			node.Transport.Host = firstNonEmpty(ss.WSSettings.Host, ss.WSSettings.Headers["Host"], ss.WSSettings.Headers["host"])
		}
		if ss.HTTPUpgradeSettings != nil {
			node.Transport.Path = ss.HTTPUpgradeSettings.Path
			node.Transport.Host = firstNonEmpty(ss.HTTPUpgradeSettings.Host, ss.HTTPUpgradeSettings.Headers["Host"], ss.HTTPUpgradeSettings.Headers["host"])
		}
		if ss.GRPCSettings != nil {
			node.Transport.ServiceName = ss.GRPCSettings.ServiceName
		}
		if len(ss.FinalMask) > 0 {
			node.Transport.FinalMask = ss.FinalMask
		}
	}
	if node.Transport.Type == "" {
		node.Transport.Type = "tcp"
	}

	if node.Protocol == ProtocolVLESS {
		if node.Transport.Type == "xhttp" ||
			len(node.Transport.FinalMask) > 0 ||
			node.TLS.PinnedCertSHA256 != "" ||
			node.TLS.VerifyPeerCertByName != "" ||
			(node.Encryption != "" && node.Encryption != "none") {
			node.RequiresXray = true
		}
	}

	if node.Name == "" {
		node.Name = fmt.Sprintf("%s:%d", node.Server, node.Port)
	}
	id, err := node.XrayJSONID()
	if err != nil {
		return nil, err
	}
	node.ID = id
	return node, nil
}

// XrayJSONID hashes the normalized profile, including transport options and TLS.
// Encoding maps in key order makes the ID independent of JSON property order.
// Cache and display metadata must not change the identity of the profile.
func (n Node) XrayJSONID() (string, error) {
	n.ID, n.SourceID, n.Group, n.GroupBase = "", "", "", ""
	data, err := json.Marshal(n)
	if err != nil {
		return "", err
	}
	return stableNodeID("xrayjson|" + string(data)), nil
}
