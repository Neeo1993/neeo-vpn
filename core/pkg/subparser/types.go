package subparser

// Protocol identifies the proxy protocol of a parsed Node.
type Protocol string

const (
	ProtocolVLESS       Protocol = "vless"
	ProtocolHysteria2   Protocol = "hysteria2"
	ProtocolNaive       Protocol = "naive"
	ProtocolVMess       Protocol = "vmess"
	ProtocolTrojan      Protocol = "trojan"
	ProtocolShadowsocks Protocol = "shadowsocks"
	ProtocolTUIC        Protocol = "tuic"
	ProtocolWireGuard   Protocol = "wireguard"
)

// TLSConfig holds TLS, uTLS, REALITY, and ECH parameters.
type TLSConfig struct {
	Enabled              bool     `json:"enabled"`
	Security             string   `json:"security,omitempty"` // tls, reality, none
	ServerName           string   `json:"server_name,omitempty"`
	ALPN                 []string `json:"alpn,omitempty"`
	Fingerprint          string   `json:"fingerprint,omitempty"`
	Insecure             bool     `json:"insecure,omitempty"`
	PinnedCertSHA256     string   `json:"pinned_cert_sha256,omitempty"`
	VerifyPeerCertByName string   `json:"verify_peer_cert_by_name,omitempty"`
	ECHConfigList        string   `json:"ech_config_list,omitempty"`

	// REALITY-specific
	PublicKey string `json:"public_key,omitempty"`
	ShortID   string `json:"short_id,omitempty"`
	SpiderX   string `json:"spider_x,omitempty"`
}

// TransportConfig holds transport-layer details (tcp, xhttp, ws, grpc, httpupgrade).
type TransportConfig struct {
	Type          string         `json:"type,omitempty"` // tcp, xhttp, ws, grpc, httpupgrade
	Path          string         `json:"path,omitempty"`
	Host          string         `json:"host,omitempty"`
	ServiceName   string         `json:"service_name,omitempty"`
	Mode          string         `json:"mode,omitempty"` // XHTTP: auto, packet-up, stream-up, stream-one
	XPaddingBytes string         `json:"x_padding_bytes,omitempty"`
	Extra         map[string]any `json:"extra,omitempty"`
	FinalMask     map[string]any `json:"final_mask,omitempty"` // Xray finalmask (e.g. fm={"tcp":[{"type":"fragment",...}]})
}

// NaiveConfig holds NaiveProxy-specific options.
type NaiveConfig struct {
	Network             string            `json:"network,omitempty"` // h2 (https) or quic (h3)
	Username            string            `json:"username,omitempty"`
	Password            string            `json:"password,omitempty"`
	Padding             bool              `json:"padding"`
	InsecureConcurrency int               `json:"insecure_concurrency,omitempty"`
	ExtraHeaders        map[string]string `json:"extra_headers,omitempty"`
}

// Hysteria2Config holds Hysteria2-specific options.
type Hysteria2Config struct {
	Password     string `json:"password,omitempty"`
	ObfsType     string `json:"obfs_type,omitempty"`
	ObfsPassword string `json:"obfs_password,omitempty"`
	UpMbps       int    `json:"up_mbps,omitempty"`
	DownMbps     int    `json:"down_mbps,omitempty"`
	PortHopping  string `json:"port_hopping,omitempty"`
}

// WireGuardConfig holds WireGuard-specific options.
type WireGuardConfig struct {
	PrivateKey   string   `json:"private_key,omitempty"`
	PeerPubKey   string   `json:"peer_public_key,omitempty"`
	PreSharedKey string   `json:"pre_shared_key,omitempty"`
	LocalAddress []string `json:"local_address,omitempty"`
	Reserved     []uint8  `json:"reserved,omitempty"`
	MTU          int      `json:"mtu,omitempty"`
}

// Node is the canonical internal representation of a proxy server.
type Node struct {
	ID           string   `json:"id"`
	SourceID     string   `json:"source_id,omitempty"`
	Name         string   `json:"name"`
	Group        string   `json:"group,omitempty"`
	GroupBase    string   `json:"group_base,omitempty"` // subscription title before duplicate numbering
	Protocol     Protocol `json:"protocol"`
	Server       string   `json:"server"`
	Port         uint16   `json:"port"`
	RawURI       string   `json:"raw_uri,omitempty"`
	RequiresXray bool     `json:"requires_xray"`

	// Common credentials / protocol fields
	UUID       string `json:"uuid,omitempty"`
	Flow       string `json:"flow,omitempty"`
	Encryption string `json:"encryption,omitempty"`
	Password   string `json:"password,omitempty"`
	Method     string `json:"method,omitempty"` // Shadowsocks cipher or VMess security
	AlterID    int    `json:"alter_id,omitempty"`
	Congestion string `json:"congestion,omitempty"` // TUIC congestion_control
	UDPRelay   string `json:"udp_relay,omitempty"`  // TUIC udp_relay_mode

	TLS       TLSConfig        `json:"tls"`
	Transport TransportConfig  `json:"transport"`
	Naive     *NaiveConfig     `json:"naive,omitempty"`
	Hysteria2 *Hysteria2Config `json:"hysteria2,omitempty"`
	WireGuard *WireGuardConfig `json:"wireguard,omitempty"`
}

// UserInfo represents parsed Subscription-Userinfo header fields.
type UserInfo struct {
	Upload   int64 `json:"upload"`
	Download int64 `json:"download"`
	Total    int64 `json:"total"`
	Expire   int64 `json:"expire"`
}

// Subscription holds the parsed result of an HTTP subscription response.
type Subscription struct {
	Title               string   `json:"title,omitempty"`
	UpdateIntervalHours int      `json:"update_interval_hours,omitempty"`
	UserInfo            UserInfo `json:"user_info"`
	Nodes               []*Node  `json:"nodes"`
	Warnings            []string `json:"warnings,omitempty"`
}
