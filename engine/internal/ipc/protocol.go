package ipc

// PipeName is the Windows Named Pipe used by the C# WPF UI to control vortuvpn-core.
const PipeName = `\\.\pipe\VortuVPNCore`

// Request represents a JSON-line command sent over the Named Pipe.
type Request struct {
	ID     string         `json:"id"`
	Method string         `json:"method"` // connect, disconnect, status, genkey, probe, killswitch, shutdown
	Params map[string]any `json:"params,omitempty"`
}

// Response represents a JSON-line reply sent back to the C# UI.
type Response struct {
	ID    string `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	Data  any    `json:"data,omitempty"`
}

// ConnectConfig defines the full WireGuard or OpenVPN Layer-3 tunnel configuration.
type ConnectConfig struct {
	Protocol            string   `json:"protocol,omitempty"` // "wireguard" (default) | "openvpn"
	ProfileName         string   `json:"profile_name"`
	AdapterName         string   `json:"adapter_name"`
	PrivateKey          string   `json:"private_key"`
	AddressCIDR         string   `json:"address_cidr"`          // e.g. "10.66.66.2/32" or "172.16.0.2/32"
	AddressV6CIDR       string   `json:"address_v6_cidr"`       // optional IPv6 TUN address
	DNS                 []string `json:"dns"`                   // e.g. ["1.1.1.1", "9.9.9.9"]
	MTU                 int      `json:"mtu"`                   // default 1420 (or 1380/1280 for WARP/constrained)
	PeerPublicKey       string   `json:"peer_public_key"`
	PresharedKey        string   `json:"preshared_key,omitempty"`
	Endpoint            string   `json:"endpoint"`              // host:port
	AllowedIPs          []string `json:"allowed_ips"`           // e.g. ["0.0.0.0/0"]
	BypassCIDRs         []string `json:"bypass_cidrs"`          // optional split-tunnel bypass CIDRs
	BypassDomains       []string `json:"bypass_domains"`        // optional domain split-tunneling (resolved to /32)
	PersistentKeepalive int      `json:"persistent_keepalive"`  // seconds, e.g. 25
	BlockIPv6Leaks      bool     `json:"block_ipv6_leaks"`
	KillSwitch          bool     `json:"kill_switch"`
	BypassLan           bool     `json:"bypass_lan"`
	ShieldEnabled       bool     `json:"shield_enabled"`
	ObfsKey             string   `json:"obfs_key,omitempty"`    // optional Anti-DPI WireGuard obfuscation key
	OvpnConfig          string   `json:"ovpn_config,omitempty"` // raw .ovpn config text when protocol == "openvpn"
	OvpnUsername        string   `json:"ovpn_username,omitempty"`
	OvpnPassword        string   `json:"ovpn_password,omitempty"`
}

// TunnelStatus reports real-time interface, handshake, throughput, and local proxy metrics.
type TunnelStatus struct {
	State               string   `json:"state"` // Disconnected, Connecting, Connected, Disconnecting, Error
	Protocol            string   `json:"protocol,omitempty"`
	ProfileName         string   `json:"profile_name"`
	AdapterName         string   `json:"adapter_name"`
	TunnelIPv4          string   `json:"tunnel_ipv4"`
	Endpoint            string   `json:"endpoint"`
	EndpointResolvedIP  string   `json:"endpoint_resolved_ip"` // Pure IPv4 address (no :port)
	MTU                 int      `json:"mtu"`
	RxBytes             uint64   `json:"rx_bytes"`
	TxBytes             uint64   `json:"tx_bytes"`
	RxBps               float64  `json:"rx_bps"`
	TxBps               float64  `json:"tx_bps"`
	LastHandshakeUnix   int64    `json:"last_handshake_unix"`
	ConnectedSinceUnix  int64    `json:"connected_since_unix"`
	WfpKillSwitchActive bool     `json:"wfp_killswitch_active"`
	AllowLan            bool     `json:"allow_lan"`
	AppGuardActive      bool     `json:"app_guard_active"`
	AppGuardFilterCount int      `json:"app_guard_filter_count"`
	ShieldEnabled       bool     `json:"shield_enabled"`
	ShieldBlockedHits   uint64   `json:"shield_blocked_hits"`
	ShieldRuleCount     int      `json:"shield_rule_count"`
	ObfsActive          bool     `json:"obfs_active"`
	RunningAsService    bool     `json:"running_as_service"`
	IsElevated          bool     `json:"is_elevated"`
	ExternalDisconnect  bool     `json:"external_disconnect,omitempty"`
	RequestedProfileID  string   `json:"requested_profile_id,omitempty"`
	ProxyPort           int      `json:"proxy_port"`
	ProxyActiveConns    int64    `json:"proxy_active_conns"`
	ProxyRxBytes        uint64   `json:"proxy_rx_bytes"`
	ProxyTxBytes        uint64   `json:"proxy_tx_bytes"`
	BypassDomains       []string `json:"bypass_domains,omitempty"`
	LastError           string   `json:"last_error,omitempty"`
}

// KeyPairResult returns base64-encoded WireGuard Curve25519 keys.
type KeyPairResult struct {
	PrivateKey   string `json:"private_key"`
	PublicKey    string `json:"public_key"`
	PresharedKey string `json:"preshared_key"`
}

// ProbeResult returns real network probe results over the current route.
type ProbeResult struct {
	TargetHost string  `json:"target_host"`
	LatencyMs  float64 `json:"latency_ms"`
	Reachable  bool    `json:"reachable"`
	Error      string  `json:"error,omitempty"`
}

// ServerSummary exposes non-secret VPN server metadata to the browser extension bridge.
type ServerSummary struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Protocol    string   `json:"protocol"`
	Region      string   `json:"region"`
	CountryCode string   `json:"country_code"`
	Endpoint    string   `json:"endpoint"`
	LatencyMs   *float64 `json:"latency_ms,omitempty"`
}

// CatalogEntry holds a server's public metadata alongside its full ConnectConfig in memory.
type CatalogEntry struct {
	ServerSummary
	Config ConnectConfig `json:"config"`
}
