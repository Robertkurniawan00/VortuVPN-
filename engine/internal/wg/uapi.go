package wg

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// UAPIConfig holds parameters to generate a WireGuard UAPI IpcSet string.
type UAPIConfig struct {
	PrivateKeyB64       string
	PeerPublicKeyB64    string
	PresharedKeyB64     string
	EndpointIPPort      string // Resolved IP:port
	AllowedIPs          []string
	PersistentKeepalive int
}

// PeerStats holds live telemetry read directly from wireguard-go UAPI IpcGet.
type PeerStats struct {
	RxBytes           uint64
	TxBytes           uint64
	LastHandshakeUnix int64
}

// BuildClientUAPI formats a WireGuard UAPI configuration block for IpcSet.
func BuildClientUAPI(cfg UAPIConfig) (string, error) {
	privHex, err := Base64ToHex(cfg.PrivateKeyB64)
	if err != nil {
		return "", fmt.Errorf("private_key: %w", err)
	}
	pubHex, err := Base64ToHex(cfg.PeerPublicKeyB64)
	if err != nil {
		return "", fmt.Errorf("peer_public_key: %w", err)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privHex)
	b.WriteString("replace_peers=true\n")
	fmt.Fprintf(&b, "public_key=%s\n", pubHex)

	if strings.TrimSpace(cfg.PresharedKeyB64) != "" {
		pskHex, err := Base64ToHex(strings.TrimSpace(cfg.PresharedKeyB64))
		if err != nil {
			return "", fmt.Errorf("preshared_key: %w", err)
		}
		fmt.Fprintf(&b, "preshared_key=%s\n", pskHex)
	}

	if strings.TrimSpace(cfg.EndpointIPPort) != "" {
		fmt.Fprintf(&b, "endpoint=%s\n", strings.TrimSpace(cfg.EndpointIPPort))
	}

	if cfg.PersistentKeepalive > 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", cfg.PersistentKeepalive)
	}

	allowed := cfg.AllowedIPs
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0"}
	}
	b.WriteString("replace_allowed_ips=true\n")
	for _, cidr := range allowed {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return "", fmt.Errorf("invalid allowed_ip %q: %w", cidr, err)
		}
		fmt.Fprintf(&b, "allowed_ip=%s\n", cidr)
	}

	return b.String(), nil
}

// ParseUAPIStats extracts real rx_bytes, tx_bytes, and last_handshake_time_sec from IpcGet output.
func ParseUAPIStats(uapiText string) PeerStats {
	var stats PeerStats
	for _, rawLine := range strings.Split(uapiText, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "rx_bytes":
			if val, err := strconv.ParseUint(v, 10, 64); err == nil {
				stats.RxBytes += val
			}
		case "tx_bytes":
			if val, err := strconv.ParseUint(v, 10, 64); err == nil {
				stats.TxBytes += val
			}
		case "last_handshake_time_sec":
			if val, err := strconv.ParseInt(v, 10, 64); err == nil && val > stats.LastHandshakeUnix {
				stats.LastHandshakeUnix = val
			}
		}
	}
	return stats
}

// ResolveEndpoint resolves a host:port string to an IP:port string (preferring IPv4 for IPv4 gateways).
func ResolveEndpoint(endpoint string) (ipStr string, ipPort string, err error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil {
		return "", "", fmt.Errorf("invalid endpoint %q: %w", endpoint, err)
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), net.JoinHostPort(ip.String(), port), nil
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return "", "", fmt.Errorf("dns lookup failed for %q: %w", host, err)
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), net.JoinHostPort(v4.String(), port), nil
		}
	}
	return ips[0].String(), net.JoinHostPort(ips[0].String(), port), nil
}
