package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/vortuvpn/engine/internal/wg"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type PeerConfig struct {
	Name         string `json:"name"`
	PublicKey    string `json:"public_key"`
	PresharedKey string `json:"preshared_key,omitempty"`
	AllowedIP    string `json:"allowed_ip"` // e.g. 10.66.66.2/32
	CreatedAt    string `json:"created_at"`
}

type ServerConfig struct {
	Interface  string       `json:"interface"`
	Address    string       `json:"address"`    // e.g. 10.66.66.1/24
	ListenPort int          `json:"listen_port"`
	MTU        int          `json:"mtu"`
	WAN        string       `json:"wan"`
	ObfsKey    string       `json:"obfs_key,omitempty"`
	PrivateKey string       `json:"private_key"`
	PublicKey  string       `json:"public_key"`
	Peers      []PeerConfig `json:"peers"`
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "init":
		err = cmdInit(args)
	case "add-peer":
		err = cmdAddPeer(args)
	case "remove-peer":
		err = cmdRemovePeer(args)
	case "list-peers":
		err = cmdListPeers(args)
	case "serve":
		err = cmdServe(args)
	default:
		printUsage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`VortuVPN Self-Hosted High-Speed WireGuard Server
Usage:
  vortuvpn-server init        --config server.json [--iface vortuvpn0] [--cidr 10.66.66.1/24] [--port 51820] [--wan eth0] [--obfs-key SECRET]
  vortuvpn-server add-peer    --config server.json --name laptop --endpoint YOUR_IP:51820 [--dns 1.1.1.1,9.9.9.9] [--out laptop.conf]
  vortuvpn-server remove-peer --config server.json --name laptop
  vortuvpn-server list-peers  --config server.json
  vortuvpn-server serve       --config server.json [--stats-addr 127.0.0.1:51821]`)
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	cfgPath := fs.String("config", "server.json", "Path to server config")
	iface := fs.String("iface", "vortuvpn0", "TUN interface name")
	cidr := fs.String("cidr", "10.66.66.1/24", "Server TUN CIDR")
	port := fs.Int("port", 51820, "UDP listen port")
	mtu := fs.Int("mtu", 1420, "TUN MTU")
	wan := fs.String("wan", "eth0", "WAN egress interface for NAT")
	obfsKey := fs.String("obfs-key", "", "Optional Anti-DPI UDP packet obfuscation key")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if _, _, err := net.ParseCIDR(*cidr); err != nil {
		return fmt.Errorf("invalid cidr %q: %w", *cidr, err)
	}

	kp, err := wg.GenerateKeyPair()
	if err != nil {
		return err
	}

	cfg := ServerConfig{
		Interface:  *iface,
		Address:    *cidr,
		ListenPort: *port,
		MTU:        *mtu,
		WAN:        *wan,
		ObfsKey:    strings.TrimSpace(*obfsKey),
		PrivateKey: kp.PrivateKey,
		PublicKey:  kp.PublicKey,
		Peers:      []PeerConfig{},
	}
	if err := saveConfig(*cfgPath, cfg); err != nil {
		return err
	}
	fmt.Printf("Initialized server config at %s\nServer PublicKey: %s\nListen UDP Port:  %d\nAnti-DPI Obfs:    %v\n",
		*cfgPath, cfg.PublicKey, cfg.ListenPort, cfg.ObfsKey != "")
	return nil
}

func cmdAddPeer(args []string) error {
	fs := flag.NewFlagSet("add-peer", flag.ExitOnError)
	cfgPath := fs.String("config", "server.json", "Path to server config")
	name := fs.String("name", "", "Unique peer name")
	endpoint := fs.String("endpoint", "", "Server public endpoint host:port")
	dns := fs.String("dns", "1.1.1.1, 9.9.9.9", "Comma-separated DNS servers for client")
	outPath := fs.String("out", "", "Optional path to write client .conf")
	usePSK := fs.Bool("psk", true, "Generate a preshared key for post-quantum defense-in-depth")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*name) == "" {
		return fmt.Errorf("--name is required")
	}

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	for _, p := range cfg.Peers {
		if p.Name == *name {
			return fmt.Errorf("peer %q already exists", *name)
		}
	}

	nextIP, err := allocateNextIP(cfg.Address, cfg.Peers)
	if err != nil {
		return err
	}
	kp, err := wg.GenerateKeyPair()
	if err != nil {
		return err
	}
	var psk string
	if *usePSK {
		psk, err = wg.GeneratePresharedKey()
		if err != nil {
			return err
		}
	}

	peer := PeerConfig{
		Name:         *name,
		PublicKey:    kp.PublicKey,
		PresharedKey: psk,
		AllowedIP:    nextIP + "/32",
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	cfg.Peers = append(cfg.Peers, peer)
	if err := saveConfig(*cfgPath, cfg); err != nil {
		return err
	}

	ep := strings.TrimSpace(*endpoint)
	if ep == "" {
		ep = fmt.Sprintf("YOUR_SERVER_IP:%d", cfg.ListenPort)
	}

	var conf strings.Builder
	conf.WriteString("[Interface]\n")
	fmt.Fprintf(&conf, "PrivateKey = %s\n", kp.PrivateKey)
	fmt.Fprintf(&conf, "Address = %s/32\n", nextIP)
	fmt.Fprintf(&conf, "DNS = %s\n", strings.TrimSpace(*dns))
	fmt.Fprintf(&conf, "MTU = %d\n", cfg.MTU)
	if cfg.ObfsKey != "" {
		fmt.Fprintf(&conf, "# VortuVPN-ObfsKey = %s\n", cfg.ObfsKey)
	}
	conf.WriteString("\n[Peer]\n")
	fmt.Fprintf(&conf, "PublicKey = %s\n", cfg.PublicKey)
	if psk != "" {
		fmt.Fprintf(&conf, "PresharedKey = %s\n", psk)
	}
	conf.WriteString("AllowedIPs = 0.0.0.0/0\n")
	fmt.Fprintf(&conf, "Endpoint = %s\n", ep)
	conf.WriteString("PersistentKeepalive = 25\n")

	if *outPath != "" {
		if dir := filepath.Dir(*outPath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return err
			}
		}
		if err := os.WriteFile(*outPath, []byte(conf.String()), 0o600); err != nil {
			return err
		}
		fmt.Printf("Saved client config for %q (%s) to %s\n", *name, peer.AllowedIP, *outPath)
	} else {
		fmt.Println(conf.String())
	}
	return nil
}

func cmdRemovePeer(args []string) error {
	fs := flag.NewFlagSet("remove-peer", flag.ExitOnError)
	cfgPath := fs.String("config", "server.json", "Path to server config")
	name := fs.String("name", "", "Peer name to remove")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	filtered := make([]PeerConfig, 0, len(cfg.Peers))
	removed := false
	for _, p := range cfg.Peers {
		if p.Name == *name {
			removed = true
			continue
		}
		filtered = append(filtered, p)
	}
	if !removed {
		return fmt.Errorf("peer %q not found", *name)
	}
	cfg.Peers = filtered
	if err := saveConfig(*cfgPath, cfg); err != nil {
		return err
	}
	fmt.Printf("Removed peer %q\n", *name)
	return nil
}

func cmdListPeers(args []string) error {
	fs := flag.NewFlagSet("list-peers", flag.ExitOnError)
	cfgPath := fs.String("config", "server.json", "Path to server config")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	out, _ := json.MarshalIndent(cfg.Peers, "", "  ")
	fmt.Println(string(out))
	return nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "server.json", "Path to server config")
	statsAddr := fs.String("stats-addr", "127.0.0.1:51821", "Local HTTP telemetry bind address (empty to disable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if cfg.MTU <= 0 {
		cfg.MTU = 1420
	}

	tunDev, err := tun.CreateTUN(cfg.Interface, cfg.MTU)
	if err != nil {
		return fmt.Errorf("CreateTUN(%s): %w", cfg.Interface, err)
	}
	defer tunDev.Close()

	realName, err := tunDev.Name()
	if err != nil {
		realName = cfg.Interface
	}

	logger := device.NewLogger(device.LogLevelError, fmt.Sprintf("(%s) ", realName))
	dev := device.NewDevice(tunDev, wg.NewObfsBind(cfg.ObfsKey), logger)
	defer dev.Close()

	uapi, err := buildServerUAPI(cfg)
	if err != nil {
		return err
	}
	if err := dev.IpcSet(uapi); err != nil {
		return fmt.Errorf("IpcSet: %w", err)
	}
	if err := dev.Up(); err != nil {
		return fmt.Errorf("dev.Up: %w", err)
	}

	cleanupNet, err := configureServerNetwork(realName, cfg)
	if err != nil {
		return fmt.Errorf("configureServerNetwork: %w", err)
	}
	defer cleanupNet()

	var statsSrv *http.Server
	if *statsAddr != "" {
		statsSrv = serveStatsHTTP(*statsAddr, dev, cfg)
		defer statsSrv.Close()
	}

	fmt.Printf("VortuVPN Server listening on UDP :%d (interface=%s, cidr=%s, peers=%d, obfs=%v)\n",
		cfg.ListenPort, realName, cfg.Address, len(cfg.Peers), cfg.ObfsKey != "")

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	fmt.Println("\nShutting down VortuVPN Server...")
	if statsSrv != nil {
		_ = statsSrv.Close()
	}
	return nil
}

func buildServerUAPI(cfg ServerConfig) (string, error) {
	privHex, err := wg.Base64ToHex(cfg.PrivateKey)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privHex)
	fmt.Fprintf(&b, "listen_port=%d\n", cfg.ListenPort)
	b.WriteString("replace_peers=true\n")

	for _, p := range cfg.Peers {
		pubHex, err := wg.Base64ToHex(p.PublicKey)
		if err != nil {
			return "", fmt.Errorf("peer %s public key: %w", p.Name, err)
		}
		fmt.Fprintf(&b, "public_key=%s\n", pubHex)
		if p.PresharedKey != "" {
			pskHex, err := wg.Base64ToHex(p.PresharedKey)
			if err != nil {
				return "", fmt.Errorf("peer %s psk: %w", p.Name, err)
			}
			fmt.Fprintf(&b, "preshared_key=%s\n", pskHex)
		}
		b.WriteString("replace_allowed_ips=true\n")
		fmt.Fprintf(&b, "allowed_ip=%s\n", p.AllowedIP)
	}
	return b.String(), nil
}

func serveStatsHTTP(addr string, dev *device.Device, cfg ServerConfig) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		raw, err := dev.IpcGet()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		stats := wg.ParseUAPIStats(raw)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"interface":        cfg.Interface,
			"listen_port":      cfg.ListenPort,
			"peer_count":       len(cfg.Peers),
			"obfs_active":      cfg.ObfsKey != "",
			"total_rx_bytes":   stats.RxBytes,
			"total_tx_bytes":   stats.TxBytes,
			"latest_handshake": stats.LastHandshakeUnix,
		})
	})
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "stats HTTP warning (%s): %v\n", addr, err)
		}
	}()
	return srv
}

func allocateNextIP(serverCIDR string, peers []PeerConfig) (string, error) {
	serverIP, ipNet, err := net.ParseCIDR(serverCIDR)
	if err != nil {
		return "", err
	}
	v4 := ipNet.IP.To4()
	if v4 == nil {
		return "", fmt.Errorf("only IPv4 server CIDR allocation is supported")
	}
	maskOnes, maskBits := ipNet.Mask.Size()
	if maskBits != 32 || maskOnes >= 31 {
		return "", fmt.Errorf("subnet too small for peer allocation")
	}
	hostCount := uint32(1) << (32 - maskOnes)
	netBase := uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])
	bcast := netBase + hostCount - 1

	used := map[string]bool{
		v4.String():             true,
		serverIP.To4().String(): true,
	}
	for _, p := range peers {
		ip, _, err := net.ParseCIDR(p.AllowedIP)
		if err == nil && ip.To4() != nil {
			used[ip.To4().String()] = true
		}
	}

	cand := make(net.IP, 4)
	for cur := netBase + 1; cur < bcast; cur++ {
		cand[0] = byte(cur >> 24)
		cand[1] = byte(cur >> 16)
		cand[2] = byte(cur >> 8)
		cand[3] = byte(cur)
		if ipNet.Contains(cand) && !used[cand.String()] {
			return cand.String(), nil
		}
	}
	return "", fmt.Errorf("subnet exhausted")
}

func loadConfig(path string) (ServerConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ServerConfig{}, err
	}
	var cfg ServerConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return ServerConfig{}, err
	}
	return cfg, nil
}

func saveConfig(path string, cfg ServerConfig) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}
