//go:build windows

package ovpn

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vortuvpn/engine/internal/netcfg"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"golang.zx2c4.com/wintun"
)

type Stats struct {
	State              string
	TunnelIPv4         string
	RemoteIP           string
	RxBytes            uint64
	TxBytes            uint64
	RxBps              float64
	TxBps              float64
	ConnectedSinceUnix int64
	LastError          string
}

type Runner struct {
	mu            sync.Mutex
	cmd           *exec.Cmd
	mgmt          net.Conn
	wintunAdapter *wintun.Adapter
	tempDir       string
	stats         Stats

	prevAt      time.Time
	prevRx      uint64
	prevTx      uint64
	bypassState *netcfg.AppliedState
	tunLUID     uint64
	doneCh      chan struct{}
	closeOnce   sync.Once
	stopOnce    sync.Once
	onExit      func()
}

// FindOpenVpnBinary locates the bundled portable openvpn.exe or a system installation.
func FindOpenVpnBinary() (string, error) {
	exePath, err := os.Executable()
	if err == nil {
		dir := filepath.Dir(exePath)
		candidates := []string{
			filepath.Join(dir, "openvpn", "openvpn.exe"),
			filepath.Join(dir, "openvpn.exe"),
		}
		for _, c := range candidates {
			if _, stErr := os.Stat(c); stErr == nil {
				return c, nil
			}
		}
	}
	sysCandidates := []string{
		`C:\Program Files\OpenVPN\bin\openvpn.exe`,
		`C:\Program Files (x86)\OpenVPN\bin\openvpn.exe`,
	}
	for _, c := range sysCandidates {
		if _, stErr := os.Stat(c); stErr == nil {
			return c, nil
		}
	}
	if p, lookErr := exec.LookPath("openvpn.exe"); lookErr == nil {
		return p, nil
	}
	return "", fmt.Errorf("openvpn.exe not found (run build.ps1 to bundle portable OpenVPN 2.7)")
}

// HasActiveAuthUserPass reports whether the raw OpenVPN config contains an uncommented auth-user-pass directive.
func HasActiveAuthUserPass(rawOvpn string) bool {
	cleaned := strings.ReplaceAll(rawOvpn, "\r\r\n", "\n")
	cleaned = strings.ReplaceAll(cleaned, "\r\n", "\n")
	cleaned = strings.ReplaceAll(cleaned, "\r", "\n")
	for _, l := range strings.Split(cleaned, "\n") {
		trimmed := strings.TrimSpace(l)
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		fields := strings.Fields(strings.ToLower(trimmed))
		if len(fields) > 0 && fields[0] == "auth-user-pass" {
			return true
		}
	}
	return false
}

// SanitizeConfig strips dangerous hook directives and injects safe Wintun + 4MB streaming flags.
func SanitizeConfig(rawOvpn string, mgmtPort int, authFilePath string, hasLegacyProvider bool, dnsOverrides []string) string {
	var b strings.Builder
	hasTap := false
	hasDataCiphers := false
	hasFallback := false
	hasMssfix := false

	blockedDirectives := map[string]bool{
		"script-security":      true,
		"up":                   true,
		"down":                 true,
		"route-up":             true,
		"route-pre-down":       true,
		"client-connect":       true,
		"client-disconnect":    true,
		"learn-address":        true,
		"plugin":               true,
		"tls-verify":           true,
		"ipchange":             true,
		"auth-user-pass-verify": true,
		"askpass":              true,
		"setenv":               true,
		"log":                  true,
		"log-append":           true,
		"status":               true,
		"writepid":             true,
		"cd":                   true,
		"chroot":               true,
		"management":           true,
		"management-hold":      true,
		"auth-user-pass":       true,
		"windows-driver":       true,
		"dev-node":             true,
		"rcvbuf":               true,
		"sndbuf":               true,
		"block-outside-dns":    true,
		"block-ipv6":           true,
		"providers":            true,
		"tls-cert-profile":     true,
		"pull-filter":          true,
		"connect-timeout":      true,
	}

	hasDnsOverride := false
	usesLoopbackDns := false
	for _, dns := range dnsOverrides {
		if ip := net.ParseIP(strings.TrimSpace(dns)); ip != nil && ip.To4() != nil {
			hasDnsOverride = true
			if ip.IsLoopback() {
				usesLoopbackDns = true
			}
		}
	}

	cleanedOvpn := strings.ReplaceAll(rawOvpn, "\r\r\n", "\n")
	cleanedOvpn = strings.ReplaceAll(cleanedOvpn, "\r\n", "\n")
	cleanedOvpn = strings.ReplaceAll(cleanedOvpn, "\r", "\n")
	lines := strings.Split(cleanedOvpn, "\n")
	for _, rawLine := range lines {
		rawLine = strings.TrimRight(rawLine, "\r\n")
		trimmed := strings.TrimSpace(rawLine)
		fields := strings.Fields(strings.ToLower(trimmed))
		if len(fields) > 0 {
			dir := fields[0]
			if dir == "dev" && len(fields) >= 2 && fields[1] == "tap" {
				hasTap = true
			} else if dir == "data-ciphers-fallback" {
				hasFallback = true
			} else if dir == "data-ciphers" {
				hasDataCiphers = true
			} else if dir == "mssfix" || dir == "fragment" {
				hasMssfix = true
			}
			if blockedDirectives[dir] {
				continue
			}
			if hasDnsOverride && dir == "dhcp-option" && len(fields) >= 2 && fields[1] == "dns" {
				continue
			}
		}
		b.WriteString(rawLine)
		b.WriteByte('\n')
	}

	b.WriteString("\n# VortuVPN Runtime Managed Directives\n")
	if !hasTap {
		b.WriteString("windows-driver wintun\n")
		b.WriteString("dev-node VortuVPN-OVPN\n")
	}
	if hasLegacyProvider {
		b.WriteString("providers legacy default\n")
	}
	b.WriteString("tls-cert-profile insecure\n")
	if !hasDataCiphers {
		b.WriteString("data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-128-CBC\n")
	}
	if !hasFallback {
		b.WriteString("data-ciphers-fallback AES-128-CBC\n")
	}
	if !hasMssfix {
		b.WriteString("mssfix 1360\n")
	}
	// OpenVPN's built-in block-outside-dns WFP sublayer blocks loopback port 53 (127.0.0.53),
	// which breaks the local Threat & Ad Shield DNS proxy; VortuVPN WFP Kill-Switch enforces leak protection instead.
	if !usesLoopbackDns {
		b.WriteString("block-outside-dns\n")
	}
	b.WriteString("block-ipv6\n")
	b.WriteString("rcvbuf 4194304\n")
	b.WriteString("sndbuf 4194304\n")
	b.WriteString("connect-timeout 10\n")
	b.WriteString("connect-retry-max 1\n")
	b.WriteString("resolv-retry 2\n")
	b.WriteString(fmt.Sprintf("management 127.0.0.1 %d\n", mgmtPort))

	if authFilePath != "" {
		b.WriteString(fmt.Sprintf("auth-user-pass %q\n", authFilePath))
	}
	if hasDnsOverride {
		b.WriteString("pull-filter ignore \"dhcp-option DNS\"\n")
		for _, dns := range dnsOverrides {
			if ip := net.ParseIP(strings.TrimSpace(dns)); ip != nil && ip.To4() != nil {
				b.WriteString(fmt.Sprintf("dhcp-option DNS %s\n", ip.String()))
			}
		}
	}
	return b.String()
}

func allocateFreeTCPPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	return strconv.Atoi(portStr)
}

func hasEmbeddedClientCert(rawOvpn string) bool {
	lower := strings.ToLower(rawOvpn)
	return strings.Contains(lower, "<cert>") && strings.Contains(lower, "<key>")
}

func extractTcpRemotes(rawOvpn string) ([]string, bool) {
	isTcp := false
	var remotes []string
	cleaned := strings.ReplaceAll(strings.ReplaceAll(rawOvpn, "\r\n", "\n"), "\r", "\n")
	for _, l := range strings.Split(cleaned, "\n") {
		tr := strings.TrimSpace(l)
		if idx := strings.IndexAny(tr, "#;"); idx >= 0 {
			tr = strings.TrimSpace(tr[:idx])
		}
		if tr == "" {
			continue
		}
		fields := strings.Fields(tr)
		if len(fields) == 0 {
			continue
		}
		dir := strings.ToLower(fields[0])
		if dir == "proto" && len(fields) >= 2 && strings.Contains(strings.ToLower(fields[1]), "tcp") {
			isTcp = true
		} else if dir == "remote" && len(fields) >= 2 {
			port := "1194"
			if len(fields) >= 3 {
				port = fields[2]
			}
			if len(fields) >= 4 && strings.Contains(strings.ToLower(fields[3]), "tcp") {
				isTcp = true
			}
			remotes = append(remotes, net.JoinHostPort(fields[1], port))
		}
	}
	return remotes, isTcp
}

var errAuthFailed = fmt.Errorf("Authentication failed: invalid credentials or certificate rejected by VPN server")

// Start launches OpenVPN using Wintun, attaches to its management console, and waits until connected.
// If authentication is rejected on a dual-capable VPNGate/SoftEther relay, it automatically retries once
// with the alternate auth mode (certificate-only vs guest vpn/vpn credentials).
func Start(rawOvpn, username, password string, dnsOverrides []string, bypassCIDRs []string, onExit func()) (*Runner, error) {
	return StartWithContext(context.Background(), rawOvpn, username, password, dnsOverrides, bypassCIDRs, onExit)
}

// StartWithContext behaves like Start but aborts immediately when ctx is cancelled.
func StartWithContext(ctx context.Context, rawOvpn, username, password string, dnsOverrides []string, bypassCIDRs []string, onExit func()) (*Runner, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("connection cancelled")
	}

	if remotes, isTcp := extractTcpRemotes(rawOvpn); isTcp && len(remotes) > 0 {
		errCh := make(chan error, len(remotes))
		dialer := net.Dialer{Timeout: 4500 * time.Millisecond}
		for _, ep := range remotes {
			go func(target string) {
				c, dialErr := dialer.DialContext(ctx, "tcp", target)
				if dialErr == nil {
					_ = c.Close()
				}
				errCh <- dialErr
			}(ep)
		}
		var reachable bool
		var lastDialErr error
		for i := 0; i < len(remotes); i++ {
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("connection cancelled")
			case dErr := <-errCh:
				if dErr == nil {
					reachable = true
					goto preflightDone
				}
				lastDialErr = dErr
			}
		}
	preflightDone:
		if !reachable {
			return nil, fmt.Errorf("VPN server is unreachable (%v)", lastDialErr)
		}
	}

	cleanUser := strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(username))
	cleanPass := strings.NewReplacer("\r", "", "\n", "").Replace(password)

	customCreds := cleanUser != "" && !strings.EqualFold(cleanUser, "vpn")
	useUserPass := HasActiveAuthUserPass(rawOvpn) || cleanUser != "" || strings.TrimSpace(cleanPass) != ""

	r, err := startAttempt(ctx, rawOvpn, cleanUser, cleanPass, useUserPass, dnsOverrides, bypassCIDRs, onExit)
	if err == nil {
		return r, nil
	}
	if ctx.Err() != nil {
		return nil, err
	}

	// Automatic auth-mode fallback for SoftEther / VPNGate relays whose server setting
	// disagrees with the static .ovpn template (#auth-user-pass vs embedded client cert).
	isAuthErr := err == errAuthFailed || strings.Contains(err.Error(), "AUTH_FAILED") || strings.Contains(err.Error(), "Authentication failed")
	if isAuthErr && !customCreds {
		altUseUserPass := !useUserPass
		if altUseUserPass || hasEmbeddedClientCert(rawOvpn) {
			log.Printf("[ovpn] primary auth mode (userpass=%v) rejected; retrying alternate mode (userpass=%v)...", useUserPass, altUseUserPass)
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("connection cancelled")
			case <-time.After(1200 * time.Millisecond):
			}
			altUser, altPass := "", ""
			if altUseUserPass {
				altUser, altPass = "vpn", "vpn"
			}
			if r2, err2 := startAttempt(ctx, rawOvpn, altUser, altPass, altUseUserPass, dnsOverrides, bypassCIDRs, onExit); err2 == nil {
				return r2, nil
			} else {
				return nil, err2
			}
		}
	}
	return nil, err
}

func startAttempt(ctx context.Context, rawOvpn, username, password string, useUserPass bool, dnsOverrides []string, bypassCIDRs []string, onExit func()) (*Runner, error) {
	ovpnExe, err := FindOpenVpnBinary()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(rawOvpn) == "" {
		return nil, fmt.Errorf("empty OpenVPN configuration")
	}

	mgmtPort, err := allocateFreeTCPPort()
	if err != nil {
		return nil, fmt.Errorf("mgmt port alloc: %w", err)
	}

	tmpDir, err := os.MkdirTemp("", "vortuvpn-ovpn-*")
	if err != nil {
		return nil, fmt.Errorf("mkdtemp: %w", err)
	}

	cleanUser := strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(username))
	cleanPass := strings.NewReplacer("\r", "", "\n", "").Replace(password)
	if useUserPass && cleanUser == "" && strings.TrimSpace(cleanPass) == "" {
		cleanUser = "vpn"
		cleanPass = "vpn"
	}

	authPath := ""
	if useUserPass && (cleanUser != "" || strings.TrimSpace(cleanPass) != "") {
		authPath = filepath.Join(tmpDir, "auth.txt")
		authContent := cleanUser + "\n" + cleanPass + "\n"
		if err := os.WriteFile(authPath, []byte(authContent), 0o600); err != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, err
		}
	}

	ovpnDir := filepath.Dir(ovpnExe)
	legacyPath := filepath.Join(ovpnDir, "ssl", "modules", "legacy.dll")
	_, legErr := os.Stat(legacyPath)
	hasLegacy := legErr == nil

	hasTap := false
	for _, l := range strings.Split(rawOvpn, "\n") {
		f := strings.Fields(strings.ToLower(strings.TrimSpace(l)))
		if len(f) >= 2 && f[0] == "dev" && f[1] == "tap" {
			hasTap = true
			break
		}
	}

	var tunAdapter *wintun.Adapter
	if !hasTap {
		adapterName := "VortuVPN-OVPN"
		if existing, err := wintun.OpenAdapter(adapterName); err == nil {
			_ = existing.Close()
		}
		ad, err := wintun.CreateAdapter(adapterName, "Wintun", nil)
		if err == nil {
			tunAdapter = ad
		} else {
			log.Printf("[ovpn] wintun.CreateAdapter notice: %v", err)
		}
	}

	sanitized := SanitizeConfig(rawOvpn, mgmtPort, authPath, hasLegacy, dnsOverrides)
	cfgPath := filepath.Join(tmpDir, "client.ovpn")
	if err := os.WriteFile(cfgPath, []byte(sanitized), 0o600); err != nil {
		if tunAdapter != nil {
			_ = tunAdapter.Close()
		}
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}

	cmd := exec.Command(ovpnExe, "--config", cfgPath)
	cmd.Dir = ovpnDir
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	if hasLegacy {
		cmd.Env = append(os.Environ(), "OPENSSL_MODULES="+filepath.Clean(filepath.Join(ovpnDir, "ssl", "modules")))
	}

	stdoutPipe, _ := cmd.StdoutPipe()
	stderrPipe, _ := cmd.StderrPipe()

	if err := cmd.Start(); err != nil {
		if tunAdapter != nil {
			_ = tunAdapter.Close()
		}
		_ = os.RemoveAll(tmpDir)
		return nil, fmt.Errorf("start openvpn.exe: %w", err)
	}

	r := &Runner{
		cmd:           cmd,
		wintunAdapter: tunAdapter,
		tempDir:       tmpDir,
		stats:         Stats{State: "Connecting"},
		doneCh:        make(chan struct{}),
		onExit:        onExit,
	}

	connectedCh := make(chan string, 8)
	var signalOnceMu sync.Mutex
	notified := false
	signalOnce := func(val string) {
		signalOnceMu.Lock()
		defer signalOnceMu.Unlock()
		if !notified {
			notified = true
			select {
			case connectedCh <- val:
			default:
			}
		}
	}

	// Drain stdout/stderr pipes cleanly BEFORE cmd.Wait() so pipe FDs are never closed mid-read.
	var drainWg sync.WaitGroup
	drain := func(tag string, pipe any) {
		defer drainWg.Done()
		if pipe == nil {
			return
		}
		if rd, ok := pipe.(interface{ Read([]byte) (int, error) }); ok {
			sc := bufio.NewScanner(rd)
			for sc.Scan() {
				line := sc.Text()
				if strings.Contains(line, "AUTH_FAILED") || strings.Contains(line, "ERROR") || strings.Contains(line, "FATAL") || strings.Contains(line, "Exiting due to fatal") {
					log.Printf("[%s] %s", tag, line)
					r.mu.Lock()
					if r.stats.LastError == "" || strings.Contains(line, "FATAL") || strings.Contains(line, "Exiting") {
						r.stats.LastError = line
					}
					r.mu.Unlock()
				}
				if strings.Contains(line, "AUTH_FAILED") {
					signalOnce("Authentication failed: invalid credentials or certificate rejected by VPN server")
				} else if strings.Contains(line, "Exiting due to fatal") {
					signalOnce(line)
				}
			}
		}
	}
	drainWg.Add(2)
	go drain("ovpn", stdoutPipe)
	go drain("ovpn:err", stderrPipe)

	go func() {
		drainWg.Wait()
		_ = cmd.Wait()
		r.closeOnce.Do(func() { close(r.doneCh) })
		var unexpectedDisconnect bool
		r.mu.Lock()
		if r.wintunAdapter != nil {
			_ = r.wintunAdapter.Close()
			r.wintunAdapter = nil
		}
		if strings.HasPrefix(r.stats.State, "Connecting") {
			r.stats.State = "Error"
			if r.stats.LastError == "" {
				r.stats.LastError = "openvpn process exited before connecting"
			}
		} else if r.stats.State == "Connected" {
			r.stats.State = "Disconnected"
			unexpectedDisconnect = true
		}
		cb := r.onExit
		r.mu.Unlock()
		if unexpectedDisconnect && cb != nil {
			go cb()
		}
	}()

	// Connect to management interface
	var mgmtConn net.Conn
	mgmtAddr := fmt.Sprintf("127.0.0.1:%d", mgmtPort)
	for i := 0; i < 30; i++ {
		select {
		case <-ctx.Done():
			_ = r.Stop()
			return nil, fmt.Errorf("connection cancelled")
		case <-r.doneCh:
			_ = r.Stop()
			return nil, fmt.Errorf("openvpn terminated early: %s", r.Stats().LastError)
		default:
		}
		c, dialErr := net.DialTimeout("tcp", mgmtAddr, 300*time.Millisecond)
		if dialErr == nil {
			mgmtConn = c
			break
		}
		select {
		case <-ctx.Done():
			_ = r.Stop()
			return nil, fmt.Errorf("connection cancelled")
		case <-time.After(150 * time.Millisecond):
		}
	}
	if mgmtConn == nil {
		_ = r.Stop()
		return nil, fmt.Errorf("timed out waiting for OpenVPN management interface")
	}

	r.mu.Lock()
	r.mgmt = mgmtConn
	r.mu.Unlock()

	go r.readManagementLoop(mgmtConn, signalOnce)

	_, _ = fmt.Fprintf(mgmtConn, "state on\r\nbytecount 1\r\nstate\r\n")

	select {
	case res := <-connectedCh:
		if res != "OK" {
			_ = r.Stop()
			if res == errAuthFailed.Error() {
				return nil, errAuthFailed
			}
			return nil, fmt.Errorf("%s", res)
		}
	case <-r.doneCh:
		msg := r.Stats().LastError
		_ = r.Stop()
		if msg == "" {
			msg = "openvpn disconnected during handshake"
		}
		return nil, fmt.Errorf("%s", msg)
	case <-ctx.Done():
		_ = r.Stop()
		return nil, fmt.Errorf("connection cancelled")
	case <-time.After(24 * time.Second):
		curSt := r.Stats().State
		_ = r.Stop()
		return nil, fmt.Errorf("OpenVPN connection timed out after 24s (%s)", curSt)
	}

	st := r.Stats()
	r.applyBypassRoutesAndFindLuid(st.TunnelIPv4, bypassCIDRs)
	log.Printf("OpenVPN connected: tunIP=%s remote=%s tunLUID=%d", st.TunnelIPv4, st.RemoteIP, r.TunLUID())
	return r, nil
}

func (r *Runner) handleStateLine(rawState string, signalOnce func(string)) {
	parts := strings.Split(rawState, ",")
	if len(parts) < 2 {
		return
	}
	stateName := parts[1]
	r.mu.Lock()
	defer r.mu.Unlock()
	switch stateName {
	case "CONNECTED":
		statusWord := ""
		if len(parts) >= 3 {
			statusWord = parts[2]
		}
		if statusWord == "SUCCESS" || statusWord == "" {
			r.stats.State = "Connected"
			r.stats.ConnectedSinceUnix = time.Now().Unix()
			if len(parts) >= 4 && parts[3] != "" {
				r.stats.TunnelIPv4 = parts[3] + "/32"
			}
			if len(parts) >= 5 && parts[4] != "" {
				r.stats.RemoteIP = parts[4]
			}
			signalOnce("OK")
		}
	case "EXITING":
		reason := "exiting"
		if len(parts) >= 3 {
			reason = parts[2]
		}
		if strings.HasPrefix(r.stats.State, "Connecting") {
			r.stats.State = "Error"
			r.stats.LastError = "OpenVPN exiting: " + reason
			signalOnce(r.stats.LastError)
		}
	case "RECONNECTING":
		reason := "reconnecting"
		if len(parts) >= 3 {
			reason = parts[2]
		}
		r.stats.LastError = "Reconnecting: " + reason
	case "WAIT", "TCP_CONNECT", "AUTH", "GET_CONFIG", "ASSIGN_IP", "ADD_ROUTES":
		r.stats.State = "Connecting (" + stateName + ")"
	}
}

func (r *Runner) readManagementLoop(conn net.Conn, signalOnce func(string)) {
	sc := bufio.NewScanner(conn)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, ">HOLD:") {
			_, _ = fmt.Fprintf(conn, "hold release\r\n")
		} else if strings.HasPrefix(line, ">STATE:") {
			r.handleStateLine(strings.TrimPrefix(line, ">STATE:"), signalOnce)
		} else if len(line) > 0 && line[0] >= '0' && line[0] <= '9' && strings.Contains(line, ",") {
			r.handleStateLine(line, signalOnce)
		} else if strings.HasPrefix(line, ">BYTECOUNT:") {
			vals := strings.Split(strings.TrimPrefix(line, ">BYTECOUNT:"), ",")
			if len(vals) == 2 {
				rx, err1 := strconv.ParseUint(vals[0], 10, 64)
				tx, err2 := strconv.ParseUint(vals[1], 10, 64)
				if err1 == nil && err2 == nil {
					now := time.Now()
					r.mu.Lock()
					if !r.prevAt.IsZero() {
						dt := now.Sub(r.prevAt).Seconds()
						if dt >= 0.25 {
							if rx >= r.prevRx {
								r.stats.RxBps = float64(rx-r.prevRx) / dt
							}
							if tx >= r.prevTx {
								r.stats.TxBps = float64(tx-r.prevTx) / dt
							}
							r.prevRx = rx
							r.prevTx = tx
							r.prevAt = now
						}
					} else {
						r.prevAt = now
						r.prevRx = rx
						r.prevTx = tx
					}
					r.stats.RxBytes = rx
					r.stats.TxBytes = tx
					r.mu.Unlock()
				}
			}
		}
	}

	r.mu.Lock()
	errLine := r.stats.LastError
	state := r.stats.State
	r.mu.Unlock()
	if errLine == "" {
		errLine = fmt.Sprintf("OpenVPN disconnected during handshake (state: %s)", state)
	}
	signalOnce(errLine)
}

// FilterNonOverlappingBypassCIDRs parses IPv4 bypass prefixes while skipping any CIDR
// that overlaps the assigned OpenVPN tunnel IP (e.g. 10.0.0.0/8 vs 10.8.0.6/32).
func FilterNonOverlappingBypassCIDRs(tunCIDR string, bypassCIDRs []string) []netip.Prefix {
	tunIPStr := strings.Split(strings.TrimSpace(tunCIDR), "/")[0]
	tunAddr, tunErr := netip.ParseAddr(tunIPStr)
	hasTun := tunErr == nil && tunAddr.Is4()

	var filtered []netip.Prefix
	seen := make(map[netip.Prefix]bool)
	for _, raw := range bypassCIDRs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !pfx.Addr().Is4() {
			continue
		}
		pfx = pfx.Masked()
		if hasTun && pfx.Contains(tunAddr) {
			continue
		}
		if !seen[pfx] {
			seen[pfx] = true
			filtered = append(filtered, pfx)
		}
	}
	return filtered
}

func (r *Runner) applyBypassRoutesAndFindLuid(tunCIDR string, bypassCIDRs []string) {
	tunIPStr := strings.Split(tunCIDR, "/")[0]
	tunAddr, err := netip.ParseAddr(tunIPStr)
	hasTunAddr := err == nil && tunAddr.Is4()
	for attempt := 0; attempt < 16; attempt++ {
		if ifaces, aErr := winipcfg.GetAdaptersAddresses(windows.AF_INET, winipcfg.GAAFlagIncludeAllInterfaces); aErr == nil {
			var nameFallback uint64
		findTunLoop:
			for _, ifc := range ifaces {
				if strings.EqualFold(ifc.FriendlyName(), "VortuVPN-OVPN") {
					nameFallback = uint64(ifc.LUID)
				}
				if hasTunAddr {
					for ua := ifc.FirstUnicastAddress; ua != nil; ua = ua.Next {
						ip, ok := netip.AddrFromSlice(ua.Address.IP())
						if ok && ip == tunAddr {
							r.mu.Lock()
							r.tunLUID = uint64(ifc.LUID)
							r.mu.Unlock()
							break findTunLoop
						}
					}
				}
			}
			if r.TunLUID() == 0 && nameFallback != 0 && attempt >= 4 {
				r.mu.Lock()
				r.tunLUID = nameFallback
				r.mu.Unlock()
			}
		}
		if r.TunLUID() != 0 {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}

	if luid := r.TunLUID(); luid != 0 {
		if ipif, mErr := winipcfg.LUID(luid).IPInterface(windows.AF_INET); mErr == nil {
			ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
			ipif.DadTransmits = 0
			ipif.UseAutomaticMetric = false
			ipif.Metric = 0
			// Align IPv4 interface MTU with OpenVPN mssfix (1360) so QUIC/HTTP3 UDP packets
			// and large TLS records do not blackhole inside encapsulated tunnels.
			if ipif.NLMTU == 0 || ipif.NLMTU > 1360 {
				ipif.NLMTU = 1360
			}
			_ = ipif.Set()
		}
	}

	filtered := FilterNonOverlappingBypassCIDRs(tunCIDR, bypassCIDRs)
	if len(filtered) > 0 {
		origLUID, origNextHop, gErr := netcfg.FindDefaultGateway(winipcfg.LUID(r.TunLUID()))
		if gErr == nil {
			st := &netcfg.AppliedState{
				OrigGatewayLUID: origLUID,
				OrigNextHop:     origNextHop,
			}
			for _, pfx := range filtered {
				_ = origLUID.DeleteRoute(pfx, origNextHop)
				if err := origLUID.AddRoute(pfx, origNextHop, 1); err == nil {
					st.PinnedRoutes = append(st.PinnedRoutes, pfx)
				}
			}
			r.mu.Lock()
			r.bypassState = st
			r.mu.Unlock()
		}
	}
}

func (r *Runner) TunLUID() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tunLUID
}

func (r *Runner) Stats() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stats
}

func (r *Runner) Stop() error {
	r.stopOnce.Do(func() {
		r.mu.Lock()
		mgmt := r.mgmt
		cmd := r.cmd
		tmpDir := r.tempDir
		bypass := r.bypassState
		r.mgmt = nil
		r.cmd = nil
		r.tempDir = ""
		r.bypassState = nil
		r.onExit = nil
		r.mu.Unlock()

		if bypass != nil {
			for _, pfx := range bypass.PinnedRoutes {
				_ = bypass.OrigGatewayLUID.DeleteRoute(pfx, bypass.OrigNextHop)
			}
		}

		if mgmt != nil {
			_, _ = fmt.Fprintf(mgmt, "signal SIGTERM\n")
			_ = mgmt.Close()
		}

		if cmd != nil && cmd.Process != nil {
			select {
			case <-r.doneCh:
			case <-time.After(2500 * time.Millisecond):
				_ = cmd.Process.Kill()
				select {
				case <-r.doneCh:
				case <-time.After(1 * time.Second):
				}
			}
		}

		if tmpDir != "" {
			_ = os.RemoveAll(tmpDir)
		}

		r.mu.Lock()
		if r.wintunAdapter != nil {
			_ = r.wintunAdapter.Close()
			r.wintunAdapter = nil
		}
		r.mu.Unlock()
	})
	return nil
}
