//go:build windows

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/vortuvpn/engine/internal/ipc"
	"github.com/vortuvpn/engine/internal/netcfg"
	"github.com/vortuvpn/engine/internal/ovpn"
	"github.com/vortuvpn/engine/internal/proxy"
	"github.com/vortuvpn/engine/internal/shield"
	"github.com/vortuvpn/engine/internal/wfp"
	"github.com/vortuvpn/engine/internal/wg"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type Engine struct {
	opMu               sync.Mutex
	mu                 sync.Mutex
	state              string
	protocol           string
	profileName        string
	adapterName        string
	tunnelIPv4         string
	endpoint           string
	endpointResolvedIP string
	mtu                int
	connectedSinceUnix int64
	obfsActive         bool
	runningAsService   bool
	isElevated         bool
	externalDisconnect bool
	allowLan           bool
	bypassDomains      []string
	blockedExes        []string
	vpnOnlyExes        []string
	lastError          string

	tunDev     tun.Device
	wgDev      *device.Device
	ovpnRunner *ovpn.Runner
	netState   *netcfg.AppliedState
	tunLUID    uint64
	localProxy *proxy.LocalProxy
	shield     *shield.Blocklist
	dnsProxy   *shield.DnsProxy

	catalog            []ipc.CatalogEntry
	requestedProfileID string
	lastPipePollAt     time.Time
	connectCancel      context.CancelFunc

	prevSampleAt time.Time
	prevRxBytes  uint64
	prevTxBytes  uint64
	lastRxBps    float64
	lastTxBps    float64
}

func NewEngine(isService bool) *Engine {
	elevated := isService || windows.GetCurrentProcessToken().IsElevated()
	return &Engine{
		state:            "Disconnected",
		adapterName:      "VortuVPN0",
		runningAsService: isService,
		isElevated:       elevated,
		allowLan:         true,
		shield:           shield.NewBlocklist(),
	}
}

func resolveBypassDomainCIDRs(domains []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, raw := range domains {
		d := strings.TrimSpace(strings.TrimPrefix(raw, "*."))
		if d == "" {
			continue
		}
		if ip := net.ParseIP(d); ip != nil && ip.To4() != nil {
			cidr := ip.To4().String() + "/32"
			if !seen[cidr] {
				seen[cidr] = true
				out = append(out, cidr)
			}
			continue
		}
		ips, err := net.LookupIP(d)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			if v4 := ip.To4(); v4 != nil {
				cidr := v4.String() + "/32"
				if !seen[cidr] {
					seen[cidr] = true
					out = append(out, cidr)
				}
			}
		}
	}
	return out
}

const warpKnownPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

func waitForHandshake(dev *device.Device, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if raw, err := dev.IpcGet(); err == nil {
			st := wg.ParseUAPIStats(raw)
			if st.LastHandshakeUnix > 0 {
				return true
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func (e *Engine) cancelInflightConnect() {
	e.mu.Lock()
	cancel := e.connectCancel
	e.connectCancel = nil
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (e *Engine) Connect(cfg ipc.ConnectConfig) (ipc.TunnelStatus, error) {
	e.cancelInflightConnect()
	e.opMu.Lock()
	defer e.opMu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())

	e.mu.Lock()
	e.connectCancel = cancel
	e.requestedProfileID = ""
	if e.wgDev != nil || e.ovpnRunner != nil {
		e.disconnectLocked()
	}

	e.allowLan = cfg.BypassLan
	if e.localProxy != nil {
		e.localProxy.SetAllowLAN(cfg.BypassLan)
	}
	if e.shield != nil {
		e.shield.SetEnabled(cfg.ShieldEnabled)
	}

	if strings.EqualFold(strings.TrimSpace(cfg.Protocol), "openvpn") || strings.TrimSpace(cfg.OvpnConfig) != "" {
		defer e.cancelInflightConnect()
		return e.connectOpenVpn(ctx, cfg)
	}
	defer e.cancelInflightConnect()

	if strings.TrimSpace(cfg.AdapterName) == "" {
		cfg.AdapterName = "VortuVPN0"
	}
	if cfg.MTU <= 0 {
		cfg.MTU = 1380
	}
	if cfg.PersistentKeepalive <= 0 {
		cfg.PersistentKeepalive = 25
	}

	e.state = "Connecting"
	e.protocol = "WireGuard"
	e.profileName = cfg.ProfileName
	e.adapterName = cfg.AdapterName
	e.tunnelIPv4 = cfg.AddressCIDR
	e.endpoint = cfg.Endpoint
	e.mtu = cfg.MTU
	e.obfsActive = strings.TrimSpace(cfg.ObfsKey) != ""
	e.externalDisconnect = false
	e.bypassDomains = append([]string(nil), cfg.BypassDomains...)
	e.lastError = ""
	e.mu.Unlock()

	epIP, epIPPort, err := wg.ResolveEndpoint(cfg.Endpoint)
	if err != nil {
		e.mu.Lock()
		e.state = "Error"
		e.lastError = err.Error()
		st := e.statusLocked()
		e.mu.Unlock()
		return st, err
	}

	uapiStr, err := wg.BuildClientUAPI(wg.UAPIConfig{
		PrivateKeyB64:       cfg.PrivateKey,
		PeerPublicKeyB64:    cfg.PeerPublicKey,
		PresharedKeyB64:     cfg.PresharedKey,
		EndpointIPPort:      epIPPort,
		AllowedIPs:          cfg.AllowedIPs,
		PersistentKeepalive: cfg.PersistentKeepalive,
	})
	if err != nil {
		e.mu.Lock()
		e.state = "Error"
		e.lastError = err.Error()
		st := e.statusLocked()
		e.mu.Unlock()
		return st, err
	}

	tunDev, err := tun.CreateTUN(cfg.AdapterName, cfg.MTU)
	if err != nil {
		e.mu.Lock()
		e.state = "Error"
		e.lastError = err.Error()
		st := e.statusLocked()
		e.mu.Unlock()
		return st, fmt.Errorf("CreateTUN(%s): %w (make sure wintun.dll is adjacent and daemon is elevated/service)", cfg.AdapterName, err)
	}

	nativeTun, ok := tunDev.(*tun.NativeTun)
	if !ok {
		_ = tunDev.Close()
		err := fmt.Errorf("unexpected tun device type %T", tunDev)
		e.mu.Lock()
		e.state = "Error"
		e.lastError = err.Error()
		st := e.statusLocked()
		e.mu.Unlock()
		return st, err
	}

	logger := device.NewLogger(device.LogLevelError, "[wg] ")
	bind := wg.NewObfsBind(cfg.ObfsKey)
	wgDev := device.NewDevice(tunDev, bind, logger)

	if err := wgDev.IpcSet(uapiStr); err != nil {
		wgDev.Close()
		_ = tunDev.Close()
		e.mu.Lock()
		e.state = "Error"
		e.lastError = err.Error()
		st := e.statusLocked()
		e.mu.Unlock()
		return st, fmt.Errorf("IpcSet: %w", err)
	}
	if err := wgDev.Up(); err != nil {
		wgDev.Close()
		_ = tunDev.Close()
		e.mu.Lock()
		e.state = "Error"
		e.lastError = err.Error()
		st := e.statusLocked()
		e.mu.Unlock()
		return st, fmt.Errorf("wgDev.Up: %w", err)
	}

	finalEndpoint := cfg.Endpoint
	// Verify real WireGuard Noise_IK handshake BEFORE hijacking Windows default routes.
	if !waitForHandshake(wgDev, 2800*time.Millisecond) {
		isWarp := cfg.PeerPublicKey == warpKnownPublicKey && strings.TrimSpace(cfg.ObfsKey) == ""
		failoverOK := false
		if isWarp {
			log.Printf("WARP endpoint %s did not reply to handshake; scanning working Cloudflare ingress...", epIPPort)
			cands := wg.ScanWorkingWarpEndpoints(cfg.PrivateKey, cfg.PeerPublicKey, []string{cfg.Endpoint}, 5)
			for _, cand := range cands {
				newEP := cand.Endpoint
				newIP, newIPPort, rErr := wg.ResolveEndpoint(newEP)
				if rErr != nil {
					continue
				}
				newUapi, uErr := wg.BuildClientUAPI(wg.UAPIConfig{
					PrivateKeyB64:       cfg.PrivateKey,
					PeerPublicKeyB64:    cfg.PeerPublicKey,
					PresharedKeyB64:     cfg.PresharedKey,
					EndpointIPPort:      newIPPort,
					AllowedIPs:          cfg.AllowedIPs,
					PersistentKeepalive: cfg.PersistentKeepalive,
				})
				if uErr != nil || wgDev.IpcSet(newUapi) != nil {
					continue
				}
				if waitForHandshake(wgDev, 2600*time.Millisecond) {
					log.Printf("Auto-failover handshake succeeded via %s (%.1f ms)", newIPPort, cand.LatencyMs)
					epIP = newIP
					epIPPort = newIPPort
					finalEndpoint = newEP
					failoverOK = true
					break
				}
			}
		}
		if !failoverOK {
			wgDev.Close()
			_ = tunDev.Close()
			e.mu.Lock()
			e.state = "Error"
			e.lastError = fmt.Sprintf("handshake timed out with %s (0 rx from peer; UDP blocked or server unreachable)", epIPPort)
			st := e.statusLocked()
			e.mu.Unlock()
			return st, fmt.Errorf("%s", st.LastError)
		}
	}

	allBypass := append([]string(nil), cfg.BypassCIDRs...)
	if len(cfg.BypassDomains) > 0 {
		allBypass = append(allBypass, resolveBypassDomainCIDRs(cfg.BypassDomains)...)
	}

	e.mu.Lock()
	effectiveDNS := e.prepareDnsWithShieldLocked(cfg.DNS)
	e.mu.Unlock()

	netState, err := netcfg.ConfigureTunnel(
		nativeTun.LUID(),
		cfg.AddressCIDR,
		cfg.AddressV6CIDR,
		epIP,
		effectiveDNS,
		cfg.AllowedIPs,
		allBypass,
		cfg.MTU,
	)
	if err != nil {
		e.mu.Lock()
		e.stopDnsProxyLocked()
		wgDev.Close()
		_ = tunDev.Close()
		e.state = "Error"
		e.lastError = err.Error()
		st := e.statusLocked()
		e.mu.Unlock()
		return st, fmt.Errorf("ConfigureTunnel: %w", err)
	}

	e.mu.Lock()
	e.endpoint = finalEndpoint
	e.endpointResolvedIP = epIP
	e.tunLUID = nativeTun.LUID()

	if cfg.KillSwitch {
		epPort := parseEndpointPort(epIPPort, 51820)
		if err := wfp.EnableKillSwitch(epIP, epPort, e.tunLUID, e.allowLan); err != nil {
			log.Printf("WFP kill-switch warning (fallback to netsh available in client): %v", err)
		} else {
			log.Printf("Native C WFP Kill-Switch armed (endpoint=%s:%d, tunLUID=%d, allowLan=%v)", epIP, epPort, e.tunLUID, e.allowLan)
		}
	} else {
		_ = wfp.DisableKillSwitch()
	}

	if len(e.blockedExes) > 0 || len(e.vpnOnlyExes) > 0 {
		if agErr := wfp.ApplyAppGuard(e.blockedExes, e.vpnOnlyExes, e.tunLUID, true); agErr != nil {
			log.Printf("App Guard WFP warning: %v", agErr)
		}
	}

	e.tunDev = tunDev
	e.wgDev = wgDev
	e.netState = netState
	e.state = "Connected"
	e.connectedSinceUnix = time.Now().Unix()
	e.prevSampleAt = time.Now()
	e.prevRxBytes = 0
	e.prevTxBytes = 0
	e.lastRxBps = 0
	e.lastTxBps = 0
	st := e.statusLocked()
	e.mu.Unlock()

	log.Printf("Tunnel connected: profile=%s adapter=%s ip=%s endpoint=%s mtu=%d obfs=%v bypassDomains=%d wfp=%v",
		cfg.ProfileName, cfg.AdapterName, cfg.AddressCIDR, epIPPort, cfg.MTU, e.obfsActive, len(cfg.BypassDomains), wfp.IsActive())

	go func(adapter string, killSwitch bool) {
		time.Sleep(200 * time.Millisecond)
		t0 := time.Now()
		c, dialErr := net.DialTimeout("tcp", "1.1.1.1:443", 3*time.Second)
		if dialErr != nil {
			log.Printf("[WARN] Post-connect OS data-plane check to 1.1.1.1:443 failed (adapter=%s killswitch=%v): %v", adapter, killSwitch, dialErr)
			return
		}
		_ = c.Close()
		log.Printf("Post-connect OS data-plane check to 1.1.1.1:443 succeeded in %v (adapter=%s)", time.Since(t0), adapter)
	}(cfg.AdapterName, cfg.KillSwitch)

	return st, nil
}

// connectOpenVpn must be called with e.opMu held and e.mu held; it releases e.mu during
// blocking DNS resolution and OpenVPN handshake so status polls remain responsive.
func (e *Engine) connectOpenVpn(ctx context.Context, cfg ipc.ConnectConfig) (ipc.TunnelStatus, error) {
	e.state = "Connecting"
	e.protocol = "OpenVPN"
	e.profileName = cfg.ProfileName
	e.adapterName = "OpenVPN-Wintun"
	e.tunnelIPv4 = "-"
	e.endpoint = cfg.Endpoint
	e.mtu = 1500
	e.obfsActive = false
	e.externalDisconnect = false
	e.bypassDomains = append([]string(nil), cfg.BypassDomains...)
	e.lastError = ""

	effectiveDNS := e.prepareDnsWithShieldLocked(cfg.DNS)
	e.mu.Unlock()

	allBypass := append([]string(nil), cfg.BypassCIDRs...)
	if len(cfg.BypassDomains) > 0 {
		allBypass = append(allBypass, resolveBypassDomainCIDRs(cfg.BypassDomains)...)
	}

	runner, err := ovpn.StartWithContext(ctx, cfg.OvpnConfig, cfg.OvpnUsername, cfg.OvpnPassword, effectiveDNS, allBypass, func() {
		e.Disconnect()
	})
	if err != nil {
		e.mu.Lock()
		e.stopDnsProxyLocked()
		e.state = "Error"
		e.lastError = err.Error()
		st := e.statusLocked()
		e.mu.Unlock()
		return st, err
	}

	rStats := runner.Stats()
	tunLuid := runner.TunLUID()

	e.mu.Lock()

	e.ovpnRunner = runner
	e.state = "Connected"
	e.tunnelIPv4 = rStats.TunnelIPv4
	e.endpointResolvedIP = rStats.RemoteIP
	e.tunLUID = tunLuid
	e.connectedSinceUnix = rStats.ConnectedSinceUnix
	if e.connectedSinceUnix == 0 {
		e.connectedSinceUnix = time.Now().Unix()
	}

	if cfg.KillSwitch && e.endpointResolvedIP != "" && e.tunLUID != 0 {
		epPort := parseEndpointPort(cfg.Endpoint, 1194)
		if kErr := wfp.EnableKillSwitch(e.endpointResolvedIP, epPort, e.tunLUID, e.allowLan); kErr != nil {
			log.Printf("OpenVPN WFP kill-switch warning: %v", kErr)
		}
	} else {
		_ = wfp.DisableKillSwitch()
	}

	if len(e.blockedExes) > 0 || len(e.vpnOnlyExes) > 0 {
		if agErr := wfp.ApplyAppGuard(e.blockedExes, e.vpnOnlyExes, e.tunLUID, true); agErr != nil {
			log.Printf("OpenVPN App Guard WFP warning: %v", agErr)
		}
	}

	st := e.statusLocked()
	e.mu.Unlock()

	// Verify real data-plane internet egress over the OpenVPN tunnel so zombie relays
	// (TLS connected, 0 outbound internet) are rejected and auto-replaced immediately.
	if err := verifyTunnelDataPlane(ctx, 4*time.Second); err != nil {
		e.mu.Lock()
		e.disconnectLocked()
		e.state = "Error"
		e.lastError = err.Error()
		errSt := e.statusLocked()
		e.mu.Unlock()
		return errSt, err
	}

	return st, nil
}

func verifyTunnelDataPlane(ctx context.Context, timeout time.Duration) error {
	select {
	case <-ctx.Done():
		return fmt.Errorf("connection cancelled")
	case <-time.After(250 * time.Millisecond):
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	targets := []string{"1.1.1.1:443", "8.8.8.8:443"}
	resCh := make(chan error, len(targets))
	dialer := net.Dialer{Timeout: timeout}
	for _, t := range targets {
		go func(addr string) {
			c, err := dialer.DialContext(probeCtx, "tcp", addr)
			if err == nil {
				_ = c.Close()
			}
			resCh <- err
		}(t)
	}

	var lastErr error
	for i := 0; i < len(targets); i++ {
		select {
		case <-ctx.Done():
			return fmt.Errorf("connection cancelled")
		case err := <-resCh:
			if err == nil {
				return nil
			}
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("timeout")
	}
	return fmt.Errorf("OpenVPN relay dropped internet traffic (data-plane check failed: %v)", lastErr)
}

func (e *Engine) Disconnect() ipc.TunnelStatus {
	e.cancelInflightConnect()
	e.opMu.Lock()
	defer e.opMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.externalDisconnect = false
	e.disconnectLocked()
	return e.statusLocked()
}

func (e *Engine) prepareDnsWithShieldLocked(dnsList []string) []string {
	e.stopDnsProxyLocked()
	if e.shield == nil || !e.shield.IsEnabled() {
		return dnsList
	}
	var upstreams []string
	seen := make(map[string]bool)
	for _, s := range dnsList {
		if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil && ip.To4() != nil && !ip.IsLoopback() {
			str := ip.To4().String()
			if !seen[str] {
				seen[str] = true
				upstreams = append(upstreams, str)
			}
		}
	}
	for _, fb := range []string{"1.1.1.1", "8.8.8.8", "1.0.0.1"} {
		if !seen[fb] {
			seen[fb] = true
			upstreams = append(upstreams, fb)
		}
	}
	dp, err := shield.StartDnsProxyWithUpstreams("127.0.0.53:53", upstreams, e.shield)
	if err != nil {
		log.Printf("DNS Threat Shield warning (using upstream %v directly): %v", upstreams, err)
		return dnsList
	}
	e.dnsProxy = dp
	log.Printf("Local DNS Threat Shield active on %s -> upstreams %v", dp.Addr(), upstreams)
	return []string{"127.0.0.53"}
}

func (e *Engine) stopDnsProxyLocked() {
	if e.dnsProxy != nil {
		_ = e.dnsProxy.Close()
		e.dnsProxy = nil
	}
}

func (e *Engine) SetAppGuard(blocked []string, vpnOnly []string) (ipc.TunnelStatus, error) {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.blockedExes = append([]string(nil), blocked...)
	e.vpnOnlyExes = append([]string(nil), vpnOnly...)
	connected := e.state == "Connected"
	err := wfp.ApplyAppGuard(e.blockedExes, e.vpnOnlyExes, e.tunLUID, connected)
	return e.statusLocked(), err
}

func (e *Engine) SetBypassLan(allow bool) (ipc.TunnelStatus, error) {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.allowLan = allow
	if e.localProxy != nil {
		e.localProxy.SetAllowLAN(allow)
	}
	if e.state == "Connected" && wfp.IsActive() && e.endpointResolvedIP != "" && e.tunLUID != 0 {
		fallbackPort := uint16(51820)
		if strings.EqualFold(e.protocol, "OpenVPN") {
			fallbackPort = 1194
		}
		epPort := parseEndpointPort(e.endpoint, fallbackPort)
		if err := wfp.EnableKillSwitch(e.endpointResolvedIP, epPort, e.tunLUID, e.allowLan); err != nil {
			return e.statusLocked(), err
		}
	}
	return e.statusLocked(), nil
}

func (e *Engine) SetKillSwitch(enable bool) (ipc.TunnelStatus, error) {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if !enable {
		err := wfp.DisableKillSwitch()
		return e.statusLocked(), err
	}
	if e.state != "Connected" || e.endpointResolvedIP == "" || e.tunLUID == 0 {
		return e.statusLocked(), fmt.Errorf("tunnel must be connected before arming kill-switch")
	}
	fallbackPort := uint16(51820)
	if strings.EqualFold(e.protocol, "OpenVPN") {
		fallbackPort = 1194
	}
	epPort := parseEndpointPort(e.endpoint, fallbackPort)
	err := wfp.EnableKillSwitch(e.endpointResolvedIP, epPort, e.tunLUID, e.allowLan)
	return e.statusLocked(), err
}

func (e *Engine) DisconnectExternal() ipc.TunnelStatus {
	e.cancelInflightConnect()
	e.opMu.Lock()
	defer e.opMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.disconnectLocked()
	e.externalDisconnect = true
	return e.statusLocked()
}

func (e *Engine) disconnectLocked() {
	e.stopDnsProxyLocked()
	if err := wfp.DisableKillSwitch(); err != nil {
		log.Printf("WFP DisableKillSwitch warning: %v", err)
	}
	if e.ovpnRunner != nil {
		_ = e.ovpnRunner.Stop()
		e.ovpnRunner = nil
	}
	if e.netState != nil {
		e.netState.Cleanup()
		e.netState = nil
	}
	if e.wgDev != nil {
		e.wgDev.Close()
		e.wgDev = nil
	}
	if e.tunDev != nil {
		_ = e.tunDev.Close()
		e.tunDev = nil
	}
	e.state = "Disconnected"
	e.protocol = ""
	e.endpointResolvedIP = ""
	e.tunLUID = 0
	e.connectedSinceUnix = 0
	e.obfsActive = false
	e.bypassDomains = nil
	e.lastError = ""
	e.lastRxBps = 0
	e.lastTxBps = 0
	if len(e.blockedExes) > 0 || len(e.vpnOnlyExes) > 0 {
		if agErr := wfp.ApplyAppGuard(e.blockedExes, e.vpnOnlyExes, 0, false); agErr != nil {
			log.Printf("App Guard re-arm warning on disconnect: %v", agErr)
		}
	}
	go func() {
		cmd := exec.Command("ipconfig", "/flushdns")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = cmd.Run()
	}()
	log.Printf("Tunnel disconnected cleanly (WFP active=%v).", wfp.IsActive())
}

func (e *Engine) Status() ipc.TunnelStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.statusLocked()
}

func (e *Engine) statusLocked() ipc.TunnelStatus {
	agCount := wfp.AppGuardFilterCount()
	var shStats shield.Stats
	if e.shield != nil {
		shStats = e.shield.Stats()
	}
	st := ipc.TunnelStatus{
		State:               e.state,
		Protocol:            e.protocol,
		ProfileName:         e.profileName,
		AdapterName:         e.adapterName,
		TunnelIPv4:          e.tunnelIPv4,
		Endpoint:            e.endpoint,
		EndpointResolvedIP:  e.endpointResolvedIP,
		MTU:                 e.mtu,
		ConnectedSinceUnix:  e.connectedSinceUnix,
		WfpKillSwitchActive: wfp.IsActive(),
		AllowLan:            e.allowLan,
		AppGuardActive:      agCount > 0,
		AppGuardFilterCount: agCount,
		ShieldEnabled:       shStats.Enabled,
		ShieldBlockedHits:   shStats.BlockedHits,
		ShieldRuleCount:     shStats.BuiltInRuleCount + shStats.CustomRuleCount,
		ObfsActive:          e.obfsActive,
		RunningAsService:    e.runningAsService,
		IsElevated:          e.isElevated,
		ExternalDisconnect:  e.externalDisconnect,
		RequestedProfileID:  e.requestedProfileID,
		BypassDomains:       append([]string(nil), e.bypassDomains...),
		LastError:           e.lastError,
	}

	if e.localProxy != nil {
		ps := e.localProxy.Stats()
		st.ProxyPort = ps.Port
		st.ProxyActiveConns = ps.ActiveConns
		st.ProxyRxBytes = ps.RxBytes
		st.ProxyTxBytes = ps.TxBytes
	}

	if e.ovpnRunner != nil {
		ost := e.ovpnRunner.Stats()
		st.State = ost.State
		st.RxBytes = ost.RxBytes
		st.TxBytes = ost.TxBytes
		st.RxBps = ost.RxBps
		st.TxBps = ost.TxBps
		if ost.TunnelIPv4 != "" {
			st.TunnelIPv4 = ost.TunnelIPv4
		}
		if ost.LastError != "" {
			st.LastError = ost.LastError
		}
	} else if e.wgDev != nil {
		if raw, err := e.wgDev.IpcGet(); err == nil {
			stats := wg.ParseUAPIStats(raw)
			st.RxBytes = stats.RxBytes
			st.TxBytes = stats.TxBytes
			st.LastHandshakeUnix = stats.LastHandshakeUnix

			now := time.Now()
			if !e.prevSampleAt.IsZero() {
				dt := now.Sub(e.prevSampleAt).Seconds()
				if dt >= 0.25 {
					if stats.RxBytes >= e.prevRxBytes {
						e.lastRxBps = float64(stats.RxBytes-e.prevRxBytes) / dt
					}
					if stats.TxBytes >= e.prevTxBytes {
						e.lastTxBps = float64(stats.TxBytes-e.prevTxBytes) / dt
					}
					e.prevRxBytes = stats.RxBytes
					e.prevTxBytes = stats.TxBytes
					e.prevSampleAt = now
				}
			} else {
				e.prevSampleAt = now
				e.prevRxBytes = stats.RxBytes
				e.prevTxBytes = stats.TxBytes
			}
			st.RxBps = e.lastRxBps
			st.TxBps = e.lastTxBps
		}
	}
	return st
}

func parseEndpointPort(ipPort string, fallback uint16) uint16 {
	_, portStr, err := net.SplitHostPort(ipPort)
	if err != nil {
		return fallback
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p == 0 {
		return fallback
	}
	return uint16(p)
}

func handleProbe(params map[string]any) ipc.ProbeResult {
	host, _ := params["host"].(string)
	if host == "" {
		host = "1.1.1.1"
	}
	port := 443
	if p, ok := params["port"].(float64); ok && p > 0 {
		port = int(p)
	}
	target := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	t0 := time.Now()
	c, err := net.DialTimeout("tcp4", target, 2500*time.Millisecond)
	if err != nil {
		return ipc.ProbeResult{TargetHost: target, Reachable: false, Error: err.Error()}
	}
	_ = c.Close()
	return ipc.ProbeResult{
		TargetHost: target,
		Reachable:  true,
		LatencyMs:  float64(time.Since(t0).Microseconds()) / 1000.0,
	}
}

func startExtensionBridge(engine *Engine) *http.Server {
	mux := http.NewServeMux()
	isAllowedOrigin := func(origin string) bool {
		if origin == "" {
			return true
		}
		return strings.HasPrefix(origin, "chrome-extension://") ||
			strings.HasPrefix(origin, "moz-extension://") ||
			strings.HasPrefix(origin, "extension://")
	}

	isLoopbackHost := func(hostHdr string) bool {
		h := strings.ToLower(strings.TrimSpace(hostHdr))
		return h == "127.0.0.1:10809" || h == "localhost:10809" || h == "[::1]:10809"
	}

	wrap := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !isLoopbackHost(r.Host) {
				http.Error(w, "forbidden host", http.StatusForbidden)
				return
			}
			origin := r.Header.Get("Origin")
			if !isAllowedOrigin(origin) {
				http.Error(w, "forbidden origin", http.StatusForbidden)
				return
			}
			if origin != "" {
				w.Header().Set("Access-Control-Allow-Origin", origin)
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-VortuVPN-Extension")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next(w, r)
		}
	}

	mux.HandleFunc("/api/status", wrap(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(engine.Status())
	}))

	mux.HandleFunc("/api/disconnect", wrap(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		origin := r.Header.Get("Origin")
		if origin == "" && r.Header.Get("X-VortuVPN-Extension") != "1" {
			http.Error(w, "missing extension header", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(engine.DisconnectExternal())
	}))

	mux.HandleFunc("/api/probe", wrap(func(w http.ResponseWriter, r *http.Request) {
		host := strings.TrimSpace(r.URL.Query().Get("host"))
		switch host {
		case "", "1.1.1.1", "1.0.0.1", "8.8.8.8", "9.9.9.9":
			if host == "" {
				host = "1.1.1.1"
			}
		default:
			http.Error(w, "unsupported probe target", http.StatusBadRequest)
			return
		}
		res := handleProbe(map[string]any{"host": host, "port": float64(443)})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	}))

	mux.HandleFunc("/api/shield", wrap(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			origin := r.Header.Get("Origin")
			if origin == "" && r.Header.Get("X-VortuVPN-Extension") != "1" {
				http.Error(w, "missing extension header", http.StatusForbidden)
				return
			}
			var body struct {
				Enabled       *bool    `json:"enabled"`
				CustomDomains []string `json:"custom_domains"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 65536)).Decode(&body); err == nil && engine.shield != nil {
				if body.Enabled != nil {
					engine.shield.SetEnabled(*body.Enabled)
				}
				if body.CustomDomains != nil {
					engine.shield.SetCustomDomains(body.CustomDomains)
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if engine.shield != nil {
			_ = json.NewEncoder(w).Encode(engine.shield.Stats())
			return
		}
		_ = json.NewEncoder(w).Encode(shield.Stats{})
	}))

	mux.HandleFunc("/api/servers", wrap(func(w http.ResponseWriter, r *http.Request) {
		refresh := r.URL.Query().Get("refresh") == "1"
		servers := engine.GetCatalogSummaries()
		if refresh || len(servers) == 0 {
			if relays, err := fetchLiveVpnGateRelays(20); err == nil && len(relays) > 0 {
				engine.MergeLiveRelays(relays)
				servers = engine.GetCatalogSummaries()
			}
		}
		st := engine.Status()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"servers":             servers,
			"can_connect_direct":  st.IsElevated || st.RunningAsService,
			"state":               st.State,
			"active_profile_name": st.ProfileName,
			"active_endpoint":     st.Endpoint,
		})
	}))

	mux.HandleFunc("/api/connect", wrap(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		origin := r.Header.Get("Origin")
		if origin == "" && r.Header.Get("X-VortuVPN-Extension") != "1" {
			http.Error(w, "missing extension header", http.StatusForbidden)
			return
		}
		var body struct {
			ServerID string `json:"server_id"`
			Country  string `json:"country"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&body); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		entry, ok := engine.FindCatalogEntry(body.ServerID, body.Country)
		if !ok && (body.ServerID == "" || strings.HasPrefix(body.ServerID, "vpngate_")) {
			if relays, err := fetchLiveVpnGateRelays(20); err == nil && len(relays) > 0 {
				engine.MergeLiveRelays(relays)
				entry, ok = engine.FindCatalogEntry(body.ServerID, body.Country)
			}
		}
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":    false,
				"error": "Selected server not found in catalog. Click refresh or open VortuVPN.exe.",
			})
			return
		}

		engine.mu.Lock()
		canDirect := engine.isElevated || engine.runningAsService
		desktopPolling := time.Since(engine.lastPipePollAt) <= 4*time.Second
		if !canDirect {
			if desktopPolling {
				engine.requestedProfileID = entry.ID
				st := engine.statusLocked()
				engine.mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":                      true,
					"pending_desktop_connect": true,
					"status":                  st,
				})
				return
			}
			engine.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":    false,
				"error": "Core needs Admin/Service to switch VPN directly. Open VortuVPN.exe or install Service.",
			})
			return
		}
		engine.mu.Unlock()

		st, err := engine.Connect(entry.Config)
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			if !strings.Contains(err.Error(), "cancelled") {
				remaining := engine.RemoveAndBlacklistCatalogEntry(entry.ID, entry.Endpoint)
				if remaining < 4 {
					go func() {
						if relays, rErr := fetchLiveVpnGateRelays(20); rErr == nil && len(relays) > 0 {
							engine.MergeLiveRelays(relays)
						}
					}()
				}
			}
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     false,
				"error":  err.Error(),
				"status": st,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":     true,
			"status": st,
		})
	}))

	srv := &http.Server{
		Addr:              "127.0.0.1:10809",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      35 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() {
		log.Printf("Extension control bridge listening on http://127.0.0.1:10809")
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("Extension bridge warning: %v", err)
		}
	}()
	return srv
}

func runDaemon(isService bool, externalStop <-chan struct{}) {
	// Clean any stale WFP kill-switch or app-guard filters left over from an ungraceful shutdown
	_ = wfp.DisableKillSwitch()
	_ = wfp.ClearAppGuard()

	engine := NewEngine(isService)
	defer func() {
		engine.Disconnect()
		_ = wfp.ClearAppGuard()
	}()

	if lp, err := proxy.StartLocalProxy("127.0.0.1:10808", engine.shield); err != nil {
		log.Printf("Local proxy warning (127.0.0.1:10808): %v", err)
	} else {
		engine.localProxy = lp
		defer lp.Close()
	}

	bridgeSrv := startExtensionBridge(engine)
	defer bridgeSrv.Close()

	// Allow SYSTEM, Builtin Administrators, and Authenticated Users (for non-admin WPF GUI)
	pipeCfg := &winio.PipeConfig{
		SecurityDescriptor: "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)",
		InputBufferSize:    65536,
		OutputBufferSize:   65536,
	}
	listener, err := winio.ListenPipe(ipc.PipeName, pipeCfg)
	if err != nil {
		log.Fatalf("ListenPipe(%s) failed: %v", ipc.PipeName, err)
	}
	defer listener.Close()

	log.Printf("vortuvpn-core listening on %s (service=%v)", ipc.PipeName, isService)

	shutdownCh := make(chan struct{})
	var closeOnce sync.Once
	var pipeMu sync.Mutex
	pipeConns := make(map[net.Conn]struct{})

	triggerShutdown := func() {
		closeOnce.Do(func() {
			close(shutdownCh)
			_ = bridgeSrv.Close()
			if engine.localProxy != nil {
				_ = engine.localProxy.Close()
			}
			_ = listener.Close()
			pipeMu.Lock()
			for pc := range pipeConns {
				_ = pc.Close()
			}
			pipeMu.Unlock()
		})
	}

	if externalStop != nil {
		go func() {
			<-externalStop
			triggerShutdown()
		}()
	} else {
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			<-sigCh
			triggerShutdown()
		}()
	}

	for {
		conn, err := listener.Accept()
		if err != nil {
			select {
			case <-shutdownCh:
				return
			default:
				continue
			}
		}
		pipeMu.Lock()
		pipeConns[conn] = struct{}{}
		pipeMu.Unlock()
		go func(c net.Conn) {
			defer func() {
				pipeMu.Lock()
				delete(pipeConns, c)
				pipeMu.Unlock()
			}()
			servePipeConn(c, engine, triggerShutdown)
		}(conn)
	}
}

func initCoreLogging() {
	baseDir := os.Getenv("LOCALAPPDATA")
	if strings.TrimSpace(baseDir) == "" {
		baseDir = os.TempDir()
	}
	logDir := filepath.Join(baseDir, "VortuVPN")
	_ = os.MkdirAll(logDir, 0755)
	logPath := filepath.Join(logDir, "vortuvpn-core.log")
	if st, err := os.Stat(logPath); err == nil && st.Size() > 1024*1024 {
		_ = os.Remove(logPath)
	}
	if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
		log.SetOutput(io.MultiWriter(os.Stdout, f))
	} else {
		log.SetOutput(os.Stdout)
	}
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
}

func main() {
	initCoreLogging()

	if len(os.Args) >= 3 && os.Args[1] == "service" {
		if err := handleServiceCommand(os.Args[2]); err != nil {
			fmt.Fprintf(os.Stderr, "service error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	isSvc, err := svc.IsWindowsService()
	if err == nil && isSvc {
		_ = svc.Run(serviceName, &coreService{
			runFn: func(stopCh <-chan struct{}) {
				runDaemon(true, stopCh)
			},
		})
		return
	}

	runDaemon(false, nil)
}

func servePipeConn(c net.Conn, engine *Engine, triggerShutdown func()) {
	defer c.Close()
	scanner := bufio.NewScanner(c)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	for scanner.Scan() {
		var req ipc.Request
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			writeResp(c, ipc.Response{OK: false, Error: err.Error()})
			continue
		}

		switch req.Method {
		case "status":
			engine.mu.Lock()
			engine.lastPipePollAt = time.Now()
			st := engine.statusLocked()
			engine.mu.Unlock()
			writeResp(c, ipc.Response{ID: req.ID, OK: true, Data: st})

		case "genkey":
			kp, err := wg.GenerateKeyPair()
			if err != nil {
				writeResp(c, ipc.Response{ID: req.ID, OK: false, Error: err.Error()})
				continue
			}
			psk, _ := wg.GeneratePresharedKey()
			writeResp(c, ipc.Response{
				ID: req.ID,
				OK: true,
				Data: ipc.KeyPairResult{
					PrivateKey:   kp.PrivateKey,
					PublicKey:    kp.PublicKey,
					PresharedKey: psk,
				},
			})

		case "connect":
			rawParams, _ := json.Marshal(req.Params)
			var cfg ipc.ConnectConfig
			if err := json.Unmarshal(rawParams, &cfg); err != nil {
				writeResp(c, ipc.Response{ID: req.ID, OK: false, Error: err.Error()})
				continue
			}
			st, err := engine.Connect(cfg)
			if err != nil {
				writeResp(c, ipc.Response{ID: req.ID, OK: false, Error: err.Error(), Data: st})
				continue
			}
			writeResp(c, ipc.Response{ID: req.ID, OK: true, Data: st})

		case "disconnect":
			st := engine.Disconnect()
			writeResp(c, ipc.Response{ID: req.ID, OK: true, Data: st})

		case "killswitch":
			enable, _ := req.Params["enable"].(bool)
			st, err := engine.SetKillSwitch(enable)
			writeResp(c, ipc.Response{ID: req.ID, OK: err == nil, Error: errString(err), Data: st})

		case "set_bypass_lan":
			enable, _ := req.Params["enable"].(bool)
			st, err := engine.SetBypassLan(enable)
			writeResp(c, ipc.Response{ID: req.ID, OK: err == nil, Error: errString(err), Data: st})

		case "set_app_guard":
			blocked := extractStringSlice(req.Params["blocked_exes"])
			vpnOnly := extractStringSlice(req.Params["vpn_only_exes"])
			st, err := engine.SetAppGuard(blocked, vpnOnly)
			writeResp(c, ipc.Response{ID: req.ID, OK: err == nil, Error: errString(err), Data: st})

		case "set_shield":
			if engine.shield != nil {
				if en, ok := req.Params["enabled"].(bool); ok {
					engine.shield.SetEnabled(en)
				}
				if _, hasCustom := req.Params["custom_domains"]; hasCustom {
					engine.shield.SetCustomDomains(extractStringSlice(req.Params["custom_domains"]))
				}
				writeResp(c, ipc.Response{ID: req.ID, OK: true, Data: engine.shield.Stats()})
			} else {
				writeResp(c, ipc.Response{ID: req.ID, OK: true, Data: shield.Stats{}})
			}

		case "get_shield":
			if engine.shield != nil {
				writeResp(c, ipc.Response{ID: req.ID, OK: true, Data: engine.shield.Stats()})
			} else {
				writeResp(c, ipc.Response{ID: req.ID, OK: true, Data: shield.Stats{}})
			}

		case "probe":
			res := handleProbe(req.Params)
			writeResp(c, ipc.Response{ID: req.ID, OK: true, Data: res})

		case "probe_handshake":
			priv, _ := req.Params["private_key"].(string)
			pub, _ := req.Params["peer_public_key"].(string)
			psk, _ := req.Params["preshared_key"].(string)
			ep, _ := req.Params["endpoint"].(string)
			obfs, _ := req.Params["obfs_key"].(string)
			rtt, ok := wg.ProbeWireGuardHandshake(priv, pub, psk, ep, obfs, 2200*time.Millisecond)
			errMsg := ""
			if !ok {
				errMsg = "handshake timed out"
			}
			writeResp(c, ipc.Response{
				ID: req.ID,
				OK: true,
				Data: ipc.ProbeResult{
					TargetHost: ep,
					LatencyMs:  rtt,
					Reachable:  ok,
					Error:      errMsg,
				},
			})

		case "scan_warp":
			priv, _ := req.Params["private_key"].(string)
			pub, _ := req.Params["peer_public_key"].(string)
			extraEp, _ := req.Params["default_endpoint"].(string)
			var extra []string
			if extraEp != "" {
				extra = append(extra, extraEp)
			}
			cands := wg.ScanWorkingWarpEndpoints(priv, pub, extra, 8)
			writeResp(c, ipc.Response{
				ID:   req.ID,
				OK:   true,
				Data: map[string]any{"candidates": cands},
			})

		case "sync_catalog":
			rawEntries, _ := json.Marshal(req.Params["entries"])
			var entries []ipc.CatalogEntry
			if err := json.Unmarshal(rawEntries, &entries); err != nil {
				writeResp(c, ipc.Response{ID: req.ID, OK: false, Error: err.Error()})
				continue
			}
			engine.SetCatalog(entries)
			writeResp(c, ipc.Response{ID: req.ID, OK: true, Data: len(entries)})

		case "clear_requested_profile":
			engine.mu.Lock()
			engine.requestedProfileID = ""
			engine.mu.Unlock()
			writeResp(c, ipc.Response{ID: req.ID, OK: true, Data: true})

		case "shutdown":
			engine.Disconnect()
			_ = wfp.ClearAppGuard()
			writeResp(c, ipc.Response{ID: req.ID, OK: true, Data: true})
			go triggerShutdown()
			return

		default:
			writeResp(c, ipc.Response{ID: req.ID, OK: false, Error: "unknown method: " + req.Method})
		}
	}
}

func extractStringSlice(raw any) []string {
	arr, ok := raw.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			s = strings.TrimSpace(s)
			if s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func writeResp(c net.Conn, resp ipc.Response) {
	b, _ := json.Marshal(resp)
	b = append(b, '\n')
	_, _ = c.Write(b)
}
