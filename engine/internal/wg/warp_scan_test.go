package wg

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type loopbackScanTun struct {
	events    chan tun.Event
	quit      chan struct{}
	closeOnce sync.Once
}

func (l *loopbackScanTun) File() *os.File { return nil }
func (l *loopbackScanTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	<-l.quit
	return 0, io.EOF
}
func (l *loopbackScanTun) Write(bufs [][]byte, offset int) (int, error) { return len(bufs), nil }
func (l *loopbackScanTun) Flush() error                                 { return nil }
func (l *loopbackScanTun) MTU() (int, error)                            { return 1420, nil }
func (l *loopbackScanTun) Name() (string, error)                        { return "nwtest0", nil }
func (l *loopbackScanTun) Events() <-chan tun.Event                     { return l.events }
func (l *loopbackScanTun) Close() error {
	l.closeOnce.Do(func() {
		close(l.quit)
		close(l.events)
	})
	return nil
}
func (l *loopbackScanTun) BatchSize() int { return 1 }

func TestProbeWireGuardHandshakeLoopbackPlainAndObfs(t *testing.T) {
	for _, obfsKey := range []string{"", "vortuvpn-test-obfs"} {
		serverKeys, err := GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair server: %v", err)
		}
		clientKeys, err := GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair client: %v", err)
		}

		srvTun := &loopbackScanTun{events: make(chan tun.Event, 2), quit: make(chan struct{})}
		srvTun.events <- tun.EventUp
		srvBind := NewObfsBind(obfsKey)
		srvDev := device.NewDevice(srvTun, srvBind, device.NewLogger(device.LogLevelSilent, ""))
		defer srvDev.Close()

		privRaw, err := base64.StdEncoding.DecodeString(serverKeys.PrivateKey)
		if err != nil {
			t.Fatalf("privHex: %v", err)
		}
		cliPubRaw, err := base64.StdEncoding.DecodeString(clientKeys.PublicKey)
		if err != nil {
			t.Fatalf("cliPubHex: %v", err)
		}
		privHex := hex.EncodeToString(privRaw)
		cliPubHex := hex.EncodeToString(cliPubRaw)
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket: %v", err)
		}
		port := pc.LocalAddr().(*net.UDPAddr).Port
		_ = pc.Close()

		uapi := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=10.0.0.2/32\n", privHex, port, cliPubHex)
		if err := srvDev.IpcSet(uapi); err != nil {
			t.Fatalf("srvDev.IpcSet: %v", err)
		}
		if err := srvDev.Up(); err != nil {
			t.Fatalf("srvDev.Up: %v", err)
		}

		ep := fmt.Sprintf("127.0.0.1:%d", port)
		rtt, ok := ProbeWireGuardHandshake(clientKeys.PrivateKey, serverKeys.PublicKey, "", ep, obfsKey, 1500*time.Millisecond)
		if !ok {
			t.Fatalf("ProbeWireGuardHandshake failed for obfsKey=%q against %s", obfsKey, ep)
		}
		if rtt <= 0 || rtt > 1000 {
			t.Fatalf("unexpected RTT %.2f ms for loopback", rtt)
		}

		// Negative check: wrong peer key must fail cleanly without hanging
		wrongKeys, _ := GenerateKeyPair()
		if _, okWrong := ProbeWireGuardHandshake(clientKeys.PrivateKey, wrongKeys.PublicKey, "", ep, obfsKey, 250*time.Millisecond); okWrong {
			t.Fatalf("expected handshake with wrong peer pubkey to fail")
		}
	}
}
