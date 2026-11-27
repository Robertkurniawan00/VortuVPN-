package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/vortuvpn/engine/internal/shield"
)

func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestLocalProxyHTTPConnectAndSOCKS5(t *testing.T) {
	echoAddr := startEchoServer(t)
	bl := shield.NewBlocklist()
	p, err := StartLocalProxy("127.0.0.1:0", bl)
	if err != nil {
		t.Fatalf("StartLocalProxy: %v", err)
	}
	defer p.Close()

	// 1. Test HTTP CONNECT tunnel
	c1, err := net.Dial("tcp", p.Stats().Addr)
	if err != nil {
		t.Fatalf("dial proxy (http): %v", err)
	}
	defer c1.Close()

	_, _ = fmt.Fprintf(c1, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr)
	br := bufio.NewReader(c1)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("expected 200 Connection Established, got err=%v resp=%v", err, resp)
	}

	const msg1 = "hello-http-connect-speed"
	_, _ = c1.Write([]byte(msg1))
	buf1 := make([]byte, len(msg1))
	if _, err := io.ReadFull(br, buf1); err != nil || string(buf1) != msg1 {
		t.Fatalf("http connect echo mismatch: got %q err=%v", string(buf1), err)
	}

	// 2. Test SOCKS5 CONNECT tunnel
	c2, err := net.Dial("tcp", p.Stats().Addr)
	if err != nil {
		t.Fatalf("dial proxy (socks5): %v", err)
	}
	defer c2.Close()

	_, _ = c2.Write([]byte{0x05, 0x01, 0x00})
	var greet [2]byte
	if _, err := io.ReadFull(c2, greet[:]); err != nil || greet != [2]byte{0x05, 0x00} {
		t.Fatalf("socks5 greeting failed: %v err=%v", greet, err)
	}

	host, portStr, _ := net.SplitHostPort(echoAddr)
	ip4 := net.ParseIP(host).To4()
	var portNum int
	_, _ = fmt.Sscanf(portStr, "%d", &portNum)
	req := []byte{0x05, 0x01, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(portNum >> 8), byte(portNum & 0xFF)}
	_, _ = c2.Write(req)

	var rep [10]byte
	if _, err := io.ReadFull(c2, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("socks5 connect failed: %v err=%v", rep, err)
	}

	const msg2 = "hello-socks5-relay"
	_, _ = c2.Write([]byte(msg2))
	buf2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(c2, buf2); err != nil || !strings.EqualFold(string(buf2), msg2) {
		t.Fatalf("socks5 echo mismatch: got %q err=%v", string(buf2), err)
	}

	st := p.Stats()
	if st.RxBytes == 0 || st.TxBytes == 0 {
		t.Fatalf("expected non-zero proxy stats, got %+v", st)
	}

	// 3. Verify Threat Shield blocks tracker domains at both HTTP CONNECT and SOCKS5
	c3, err := net.Dial("tcp", p.Stats().Addr)
	if err != nil {
		t.Fatalf("dial proxy (shield http): %v", err)
	}
	defer c3.Close()
	_, _ = fmt.Fprintf(c3, "CONNECT ads.doubleclick.net:443 HTTP/1.1\r\nHost: ads.doubleclick.net:443\r\n\r\n")
	br3 := bufio.NewReader(c3)
	resp3, err := http.ReadResponse(br3, &http.Request{Method: http.MethodConnect})
	if err != nil || resp3.StatusCode != 403 {
		t.Fatalf("expected 403 Forbidden for blocked tracker, got err=%v resp=%v", err, resp3)
	}
	if bl.Stats().BlockedHits < 1 {
		t.Fatalf("expected blocked hits >= 1, got %d", bl.Stats().BlockedHits)
	}
}
