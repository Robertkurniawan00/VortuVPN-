package shield

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func buildDnsQuery(id uint16, domain string) []byte {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], id)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1

	for _, part := range splitDomain(domain) {
		pkt = append(pkt, byte(len(part)))
		pkt = append(pkt, []byte(part)...)
	}
	pkt = append(pkt, 0x00)       // root terminator
	pkt = append(pkt, 0, 1, 0, 1) // QTYPE=A, QCLASS=IN
	return pkt
}

func splitDomain(s string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		parts = append(parts, s[start:])
	}
	return parts
}

func TestBlocklistMatchesSubdomainsAndCustomRules(t *testing.T) {
	bl := NewBlocklist()
	if !bl.CheckHost("stats.g.doubleclick.net:443", "Proxy") {
		t.Fatalf("expected subdomain of doubleclick.net to be blocked")
	}
	if bl.CheckHost("example.com", "Proxy") {
		t.Fatalf("did not expect clean domain example.com to be blocked")
	}
	bl.SetCustomDomains([]string{"evil.local.test"})
	if !bl.CheckHost("sub.evil.local.test", "DNS") {
		t.Fatalf("expected custom blocked subdomain to be blocked")
	}
	st := bl.Stats()
	if st.BlockedHits != 2 {
		t.Fatalf("expected 2 blocked hits, got %d", st.BlockedHits)
	}
}

func TestDnsProxyBlocksMalwareAndForwardsCleanQueries(t *testing.T) {
	// Mock upstream DNS server on loopback
	upstreamPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("upstream ListenPacket: %v", err)
	}
	defer upstreamPC.Close()

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := upstreamPC.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := make([]byte, n)
			copy(resp, buf[:n])
			resp[2] |= 0x80 // QR=1
			resp[3] = 0x80  // RCODE=0 (NOERROR)
			_, _ = upstreamPC.WriteTo(resp, addr)
		}
	}()

	bl := NewBlocklist()
	dp, err := StartDnsProxy("127.0.0.1:0", upstreamPC.LocalAddr().String(), bl)
	if err != nil {
		t.Fatalf("StartDnsProxy: %v", err)
	}
	defer dp.Close()

	client, err := net.DialTimeout("udp", dp.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial DnsProxy: %v", err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))

	// 1. Blocked tracker domain -> immediate NXDOMAIN (RCODE 3)
	if _, err := client.Write(buildDnsQuery(0x1122, "analytics.tiktok.com")); err != nil {
		t.Fatalf("write blocked query: %v", err)
	}
	resp := make([]byte, 512)
	n, err := client.Read(resp)
	if err != nil || n < 12 {
		t.Fatalf("read blocked query resp: n=%d err=%v", n, err)
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0x1122 {
		t.Fatalf("unexpected transaction id")
	}
	if rcode := resp[3] & 0x0F; rcode != 3 {
		t.Fatalf("expected NXDOMAIN (RCODE 3) for blocked domain, got RCODE=%d", rcode)
	}

	// 2. Clean domain -> forwarded to mock upstream -> NOERROR (RCODE 0)
	if _, err := client.Write(buildDnsQuery(0x3344, "wikipedia.org")); err != nil {
		t.Fatalf("write allowed query: %v", err)
	}
	n, err = client.Read(resp)
	if err != nil || n < 12 {
		t.Fatalf("read allowed query resp: n=%d err=%v", n, err)
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0x3344 {
		t.Fatalf("unexpected transaction id on forwarded reply")
	}
	if rcode := resp[3] & 0x0F; rcode != 0 {
		t.Fatalf("expected NOERROR (RCODE 0) for clean domain, got RCODE=%d", rcode)
	}
}

func TestDnsProxyFailsOverAcrossUpstreams(t *testing.T) {
	// Closed/dead primary upstream socket (immediately closed so port refuses packets)
	deadPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("deadPC ListenPacket: %v", err)
	}
	deadAddr := deadPC.LocalAddr().String()
	_ = deadPC.Close()

	// Healthy secondary mock upstream
	livePC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("livePC ListenPacket: %v", err)
	}
	defer livePC.Close()

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := livePC.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := make([]byte, n)
			copy(resp, buf[:n])
			resp[2] |= 0x80
			resp[3] = 0x80
			_, _ = livePC.WriteTo(resp, addr)
		}
	}()

	bl := NewBlocklist()
	dp, err := StartDnsProxyWithUpstreams("127.0.0.1:0", []string{deadAddr, livePC.LocalAddr().String()}, bl)
	if err != nil {
		t.Fatalf("StartDnsProxyWithUpstreams: %v", err)
	}
	defer dp.Close()

	client, err := net.DialTimeout("udp", dp.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial DnsProxy: %v", err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))

	if _, err := client.Write(buildDnsQuery(0x5566, "example.org")); err != nil {
		t.Fatalf("write query: %v", err)
	}
	resp := make([]byte, 512)
	n, err := client.Read(resp)
	if err != nil || n < 12 {
		t.Fatalf("expected failover reply from secondary upstream, got n=%d err=%v", n, err)
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0x5566 || (resp[3]&0x0F) != 0 {
		t.Fatalf("unexpected failover DNS response header")
	}
}

func TestDnsProxyTruncatedUdpFallsBackToTcp(t *testing.T) {
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp Listen: %v", err)
	}
	defer tcpLn.Close()
	addr := tcpLn.Addr().String()

	udpPC, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatalf("udp ListenPacket(%s): %v", addr, err)
	}
	defer udpPC.Close()

	// UDP responder sets TC=1 (truncated bit 0x02) so DnsProxy retries over TCP.
	go func() {
		buf := make([]byte, 512)
		for {
			n, clientAddr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := make([]byte, n)
			copy(resp, buf[:n])
			resp[2] |= 0x82 // QR=1, TC=1
			resp[3] = 0x80
			_, _ = udpPC.WriteTo(resp, clientAddr)
		}
	}()

	// TCP responder returns full non-truncated DNS answer (TC=0, ANCOUNT=1).
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [2]byte
				if _, err := conn.Read(hdr[:]); err != nil {
					return
				}
				qLen := int(binary.BigEndian.Uint16(hdr[:]))
				q := make([]byte, qLen)
				for off := 0; off < qLen; {
					rn, err := conn.Read(q[off:])
					if rn > 0 {
						off += rn
					}
					if err != nil {
						return
					}
				}
				ans := make([]byte, len(q)+16)
				copy(ans, q)
				ans[2] = (q[2] | 0x80) &^ 0x02 // QR=1, TC=0
				ans[3] = 0x80
				binary.BigEndian.PutUint16(ans[6:8], 1) // ANCOUNT=1
				out := make([]byte, 2+len(ans))
				binary.BigEndian.PutUint16(out[:2], uint16(len(ans)))
				copy(out[2:], ans)
				_, _ = conn.Write(out)
			}(c)
		}
	}()

	dp, err := StartDnsProxy("127.0.0.1:0", addr, NewBlocklist())
	if err != nil {
		t.Fatalf("StartDnsProxy: %v", err)
	}
	defer dp.Close()

	client, err := net.DialTimeout("udp", dp.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial DnsProxy: %v", err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))

	if _, err := client.Write(buildDnsQuery(0x7788, "cdn.example.net")); err != nil {
		t.Fatalf("write query: %v", err)
	}
	resp := make([]byte, 1024)
	n, err := client.Read(resp)
	if err != nil || n < 12 {
		t.Fatalf("read response: n=%d err=%v", n, err)
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0x7788 {
		t.Fatalf("unexpected transaction id")
	}
	if (resp[2] & 0x02) != 0 {
		t.Fatalf("expected non-truncated TCP DNS response (TC=0), got flags 0x%02x", resp[2])
	}
	if an := binary.BigEndian.Uint16(resp[6:8]); an != 1 {
		t.Fatalf("expected ANCOUNT=1 from TCP fallback, got %d", an)
	}
}
