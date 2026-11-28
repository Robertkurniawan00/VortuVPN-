package shield

import (
	"encoding/binary"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

// DnsProxy provides a real RFC 1035 loopback UDP DNS filter that answers blocked
// threat/tracker/telemetry domains immediately with NXDOMAIN and forwards clean
// queries to the configured upstream DNS resolver.
type DnsProxy struct {
	pc        net.PacketConn
	upstreams []string
	bl        *Blocklist
	sem       chan struct{}
	closed    atomic.Bool
}

func joinHostPortSafe(hostPort string, defaultPort string) string {
	trimmed := strings.TrimSpace(hostPort)
	if _, _, err := net.SplitHostPort(trimmed); err == nil {
		return trimmed
	}
	return net.JoinHostPort(strings.Trim(trimmed, "[]"), defaultPort)
}

func StartDnsProxy(listenAddr string, upstreamHostPort string, bl *Blocklist) (*DnsProxy, error) {
	return StartDnsProxyWithUpstreams(listenAddr, []string{upstreamHostPort}, bl)
}

func StartDnsProxyWithUpstreams(listenAddr string, upstreamHostPorts []string, bl *Blocklist) (*DnsProxy, error) {
	pc, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var upstreams []string
	for _, raw := range upstreamHostPorts {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		hp := joinHostPortSafe(trimmed, "53")
		if !seen[hp] {
			seen[hp] = true
			upstreams = append(upstreams, hp)
		}
	}
	if len(upstreams) == 0 {
		upstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	dp := &DnsProxy{
		pc:        pc,
		upstreams: upstreams,
		bl:        bl,
		sem:       make(chan struct{}, 128),
	}
	go dp.serveLoop()
	return dp, nil
}

func (dp *DnsProxy) Addr() string {
	if dp.pc == nil {
		return ""
	}
	return dp.pc.LocalAddr().String()
}

func (dp *DnsProxy) Close() error {
	dp.closed.Store(true)
	if dp.pc != nil {
		return dp.pc.Close()
	}
	return nil
}

func (dp *DnsProxy) serveLoop() {
	buf := make([]byte, 4096)
	for {
		n, clientAddr, err := dp.pc.ReadFrom(buf)
		if err != nil {
			if dp.closed.Load() {
				return
			}
			continue
		}
		if n < 12 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		select {
		case dp.sem <- struct{}{}:
			go func() {
				defer func() { <-dp.sem }()
				dp.handleQuery(pkt, clientAddr)
			}()
		default:
			// Drop gracefully with SERVFAIL if worker pool is saturated
			_, endOffset, _ := ParseFirstQuestionName(pkt)
			_, _ = dp.pc.WriteTo(BuildServFailResponse(pkt, endOffset), clientAddr)
		}
	}
}

func (dp *DnsProxy) handleQuery(pkt []byte, clientAddr net.Addr) {
	qname, endOffset, ok := ParseFirstQuestionName(pkt)
	if ok && dp.bl != nil && dp.bl.CheckHost(qname, "DNS") {
		resp := BuildNxDomainResponse(pkt, endOffset)
		_, _ = dp.pc.WriteTo(resp, clientAddr)
		return
	}

	respBuf := make([]byte, 4096)
	for _, upstream := range dp.upstreams {
		conn, err := net.DialTimeout("udp", upstream, 1500*time.Millisecond)
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(1800 * time.Millisecond))
		_, wErr := conn.Write(pkt)
		if wErr == nil {
			rn, rErr := conn.Read(respBuf)
			if rErr == nil && rn >= 12 {
				_ = conn.Close()
				// Retry via TCP when upstream sets the DNS TC (Truncated) bit so multi-record CDN / HTTPS RR replies succeed.
				if (respBuf[2] & 0x02) != 0 {
					if tcpResp := forwardDnsTCP(upstream, pkt); len(tcpResp) >= 12 {
						_, _ = dp.pc.WriteTo(tcpResp, clientAddr)
						return
					}
				}
				_, _ = dp.pc.WriteTo(respBuf[:rn], clientAddr)
				return
			}
		}
		_ = conn.Close()
	}

	_, _ = dp.pc.WriteTo(BuildServFailResponse(pkt, endOffset), clientAddr)
}

func forwardDnsTCP(upstream string, pkt []byte) []byte {
	if len(pkt) == 0 || len(pkt) > 65535 {
		return nil
	}
	conn, err := net.DialTimeout("tcp", upstream, 1800*time.Millisecond)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))

	msg := make([]byte, 2+len(pkt))
	msg[0] = byte(len(pkt) >> 8)
	msg[1] = byte(len(pkt))
	copy(msg[2:], pkt)
	if _, err := conn.Write(msg); err != nil {
		return nil
	}

	var lenHdr [2]byte
	for off := 0; off < 2; {
		n, err := conn.Read(lenHdr[off:])
		if n > 0 {
			off += n
		}
		if err != nil {
			return nil
		}
	}
	respLen := (int(lenHdr[0]) << 8) | int(lenHdr[1])
	if respLen < 12 || respLen > 65535 {
		return nil
	}
	out := make([]byte, respLen)
	for off := 0; off < respLen; {
		n, err := conn.Read(out[off:])
		if n > 0 {
			off += n
		}
		if err != nil {
			return nil
		}
	}
	return out
}

// ParseFirstQuestionName parses the QNAME from DNS question #1 (offset 12) and returns
// the dotted domain plus byte offset immediately following QTYPE+QCLASS.
func ParseFirstQuestionName(pkt []byte) (string, int, bool) {
	if len(pkt) < 13 || binary.BigEndian.Uint16(pkt[4:6]) == 0 {
		return "", 0, false
	}
	off := 12
	var labels []string
	for off < len(pkt) {
		l := int(pkt[off])
		if l == 0 {
			off++
			if off+4 <= len(pkt) {
				return strings.ToLower(strings.Join(labels, ".")), off + 4, true
			}
			return strings.ToLower(strings.Join(labels, ".")), off, true
		}
		// Reject compression pointers in question section #1
		if (l & 0xC0) != 0 {
			return "", 0, false
		}
		off++
		if off+l > len(pkt) || len(labels) > 64 {
			return "", 0, false
		}
		labels = append(labels, string(pkt[off:off+l]))
		off += l
	}
	return "", 0, false
}

func BuildNxDomainResponse(req []byte, questionEnd int) []byte {
	return buildErrorResponse(req, questionEnd, 3) // RCODE 3 = NXDOMAIN
}

func BuildServFailResponse(req []byte, questionEnd int) []byte {
	return buildErrorResponse(req, questionEnd, 2) // RCODE 2 = SERVFAIL
}

func buildErrorResponse(req []byte, questionEnd int, rcode byte) []byte {
	respLen := len(req)
	if questionEnd >= 12 && questionEnd <= len(req) {
		respLen = questionEnd
	}
	resp := make([]byte, respLen)
	copy(resp, req[:respLen])
	// QR=1, preserve Opcode & RD bit, set RA=1 and RCODE
	resp[2] = 0x81 | (req[2] & 0x78)
	resp[3] = 0x80 | (rcode & 0x0F)
	// Keep QDCOUNT if question bytes intact; zero ANCOUNT/NSCOUNT/ARCOUNT
	if respLen < 12 {
		return resp
	}
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}
