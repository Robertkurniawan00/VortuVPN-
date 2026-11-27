package wg

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const (
	wgNoiseConstruction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	wgNoiseIdentifier   = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	wgLabelMAC1         = "mac1----"
	tai64nBaseOffset    = uint64(0x400000000000000a)
)

// ProbeCandidate represents a verified working WireGuard endpoint and its measured handshake RTT.
type ProbeCandidate struct {
	Endpoint  string  `json:"endpoint"`
	LatencyMs float64 `json:"latency_ms"`
}

func decodeBase64Key32(b64 string) ([32]byte, error) {
	var out [32]byte
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return out, err
	}
	if len(raw) != 32 {
		return out, errors.New("expected 32-byte base64 key")
	}
	copy(out[:], raw)
	return out, nil
}

func blake2sHash2(a, b []byte) [32]byte {
	h, _ := blake2s.New256(nil)
	_, _ = h.Write(a)
	_, _ = h.Write(b)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func wgHMAC(key *[32]byte, data ...[]byte) [32]byte {
	mac := hmac.New(func() hash.Hash {
		h, _ := blake2s.New256(nil)
		return h
	}, key[:])
	for _, d := range data {
		_, _ = mac.Write(d)
	}
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func wgKDF1(c *[32]byte, input []byte) [32]byte {
	prk := wgHMAC(c, input)
	return wgHMAC(&prk, []byte{0x01})
}

func wgKDF2(c *[32]byte, input []byte) ([32]byte, [32]byte) {
	prk := wgHMAC(c, input)
	out1 := wgHMAC(&prk, []byte{0x01})
	out2 := wgHMAC(&prk, out1[:], []byte{0x02})
	return out1, out2
}

// buildHandshakeInitiation constructs an authentic 148-byte WireGuard Noise_IK
// Handshake Initiation packet without instantiating wireguard-go's Windows bind/ring buffers.
func buildHandshakeInitiation(privKeyB64, peerPubKeyB64 string) (pkt [148]byte, senderIndex uint32, err error) {
	priv, err := decodeBase64Key32(privKeyB64)
	if err != nil {
		return pkt, 0, fmt.Errorf("invalid private key: %w", err)
	}
	peerPub, err := decodeBase64Key32(peerPubKeyB64)
	if err != nil {
		return pkt, 0, fmt.Errorf("invalid peer public key: %w", err)
	}

	initPubSlice, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return pkt, 0, err
	}

	var ePriv [32]byte
	if _, err := rand.Read(ePriv[:]); err != nil {
		return pkt, 0, err
	}
	ePriv[0] &= 248
	ePriv[31] = (ePriv[31] & 127) | 64
	ePubSlice, err := curve25519.X25519(ePriv[:], curve25519.Basepoint)
	if err != nil {
		return pkt, 0, err
	}

	var idxBytes [4]byte
	if _, err := rand.Read(idxBytes[:]); err != nil {
		return pkt, 0, err
	}
	senderIndex = binary.LittleEndian.Uint32(idxBytes[:])
	if senderIndex == 0 {
		senderIndex = 1
		binary.LittleEndian.PutUint32(idxBytes[:], senderIndex)
	}

	c := blake2s.Sum256([]byte(wgNoiseConstruction))
	h := blake2sHash2(c[:], []byte(wgNoiseIdentifier))
	h = blake2sHash2(h[:], peerPub[:])

	// Type 1: Handshake Initiation (type=1, reserved=0,0,0)
	pkt[0] = 1
	copy(pkt[4:8], idxBytes[:])
	copy(pkt[8:40], ePubSlice)

	c = wgKDF1(&c, ePubSlice)
	h = blake2sHash2(h[:], ePubSlice)

	es, err := curve25519.X25519(ePriv[:], peerPub[:])
	if err != nil {
		return pkt, 0, err
	}
	var k1 [32]byte
	c, k1 = wgKDF2(&c, es)

	var zeroNonce [chacha20poly1305.NonceSize]byte
	aead1, err := chacha20poly1305.New(k1[:])
	if err != nil {
		return pkt, 0, err
	}
	encStatic := aead1.Seal(pkt[40:40], zeroNonce[:], initPubSlice, h[:])
	h = blake2sHash2(h[:], encStatic)

	ss, err := curve25519.X25519(priv[:], peerPub[:])
	if err != nil {
		return pkt, 0, err
	}
	var k2 [32]byte
	_, k2 = wgKDF2(&c, ss)

	now := time.Now()
	var tai64n [12]byte
	binary.BigEndian.PutUint64(tai64n[:8], tai64nBaseOffset+uint64(now.Unix()))
	binary.BigEndian.PutUint32(tai64n[8:12], uint32(now.Nanosecond()))

	aead2, err := chacha20poly1305.New(k2[:])
	if err != nil {
		return pkt, 0, err
	}
	aead2.Seal(pkt[88:88], zeroNonce[:], tai64n[:], h[:])

	mac1Key := blake2sHash2([]byte(wgLabelMAC1), peerPub[:])
	mac1Hasher, err := blake2s.New128(mac1Key[:])
	if err != nil {
		return pkt, 0, err
	}
	_, _ = mac1Hasher.Write(pkt[:116])
	copy(pkt[116:132], mac1Hasher.Sum(nil))
	// pkt[132:148] (mac2) remains zeroed.

	return pkt, senderIndex, nil
}

// ProbeWireGuardHandshake attempts a real Noise_IK handshake against target endpoint
// over a direct UDP socket within timeout and returns the actual round-trip latency in milliseconds.
// Using direct UDP instead of wireguard-go's Windows bind avoids concurrent teardown crashes and cuts latency jitter.
func ProbeWireGuardHandshake(privateKeyB64, peerPubKeyB64, _ /* presharedKeyB64 */, endpointIPPort, obfsKey string, timeout time.Duration) (float64, bool) {
	if timeout <= 0 {
		timeout = 1800 * time.Millisecond
	}
	_, resolvedEP, err := ResolveEndpoint(endpointIPPort)
	if err != nil {
		return 0, false
	}
	raddr, err := net.ResolveUDPAddr("udp", resolvedEP)
	if err != nil {
		return 0, false
	}

	pkt, senderIdx, err := buildHandshakeInitiation(privateKeyB64, peerPubKeyB64)
	if err != nil {
		return 0, false
	}

	var useMask bool
	var mask [32]byte
	if trimmed := strings.TrimSpace(obfsKey); trimmed != "" {
		useMask = true
		mask = sha256.Sum256([]byte("VortuVPN-Obfs-v1:" + trimmed))
		for i := 0; i < len(mask); i++ {
			pkt[i] ^= mask[i]
		}
	}

	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return 0, false
	}
	defer conn.Close()

	sendAttempt := func() time.Time {
		if useMask {
			var jLen [2]byte
			_, _ = rand.Read(jLen[:])
			junk := make([]byte, 29+int(jLen[0]%31))
			_, _ = rand.Read(junk)
			junk[0] ^= 0xFF
			_, _ = conn.Write(junk)
		}
		t := time.Now()
		_, _ = conn.Write(pkt[:])
		return t
	}

	overallDeadline := time.Now().Add(timeout)
	retryInterval := 550 * time.Millisecond
	if timeout < 900*time.Millisecond {
		retryInterval = timeout / 2
	}

	sentAt := sendAttempt()
	nextRetry := sentAt.Add(retryInterval)
	var rxBuf [512]byte

	for {
		now := time.Now()
		if !now.Before(overallDeadline) {
			return 0, false
		}
		readUntil := nextRetry
		if overallDeadline.Before(readUntil) {
			readUntil = overallDeadline
		}
		_ = conn.SetReadDeadline(readUntil)
		n, err := conn.Read(rxBuf[:])
		if err != nil {
			if nErr, ok := err.(net.Error); ok && nErr.Timeout() {
				// Expected read deadline tick
			} else {
				// Prevent hot CPU spin on Windows ICMP Port Unreachable (WSAECONNRESET)
				wait := time.Until(readUntil)
				if wait > 80*time.Millisecond {
					wait = 80 * time.Millisecond
				}
				if wait > 0 {
					time.Sleep(wait)
				}
			}
		} else if n == 92 {
			if useMask {
				for i := 0; i < len(mask) && i < n; i++ {
					rxBuf[i] ^= mask[i]
				}
			}
			// Handshake Response: type=2, reserved=0,0,0, bytes[8:12] == initiator's senderIndex
			if binary.LittleEndian.Uint32(rxBuf[:4]) == 2 &&
				binary.LittleEndian.Uint32(rxBuf[8:12]) == senderIdx {
				rtt := float64(time.Since(sentAt).Microseconds()) / 1000.0
				if rtt < 0.5 {
					rtt = 0.5
				}
				return rtt, true
			}
		}
		if !time.Now().Before(nextRetry) && time.Now().Before(overallDeadline) {
			sentAt = sendAttempt()
			nextRetry = sentAt.Add(retryInterval)
		}
	}
}

// DefaultWarpCandidateEndpoints builds a broad list of Cloudflare WARP Anycast ingress IPs & ports.
func DefaultWarpCandidateEndpoints(extra []string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(ep string) {
		ep = strings.TrimSpace(ep)
		if ep != "" && !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}

	for _, ep := range extra {
		add(ep)
	}
	// Known high-probability ingress IPs across Cloudflare WARP subnets and standard + bypass ports
	priority := []string{
		"188.114.98.5:2408", "188.114.97.3:2408", "188.114.96.7:2408", "188.114.97.7:2408",
		"162.159.195.8:2408", "188.114.99.7:2408", "162.159.192.4:2408", "162.159.192.10:2408",
		"188.114.99.8:2408", "188.114.99.2:2408", "188.114.98.10:2408",
		"162.159.192.4:4500", "162.159.195.8:4500", "188.114.97.3:4500", "188.114.98.5:4500",
		"188.114.96.7:500", "188.114.98.5:500", "162.159.192.7:854", "188.114.97.3:854",
		"162.159.193.3:939", "188.114.98.5:2371", "188.114.97.7:7559", "162.159.195.8:8854",
	}
	for _, ep := range priority {
		add(ep)
	}

	ports := []int{2408, 4500, 500, 854, 939}
	for _, port := range ports {
		maxOctet := 10
		if port != 2408 {
			maxOctet = 5
		}
		for i := 1; i <= maxOctet; i++ {
			add(fmt.Sprintf("162.159.192.%d:%d", i, port))
			add(fmt.Sprintf("162.159.193.%d:%d", i, port))
			add(fmt.Sprintf("162.159.195.%d:%d", i, port))
			add(fmt.Sprintf("188.114.96.%d:%d", i, port))
			add(fmt.Sprintf("188.114.97.%d:%d", i, port))
			add(fmt.Sprintf("188.114.98.%d:%d", i, port))
			add(fmt.Sprintf("188.114.99.%d:%d", i, port))
		}
	}
	return out
}

// ScanWorkingWarpEndpoints tests candidate endpoints concurrently using real WireGuard Noise_IK handshakes
// and returns verified working nodes sorted by ascending handshake RTT.
func ScanWorkingWarpEndpoints(privateKeyB64, peerPubKeyB64 string, extra []string, maxResults int) []ProbeCandidate {
	candidates := DefaultWarpCandidateEndpoints(extra)
	var wgSync sync.WaitGroup
	var mu sync.Mutex
	var results []ProbeCandidate
	sem := make(chan struct{}, 32)

	for _, ep := range candidates {
		wgSync.Add(1)
		go func(target string) {
			defer wgSync.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			if rtt, ok := ProbeWireGuardHandshake(privateKeyB64, peerPubKeyB64, "", target, "", 1700*time.Millisecond); ok {
				mu.Lock()
				results = append(results, ProbeCandidate{Endpoint: target, LatencyMs: rtt})
				mu.Unlock()
			}
		}(ep)
	}
	wgSync.Wait()

	sort.Slice(results, func(i, j int) bool {
		return results[i].LatencyMs < results[j].LatencyMs
	})
	if maxResults > 0 && len(results) > maxResults {
		return results[:maxResults]
	}
	return results
}
