package wg

import (
	"bytes"
	"encoding/binary"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
)

func TestObfsBindMaskingRoundTrip(t *testing.T) {
	key := "vortu-anti-dpi-secret-2026"
	a := NewObfsBindWithInner(conn.NewDefaultBind(), key)
	b := NewObfsBindWithInner(conn.NewDefaultBind(), key)

	// Construct synthetic WireGuard Handshake Initiation (148 bytes, type=1)
	orig := make([]byte, 148)
	binary.LittleEndian.PutUint32(orig[:4], 1)
	for i := 4; i < len(orig); i++ {
		orig[i] = byte(i)
	}

	wire := make([]byte, len(orig))
	copy(wire, orig)
	a.xorMask(wire)

	// WireGuard plaintext header bytes must not remain visible on the wire
	if wire[0] == 1 && wire[1] == 0 && wire[2] == 0 && wire[3] == 0 {
		t.Fatalf("expected WireGuard header to be obfuscated on wire")
	}

	// Receiver unmasks and validates packet
	b.xorMask(wire)
	if !bytes.Equal(wire, orig) {
		t.Fatalf("unmasked packet mismatch")
	}
	if !looksLikeWireGuardPacket(wire) {
		t.Fatalf("expected unmasked packet to pass WireGuard structure validation")
	}
}

func TestObfsBindLiveLoopbackUDP(t *testing.T) {
	key := "loopback-obfs-key"
	srv := NewObfsBindWithInner(conn.NewDefaultBind(), key)
	cli := NewObfsBindWithInner(conn.NewDefaultBind(), key)

	srvFns, srvPort, err := srv.Open(0)
	if err != nil {
		t.Fatalf("srv.Open failed: %v", err)
	}
	defer srv.Close()

	_, _, err = cli.Open(0)
	if err != nil {
		t.Fatalf("cli.Open failed: %v", err)
	}
	defer cli.Close()

	ep, err := cli.ParseEndpoint("127.0.0.1:" + itoa(int(srvPort)))
	if err != nil {
		t.Fatalf("ParseEndpoint failed: %v", err)
	}

	payload := make([]byte, 148)
	binary.LittleEndian.PutUint32(payload[:4], 1)
	for i := 4; i < len(payload); i++ {
		payload[i] = byte(i ^ 0x5A)
	}

	if err := cli.Send([][]byte{payload}, ep); err != nil {
		t.Fatalf("cli.Send failed: %v", err)
	}

	batch := srv.BatchSize()
	pkts := make([][]byte, batch)
	for i := range pkts {
		pkts[i] = make([]byte, 2048)
	}
	sizes := make([]int, batch)
	eps := make([]conn.Endpoint, batch)

	var got []byte
	for attempts := 0; attempts < 5 && got == nil; attempts++ {
		n, err := srvFns[0](pkts, sizes, eps)
		if err != nil {
			t.Fatalf("srv receive failed: %v", err)
		}
		for i := 0; i < n; i++ {
			if sizes[i] > 0 {
				got = pkts[i][:sizes[i]]
				break
			}
		}
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("did not recover expected obfuscated handshake packet over UDP loopback")
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + (v % 10))
		v /= 10
	}
	return string(buf[i:])
}
