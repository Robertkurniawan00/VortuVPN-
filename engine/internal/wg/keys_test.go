package wg

import (
	"strings"
	"testing"
)

func TestKeyPairAndUAPI(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	derived, err := PublicFromPrivate(kp.PrivateKey)
	if err != nil {
		t.Fatalf("PublicFromPrivate failed: %v", err)
	}
	if derived != kp.PublicKey {
		t.Fatalf("derived public key %s != generated %s", derived, kp.PublicKey)
	}

	psk, err := GeneratePresharedKey()
	if err != nil {
		t.Fatalf("GeneratePresharedKey failed: %v", err)
	}

	peerKP, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("peer GenerateKeyPair failed: %v", err)
	}

	uapi, err := BuildClientUAPI(UAPIConfig{
		PrivateKeyB64:       kp.PrivateKey,
		PeerPublicKeyB64:    peerKP.PublicKey,
		PresharedKeyB64:     psk,
		EndpointIPPort:      "203.0.113.10:51820",
		AllowedIPs:          []string{"0.0.0.0/0"},
		PersistentKeepalive: 25,
	})
	if err != nil {
		t.Fatalf("BuildClientUAPI failed: %v", err)
	}
	if !strings.Contains(uapi, "private_key=") || !strings.Contains(uapi, "preshared_key=") || !strings.Contains(uapi, "allowed_ip=0.0.0.0/0") {
		t.Fatalf("unexpected UAPI output:\n%s", uapi)
	}
}

func TestParseUAPIStats(t *testing.T) {
	sample := "private_key=abc\npublic_key=def\nrx_bytes=1048576\ntx_bytes=524288\nlast_handshake_time_sec=1795627000\n"
	st := ParseUAPIStats(sample)
	if st.RxBytes != 1048576 || st.TxBytes != 524288 || st.LastHandshakeUnix != 1795627000 {
		t.Fatalf("unexpected parsed stats: %+v", st)
	}
}
