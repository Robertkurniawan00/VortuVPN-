//go:build windows

package ovpn

import (
	"strings"
	"testing"
)

func TestSanitizeConfigInjectsWintunAndRemovesDangerousHooks(t *testing.T) {
	sample := `
client
dev tun
proto tcp
remote 203.0.113.5 443
script-security 2
up /tmp/evil.sh
plugin /tmp/evil.so
cipher AES-128-CBC
<ca>
-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----
</ca>
`
	out := SanitizeConfig(sample, 17505, `C:\tmp\auth.txt`, true, []string{"1.1.1.1"})
	if strings.Contains(out, "evil.sh") || strings.Contains(out, "evil.so") || strings.Contains(out, "script-security") {
		t.Fatalf("expected dangerous script/plugin directives to be stripped:\n%s", out)
	}
	for _, want := range []string{
		"windows-driver wintun",
		"providers legacy default",
		"tls-cert-profile insecure",
		"mssfix 1360",
		"rcvbuf 4194304",
		"sndbuf 4194304",
		"block-outside-dns",
		"block-ipv6",
		"management 127.0.0.1 17505",
		"dhcp-option DNS 1.1.1.1",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected sanitized config to contain %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "management-hold") {
		t.Fatalf("management-hold must not be injected (causes OpenVPN 2.6 startup hold race):\n%s", out)
	}

	outLoopback := SanitizeConfig(sample, 17505, `C:\tmp\auth.txt`, true, []string{"127.0.0.53"})
	if strings.Contains(outLoopback, "block-outside-dns") {
		t.Fatalf("block-outside-dns must not be injected when loopback DNS shield (127.0.0.53) is active:\n%s", outLoopback)
	}
	if !strings.Contains(outLoopback, "dhcp-option DNS 127.0.0.53") {
		t.Fatalf("expected loopback DNS override 127.0.0.53:\n%s", outLoopback)
	}
}

func TestFilterNonOverlappingBypassCIDRsSkipsTunnelSubnet(t *testing.T) {
	out := FilterNonOverlappingBypassCIDRs("10.8.0.6/32", []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"203.0.113.5/32",
		"192.168.0.0/16",
	})
	if len(out) != 3 {
		t.Fatalf("expected 3 non-overlapping prefixes (10.0.0.0/8 skipped + dedup), got %d: %v", len(out), out)
	}
	for _, p := range out {
		if p.String() == "10.0.0.0/8" {
			t.Fatalf("expected 10.0.0.0/8 to be skipped when tunnel IP is 10.8.0.6/32")
		}
	}
}
