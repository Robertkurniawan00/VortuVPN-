//go:build linux

package main

import (
	"fmt"
	"net"
	"os/exec"
)

func configureServerNetwork(ifaceName string, cfg ServerConfig) (func(), error) {
	_, ipNet, err := net.ParseCIDR(cfg.Address)
	if err != nil {
		return nil, err
	}
	subnet := ipNet.String()

	cmds := [][]string{
		{"ip", "addr", "replace", cfg.Address, "dev", ifaceName},
		{"ip", "link", "set", "dev", ifaceName, "mtu", fmt.Sprintf("%d", cfg.MTU), "up"},
		{"sysctl", "-w", "net.ipv4.ip_forward=1"},
	}

	for _, c := range cmds {
		out, err := exec.Command(c[0], c[1:]...).CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("command %v failed: %v (%s)", c, err, string(out))
		}
	}

	// Ensure NAT masquerade & forwarding rules exist without duplicating them
	if err := ensureIptablesRule("nat", "POSTROUTING", "-s", subnet, "-o", cfg.WAN, "-j", "MASQUERADE"); err != nil {
		return nil, err
	}
	if err := ensureIptablesRule("filter", "FORWARD", "-i", ifaceName, "-j", "ACCEPT"); err != nil {
		return nil, err
	}
	if err := ensureIptablesRule("filter", "FORWARD", "-o", ifaceName, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"); err != nil {
		return nil, err
	}

	cleanup := func() {
		_ = exec.Command("iptables", "-t", "nat", "-D", "POSTROUTING", "-s", subnet, "-o", cfg.WAN, "-j", "MASQUERADE").Run()
		_ = exec.Command("iptables", "-D", "FORWARD", "-i", ifaceName, "-j", "ACCEPT").Run()
		_ = exec.Command("iptables", "-D", "FORWARD", "-o", ifaceName, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT").Run()
	}
	return cleanup, nil
}

func ensureIptablesRule(table, chain string, ruleArgs ...string) error {
	checkArgs := append([]string{"-t", table, "-C", chain}, ruleArgs...)
	if err := exec.Command("iptables", checkArgs...).Run(); err == nil {
		return nil
	}
	addArgs := append([]string{"-t", table, "-A", chain}, ruleArgs...)
	out, err := exec.Command("iptables", addArgs...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables -t %s -A %s failed: %w (%s)", table, chain, err, string(out))
	}
	return nil
}
