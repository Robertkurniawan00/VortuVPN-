//go:build windows

package main

import (
	"fmt"
	"net"
	"os/exec"
)

func configureServerNetwork(ifaceName string, cfg ServerConfig) (func(), error) {
	ip, ipNet, err := net.ParseCIDR(cfg.Address)
	if err != nil {
		return nil, err
	}
	mask := net.IP(ipNet.Mask).String()
	out, err := exec.Command("netsh", "interface", "ip", "set", "address",
		fmt.Sprintf("name=%s", ifaceName), "source=static",
		fmt.Sprintf("addr=%s", ip.String()), fmt.Sprintf("mask=%s", mask)).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("netsh set address failed: %v (%s)", err, string(out))
	}
	_ = exec.Command("netsh", "interface", "ipv4", "set", "subinterface", ifaceName,
		fmt.Sprintf("mtu=%d", cfg.MTU), "store=active").Run()
	return func() {}, nil
}
