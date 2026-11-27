//go:build windows

package netcfg

import (
	"fmt"
	"net/netip"
	"sort"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// AppliedState tracks routes added outside the TUN LUID so they can be cleanly removed on disconnect.
type AppliedState struct {
	TunLUID         winipcfg.LUID
	OrigGatewayLUID winipcfg.LUID
	OrigNextHop     netip.Addr
	PinnedRoutes    []netip.Prefix
	HasIPv6Config   bool
}

// FindDefaultGateway locates the active IPv4 default route (0.0.0.0/0) with lowest total metric.
func FindDefaultGateway(excludeLUID winipcfg.LUID) (winipcfg.LUID, netip.Addr, error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return 0, netip.Addr{}, fmt.Errorf("GetIPForwardTable2: %w", err)
	}

	type candidate struct {
		luid    winipcfg.LUID
		nextHop netip.Addr
		metric  uint32
	}
	var cands []candidate

	for _, r := range rows {
		if r.InterfaceLUID == excludeLUID {
			continue
		}
		pfx := r.DestinationPrefix.Prefix()
		if pfx.Bits() != 0 || !pfx.Addr().Is4() {
			continue
		}
		nh := r.NextHop.Addr()
		if !nh.IsValid() || nh.IsUnspecified() {
			continue
		}
		totalMetric := r.Metric
		if ipif, err := r.InterfaceLUID.IPInterface(windows.AF_INET); err == nil {
			totalMetric += ipif.Metric
		}
		cands = append(cands, candidate{
			luid:    r.InterfaceLUID,
			nextHop: nh,
			metric:  totalMetric,
		})
	}

	if len(cands) == 0 {
		return 0, netip.Addr{}, fmt.Errorf("no active IPv4 default gateway found")
	}

	sort.Slice(cands, func(i, j int) bool { return cands[i].metric < cands[j].metric })
	return cands[0].luid, cands[0].nextHop, nil
}

func cleanupAddressesOnDisconnectedInterfaces(family winipcfg.AddressFamily, addresses []netip.Prefix) {
	if len(addresses) == 0 {
		return
	}
	addrHash := make(map[netip.Addr]bool, len(addresses))
	for _, a := range addresses {
		addrHash[a.Addr()] = true
	}
	interfaces, err := winipcfg.GetAdaptersAddresses(family, winipcfg.GAAFlagDefault)
	if err != nil {
		return
	}
	for _, iface := range interfaces {
		if iface.OperStatus == winipcfg.IfOperStatusUp {
			continue
		}
		for address := iface.FirstUnicastAddress; address != nil; address = address.Next {
			if ip, ok := netip.AddrFromSlice(address.Address.IP()); ok && addrHash[ip] {
				prefix := netip.PrefixFrom(ip, int(address.OnLinkPrefixLength))
				_ = iface.LUID.DeleteIPAddress(prefix)
			}
		}
	}
}

func retryWinIP(fn func() error) error {
	var err error
	for attempt := 0; attempt < 8; attempt++ {
		err = fn()
		if err == nil {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return err
}

// ConfigureTunnel sets Wintun routes, IPv4/IPv6 addresses, MTU, DNS, and endpoint host bypass route
// following official wireguard-windows sequencing (routes BEFORE IP addresses, DAD=0, RouterDiscoveryDisabled).
func ConfigureTunnel(
	tunLUIDRaw uint64,
	addressCIDR string,
	addressV6CIDR string,
	endpointIPStr string,
	dnsServers []string,
	allowedIPs []string,
	bypassCIDRs []string,
	mtu int,
) (*AppliedState, error) {
	tunLUID := winipcfg.LUID(tunLUIDRaw)

	origLUID, origNextHop, err := FindDefaultGateway(tunLUID)
	if err != nil {
		return nil, err
	}

	addrPrefix, err := netip.ParsePrefix(addressCIDR)
	if err != nil {
		return nil, fmt.Errorf("invalid address_cidr %q: %w", addressCIDR, err)
	}

	state := &AppliedState{
		TunLUID:         tunLUID,
		OrigGatewayLUID: origLUID,
		OrigNextHop:     origNextHop,
	}

	// 1. Pin host bypass route for the VPN endpoint via original gateway BEFORE hijacking default route.
	if epIP, err := netip.ParseAddr(endpointIPStr); err == nil {
		if epIP.Is4() {
			epPrefix := netip.PrefixFrom(epIP, 32)
			_ = origLUID.DeleteRoute(epPrefix, origNextHop)
			if err := origLUID.AddRoute(epPrefix, origNextHop, 1); err != nil {
				return nil, fmt.Errorf("AddRoute(%s via %s): %w", epPrefix, origNextHop, err)
			}
			state.PinnedRoutes = append(state.PinnedRoutes, epPrefix)
		} else if epIP.Is6() {
			epPrefix := netip.PrefixFrom(epIP, 128)
			_ = origLUID.DeleteRoute(epPrefix, netip.IPv6Unspecified())
			if err := origLUID.AddRoute(epPrefix, netip.IPv6Unspecified(), 1); err == nil {
				state.PinnedRoutes = append(state.PinnedRoutes, epPrefix)
			}
		}
	}

	// 2. Pin split-tunnel bypass CIDRs via original gateway, skipping any CIDR that overlaps the TUN IP.
	for _, raw := range bypassCIDRs {
		if pfx, err := netip.ParsePrefix(raw); err == nil && pfx.Addr().Is4() {
			if pfx.Contains(addrPrefix.Addr()) {
				continue
			}
			_ = origLUID.DeleteRoute(pfx, origNextHop)
			if err := origLUID.AddRoute(pfx, origNextHop, 1); err == nil {
				state.PinnedRoutes = append(state.PinnedRoutes, pfx)
			}
		}
	}

	// 3. Parse IPv4 & IPv6 AllowedIPs before setting routes.
	var routes []*winipcfg.RouteData
	var v6Routes []*winipcfg.RouteData
	hasDefaultV4 := false
	for _, raw := range allowedIPs {
		pfx, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		if pfx.Addr().Is4() {
			if pfx.Bits() == 0 {
				hasDefaultV4 = true
				continue
			}
			routes = append(routes, &winipcfg.RouteData{
				Destination: pfx.Masked(),
				NextHop:     netip.IPv4Unspecified(),
				Metric:      0,
			})
		} else if pfx.Addr().Is6() {
			if pfx.Bits() == 0 {
				v6Routes = []*winipcfg.RouteData{
					{Destination: netip.MustParsePrefix("::/1"), NextHop: netip.IPv6Unspecified(), Metric: 0},
					{Destination: netip.MustParsePrefix("8000::/1"), NextHop: netip.IPv6Unspecified(), Metric: 0},
				}
			} else {
				v6Routes = append(v6Routes, &winipcfg.RouteData{
					Destination: pfx.Masked(),
					NextHop:     netip.IPv6Unspecified(),
					Metric:      0,
				})
			}
		}
	}
	// Only add 0.0.0.0/1 + 128.0.0.0/1 when 0.0.0.0/0 is allowed or AllowedIPs is empty (never hijack IPv4 on IPv6-only AllowedIPs).
	if hasDefaultV4 || (len(routes) == 0 && len(v6Routes) == 0) {
		routes = append(routes,
			&winipcfg.RouteData{
				Destination: netip.MustParsePrefix("0.0.0.0/1"),
				NextHop:     netip.IPv4Unspecified(),
				Metric:      0,
			},
			&winipcfg.RouteData{
				Destination: netip.MustParsePrefix("128.0.0.0/1"),
				NextHop:     netip.IPv4Unspecified(),
				Metric:      0,
			},
		)
	}

	if err := retryWinIP(func() error {
		return tunLUID.SetRoutesForFamily(windows.AF_INET, routes)
	}); err != nil {
		state.Cleanup()
		return nil, fmt.Errorf("SetRoutesForFamily: %w", err)
	}

	// 4. Assign TUN IPv4 address after SetRoutesForFamily so local interface routes are preserved.
	if err := retryWinIP(func() error {
		err := tunLUID.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{addrPrefix})
		if err == windows.ERROR_OBJECT_ALREADY_EXISTS {
			cleanupAddressesOnDisconnectedInterfaces(windows.AF_INET, []netip.Prefix{addrPrefix})
			err = tunLUID.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{addrPrefix})
		}
		return err
	}); err != nil {
		state.Cleanup()
		return nil, fmt.Errorf("SetIPAddressesForFamily: %w", err)
	}

	// 5. Configure MTU, disable DAD & router discovery, and set metric=0 on Wintun adapter.
	if mtu <= 0 {
		mtu = 1420
	}
	if ipif, err := tunLUID.IPInterface(windows.AF_INET); err == nil {
		ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
		ipif.DadTransmits = 0
		ipif.ManagedAddressConfigurationSupported = false
		ipif.OtherStatefulConfigurationSupported = false
		ipif.NLMTU = uint32(mtu)
		ipif.UseAutomaticMetric = false
		ipif.Metric = 0
		_ = ipif.Set()
	}

	// 6. Configure DNS servers on Wintun adapter.
	var dnsAddrs []netip.Addr
	for _, s := range dnsServers {
		if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
			dnsAddrs = append(dnsAddrs, a)
		}
	}
	if len(dnsAddrs) == 0 {
		dnsAddrs = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	if err := tunLUID.SetDNS(windows.AF_INET, dnsAddrs, nil); err != nil {
		state.Cleanup()
		return nil, fmt.Errorf("SetDNS: %w", err)
	}

	// 7. IPv6: ONLY bind and route IPv6 on Wintun when AllowedIPs explicitly includes IPv6 CIDRs.
	// External IPv6 leaks on IPv4-only tunnels are blocked by WFP Kill-Switch without poisoning Windows IPv6 routes.
	v6Pfx, v6Err := netip.ParsePrefix(addressV6CIDR)
	if len(v6Routes) > 0 && v6Err == nil && v6Pfx.Addr().Is6() {
		if err := tunLUID.SetRoutesForFamily(windows.AF_INET6, v6Routes); err == nil {
			if err := tunLUID.SetIPAddressesForFamily(windows.AF_INET6, []netip.Prefix{v6Pfx}); err == nil {
				state.HasIPv6Config = true
				if ipif6, err := tunLUID.IPInterface(windows.AF_INET6); err == nil {
					ipif6.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
					ipif6.DadTransmits = 0
					ipif6.ManagedAddressConfigurationSupported = false
					ipif6.OtherStatefulConfigurationSupported = false
					ipif6.NLMTU = uint32(mtu)
					ipif6.UseAutomaticMetric = false
					ipif6.Metric = 0
					_ = ipif6.Set()
				}
				var dnsV6Addrs []netip.Addr
				for _, s := range dnsServers {
					if a, err := netip.ParseAddr(s); err == nil && a.Is6() {
						dnsV6Addrs = append(dnsV6Addrs, a)
					}
				}
				if len(dnsV6Addrs) > 0 {
					_ = tunLUID.SetDNS(windows.AF_INET6, dnsV6Addrs, nil)
				}
			}
		}
	}

	return state, nil
}

// Cleanup removes pinned bypass routes and flushes TUN DNS/routes.
func (s *AppliedState) Cleanup() {
	if s == nil {
		return
	}
	for _, pfx := range s.PinnedRoutes {
		_ = s.OrigGatewayLUID.DeleteRoute(pfx, s.OrigNextHop)
	}
	_ = s.TunLUID.FlushDNS(windows.AF_INET)
	_ = s.TunLUID.FlushRoutes(windows.AF_INET)
	_ = s.TunLUID.FlushIPAddresses(windows.AF_INET)
	if s.HasIPv6Config {
		_ = s.TunLUID.FlushDNS(windows.AF_INET6)
		_ = s.TunLUID.FlushRoutes(windows.AF_INET6)
		_ = s.TunLUID.FlushIPAddresses(windows.AF_INET6)
	}
}
