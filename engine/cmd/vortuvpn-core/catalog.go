//go:build windows

package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vortuvpn/engine/internal/ipc"
)

const vpnGateApiURL = "https://www.vpngate.net/api/iphone/"

// SetCatalog updates the in-memory profile catalog synced from the Desktop App.
func (e *Engine) SetCatalog(entries []ipc.CatalogEntry) {
	e.mu.Lock()
	defer e.mu.Unlock()
	copied := make([]ipc.CatalogEntry, len(entries))
	copy(copied, entries)
	e.catalog = copied
}

// GetCatalogSummaries returns non-secret server summaries for the browser extension.
func (e *Engine) GetCatalogSummaries() []ipc.ServerSummary {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]ipc.ServerSummary, 0, len(e.catalog))
	for _, entry := range e.catalog {
		out = append(out, entry.ServerSummary)
	}
	return out
}

// FindCatalogEntry locates a server by ID or country code (falling back to best latency).
func (e *Engine) FindCatalogEntry(serverID, countryCode string) (ipc.CatalogEntry, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()

	sid := strings.TrimSpace(serverID)
	if sid != "" {
		for _, entry := range e.catalog {
			if strings.EqualFold(entry.ID, sid) {
				return entry, true
			}
		}
	}

	cc := strings.TrimSpace(strings.ToLower(countryCode))
	if cc != "" {
		var best *ipc.CatalogEntry
		for i := range e.catalog {
			entry := &e.catalog[i]
			if !strings.EqualFold(entry.CountryCode, cc) {
				continue
			}
			if best == nil {
				best = entry
				continue
			}
			curLat := 999999.0
			bestLat := 999999.0
			if entry.LatencyMs != nil {
				curLat = *entry.LatencyMs
			}
			if best.LatencyMs != nil {
				bestLat = *best.LatencyMs
			}
			if curLat < bestLat {
				best = entry
			}
		}
		if best != nil {
			return *best, true
		}
	}
	return ipc.CatalogEntry{}, false
}

var (
	deadCatalogMu sync.Mutex
	deadCatalog   = make(map[string]time.Time)
)

func markCatalogEndpointDead(ep string) {
	if ep == "" {
		return
	}
	deadCatalogMu.Lock()
	deadCatalog[strings.ToLower(ep)] = time.Now().Add(20 * time.Minute)
	deadCatalogMu.Unlock()
}

func isCatalogEndpointDead(ep string) bool {
	if ep == "" {
		return false
	}
	deadCatalogMu.Lock()
	defer deadCatalogMu.Unlock()
	k := strings.ToLower(ep)
	exp, ok := deadCatalog[k]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(deadCatalog, k)
		return false
	}
	return true
}

// RemoveAndBlacklistCatalogEntry removes a failed relay from e.catalog and records its endpoint as temporarily dead.
func (e *Engine) RemoveAndBlacklistCatalogEntry(serverID, endpoint string) int {
	markCatalogEndpointDead(endpoint)
	e.mu.Lock()
	defer e.mu.Unlock()
	kept := make([]ipc.CatalogEntry, 0, len(e.catalog))
	for _, entry := range e.catalog {
		if (serverID != "" && strings.EqualFold(entry.ID, serverID)) ||
			(endpoint != "" && strings.EqualFold(entry.Endpoint, endpoint)) {
			continue
		}
		kept = append(kept, entry)
	}
	e.catalog = kept
	return len(e.catalog)
}

// MergeLiveRelays adds or updates VPNGate live relays inside e.catalog without wiping custom/WARP profiles.
func (e *Engine) MergeLiveRelays(relays []ipc.CatalogEntry) {
	e.mu.Lock()
	defer e.mu.Unlock()

	existingNonPublic := make([]ipc.CatalogEntry, 0, len(e.catalog))
	seenEP := make(map[string]bool)
	for _, entry := range e.catalog {
		if strings.HasPrefix(entry.ID, "vpngate_") {
			continue
		}
		existingNonPublic = append(existingNonPublic, entry)
		seenEP[strings.ToLower(entry.Protocol+"|"+entry.Endpoint)] = true
	}

	for _, r := range relays {
		if isCatalogEndpointDead(r.Endpoint) {
			continue
		}
		key := strings.ToLower(r.Protocol + "|" + r.Endpoint)
		if seenEP[key] {
			continue
		}
		seenEP[key] = true
		existingNonPublic = append(existingNonPublic, r)
	}

	sort.SliceStable(existingNonPublic, func(i, j int) bool {
		li, lj := 999999.0, 999999.0
		if existingNonPublic[i].LatencyMs != nil {
			li = *existingNonPublic[i].LatencyMs
		}
		if existingNonPublic[j].LatencyMs != nil {
			lj = *existingNonPublic[j].LatencyMs
		}
		return li < lj
	})

	e.catalog = existingNonPublic
}

func fetchLiveVpnGateRelays(maxNodes int) ([]ipc.CatalogEntry, error) {
	client := &http.Client{Timeout: 18 * time.Second}
	req, err := http.NewRequest(http.MethodGet, vpnGateApiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "VortuVPN/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("vpngate HTTP %d", resp.StatusCode)
	}
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, err
	}

	type candidate struct {
		entry    ipc.CatalogEntry
		speed    float64
		score    int64
		isTCP    bool
		endpoint string
	}

	var candidates []candidate
	lines := strings.Split(strings.ReplaceAll(string(bodyBytes), "\r\n", "\n"), "\n")
	for _, line := range lines {
		tr := strings.TrimSpace(line)
		if tr == "" || strings.HasPrefix(tr, "*") || strings.HasPrefix(tr, "#") {
			continue
		}
		r := csv.NewReader(strings.NewReader(tr))
		cols, err := r.Read()
		if err != nil || len(cols) < 15 {
			continue
		}
		ip := strings.TrimSpace(cols[1])
		score, _ := strconv.ParseInt(strings.TrimSpace(cols[2]), 10, 64)
		speedBps, _ := strconv.ParseFloat(strings.TrimSpace(cols[4]), 64)
		countryLong := strings.TrimSpace(cols[5])
		countryShort := strings.ToLower(strings.TrimSpace(cols[6]))
		ovpnB64 := strings.TrimSpace(cols[14])
		if ovpnB64 == "" || speedBps < 2_000_000 {
			continue
		}
		ovpnRaw, err := base64.StdEncoding.DecodeString(ovpnB64)
		if err != nil {
			continue
		}
		ovpnText := string(ovpnRaw)
		ep, isTCP := parseOvpnEndpointAndProto(ovpnText)
		if ep == "" || isCatalogEndpointDead(ep) {
			continue
		}
		if host, _, splitErr := net.SplitHostPort(ep); splitErr == nil {
			if parsedIP := net.ParseIP(host); parsedIP != nil && (parsedIP.IsLoopback() || parsedIP.IsPrivate() || parsedIP.IsUnspecified() || parsedIP.IsLinkLocalUnicast()) {
				continue
			}
		}
		if countryShort == "uk" {
			countryShort = "gb"
		}
		mbps := speedBps / 1_000_000.0
		label := fmt.Sprintf("%s · %.0fM (%s)", countryLong, mbps, ip)
		user, pass := "", ""
		if hasOvpnAuthUserPass(ovpnText) {
			user, pass = "vpn", "vpn"
		}
		cfg := ipc.ConnectConfig{
			Protocol:      "OpenVPN",
			ProfileName:   label,
			AdapterName:   "VortuVPN-OVPN",
			Endpoint:      ep,
			DNS:           []string{"1.1.1.1", "1.0.0.1"},
			MTU:           1500,
			KillSwitch:    true,
			BypassLan:     true,
			ShieldEnabled: true,
			OvpnConfig:    ovpnText,
			OvpnUsername:  user,
			OvpnPassword:  pass,
		}
		candidates = append(candidates, candidate{
			entry: ipc.CatalogEntry{
				ServerSummary: ipc.ServerSummary{
					ID:          "vpngate_" + strings.ReplaceAll(ep, ":", "_"),
					Name:        label,
					Protocol:    "OpenVPN",
					Region:      countryLong,
					CountryCode: countryShort,
					Endpoint:    ep,
				},
				Config: cfg,
			},
			speed:    mbps,
			score:    score,
			isTCP:    isTCP,
			endpoint: ep,
		})
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].speed != candidates[j].speed {
			return candidates[i].speed > candidates[j].speed
		}
		return candidates[i].score > candidates[j].score
	})

	var pool []candidate
	perCountryPool := make(map[string]int)
	for _, c := range candidates {
		cc := c.entry.CountryCode
		if cc == "" {
			cc = "globe"
		}
		if perCountryPool[cc] >= 5 {
			continue
		}
		perCountryPool[cc]++
		pool = append(pool, c)
		if len(pool) >= 48 {
			break
		}
	}

	type probed struct {
		cand candidate
		rtt  float64
		ok   bool
	}
	results := make([]probed, len(pool))
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for idx, item := range pool {
		wg.Add(1)
		go func(i int, c candidate) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			rtt, ok := probeOvpnDaemon(c.endpoint, c.isTCP)
			results[i] = probed{cand: c, rtt: rtt, ok: ok}
		}(idx, item)
	}
	wg.Wait()

	var live []probed
	for _, r := range results {
		if r.ok {
			live = append(live, r)
		}
	}
	sort.Slice(live, func(i, j int) bool {
		return live[i].rtt < live[j].rtt
	})

	var selected []ipc.CatalogEntry
	perCountrySel := make(map[string]int)
	for _, item := range live {
		cc := item.cand.entry.CountryCode
		if cc == "" {
			cc = "globe"
		}
		if perCountrySel[cc] >= 3 {
			continue
		}
		perCountrySel[cc]++
		rttCopy := item.rtt
		item.cand.entry.LatencyMs = &rttCopy
		selected = append(selected, item.cand.entry)
		if len(selected) >= maxNodes {
			break
		}
	}
	return selected, nil
}

func parseOvpnEndpointAndProto(ovpnText string) (string, bool) {
	isTCP := false
	firstEP := ""
	for _, raw := range strings.Split(strings.ReplaceAll(ovpnText, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if idx := strings.IndexAny(l, "#;"); idx >= 0 {
			l = strings.TrimSpace(l[:idx])
		}
		if l == "" {
			continue
		}
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		dir := strings.ToLower(f[0])
		if dir == "proto" && len(f) >= 2 && strings.Contains(strings.ToLower(f[1]), "tcp") {
			isTCP = true
		} else if dir == "remote" && len(f) >= 2 && firstEP == "" {
			port := "1194"
			if len(f) >= 3 {
				port = f[2]
			}
			if len(f) >= 4 && strings.Contains(strings.ToLower(f[3]), "tcp") {
				isTCP = true
			}
			firstEP = net.JoinHostPort(f[1], port)
		}
	}
	return firstEP, isTCP
}

func hasOvpnAuthUserPass(ovpnText string) bool {
	for _, raw := range strings.Split(strings.ReplaceAll(ovpnText, "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(raw)
		if strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") {
			continue
		}
		f := strings.Fields(strings.ToLower(l))
		if len(f) > 0 && f[0] == "auth-user-pass" {
			return true
		}
	}
	return false
}

func probeOvpnDaemon(endpoint string, isTCP bool) (float64, bool) {
	if isTCP {
		t0 := time.Now()
		c, err := net.DialTimeout("tcp", endpoint, 2500*time.Millisecond)
		if err != nil {
			return 0, false
		}
		defer c.Close()
		rtt := float64(time.Since(t0).Milliseconds())
		if rtt < 1 {
			rtt = 1
		}
		_ = c.SetDeadline(time.Now().Add(2500 * time.Millisecond))
		frame := make([]byte, 16)
		frame[0] = 0x00
		frame[1] = 0x0E
		frame[2] = 0x38
		_, _ = rand.Read(frame[3:11])
		if _, err := c.Write(frame); err != nil {
			return 0, false
		}
		hdr := make([]byte, 3)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return 0, false
		}
		op := hdr[2] >> 3
		if op == 8 || op == 1 {
			return rtt, true
		}
		return 0, false
	}

	c, err := net.DialTimeout("udp", endpoint, 2000*time.Millisecond)
	if err != nil {
		return 0, false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2000 * time.Millisecond))
	frame := make([]byte, 14)
	frame[0] = 0x38
	_, _ = rand.Read(frame[1:9])
	t0 := time.Now()
	if _, err := c.Write(frame); err != nil {
		return 0, false
	}
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err != nil || n < 1 {
		return 0, false
	}
	rtt := float64(time.Since(t0).Milliseconds())
	if rtt < 1 {
		rtt = 1
	}
	op := buf[0] >> 3
	if op == 8 || op == 1 {
		return rtt, true
	}
	return 0, false
}
