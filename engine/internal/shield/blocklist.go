package shield

import (
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type BlockedEvent struct {
	Domain        string `json:"domain"`
	Category      string `json:"category"`
	Source        string `json:"source"`
	TimestampUnix int64  `json:"timestamp_unix"`
}

type Stats struct {
	Enabled          bool           `json:"enabled"`
	BuiltInRuleCount int            `json:"built_in_rule_count"`
	CustomRuleCount  int            `json:"custom_rule_count"`
	BlockedHits      uint64         `json:"blocked_hits"`
	CustomDomains    []string       `json:"custom_domains,omitempty"`
	RecentBlocked    []BlockedEvent `json:"recent_blocked,omitempty"`
}

type Blocklist struct {
	enabled atomic.Bool
	hits    atomic.Uint64

	mu            sync.RWMutex
	builtIn       map[string]string
	custom        map[string]struct{}
	customOrdered []string
	recent        []BlockedEvent
}

var defaultThreatDomains = map[string]string{
	// Ad & Tracker networks
	"doubleclick.net":              "Tracker/Ad",
	"googlesyndication.com":        "Ad",
	"googleadservices.com":         "Ad",
	"google-analytics.com":         "Tracker",
	"googletagmanager.com":         "Tracker",
	"app-measurement.com":          "Telemetry",
	"scorecardresearch.com":        "Tracker",
	"adnxs.com":                    "Ad",
	"criteo.com":                   "Ad/Tracker",
	"taboola.com":                  "Ad",
	"outbrain.com":                 "Ad",
	"pubmatic.com":                 "Ad",
	"rubiconproject.com":           "Ad",
	"openx.net":                    "Ad",
	"casalemedia.com":              "Ad",
	"hotjar.com":                   "Tracker",
	"clarity.ms":                   "Tracker",
	"mixpanel.com":                 "Tracker",
	"amplitude.com":                "Tracker",
	"segment.io":                   "Tracker",
	"ads.yahoo.com":                "Ad",
	"advertising.com":              "Ad",
	"smartadserver.com":            "Ad",
	"2mdn.net":                     "Ad",
	"analytics.tiktok.com":         "Telemetry",
	"telemetry.microsoft.com":      "Telemetry",
	"vortex.data.microsoft.com":    "Telemetry",
	"watson.telemetry.microsoft.com": "Telemetry",
	"tracking.miui.com":            "Telemetry",
	"metrics.icloud.com":           "Telemetry",
	"eicar.org":                    "Malware-Test",
	"malware.testing.google.test":  "Malware-Test",
}

func NewBlocklist() *Blocklist {
	b := &Blocklist{
		builtIn: make(map[string]string, len(defaultThreatDomains)),
		custom:  make(map[string]struct{}),
	}
	for k, v := range defaultThreatDomains {
		b.builtIn[k] = v
	}
	b.enabled.Store(true)
	return b
}

func (b *Blocklist) SetEnabled(on bool) {
	b.enabled.Store(on)
}

func (b *Blocklist) IsEnabled() bool {
	return b.enabled.Load()
}

func NormalizeHost(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.Trim(s, "[]")
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimSuffix(s, ".")
	return s
}

func (b *Blocklist) SetCustomDomains(domains []string) {
	cleaned := make([]string, 0, len(domains))
	set := make(map[string]struct{}, len(domains))
	for _, raw := range domains {
		norm := NormalizeHost(raw)
		if norm == "" || strings.ContainsAny(norm, " /\\") {
			continue
		}
		if _, ok := set[norm]; !ok {
			set[norm] = struct{}{}
			cleaned = append(cleaned, norm)
		}
	}

	b.mu.Lock()
	b.custom = set
	b.customOrdered = cleaned
	b.mu.Unlock()
}

func (b *Blocklist) matchLocked(host string) (string, bool) {
	cur := host
	for cur != "" {
		if _, ok := b.custom[cur]; ok {
			return "Custom", true
		}
		if cat, ok := b.builtIn[cur]; ok {
			return cat, true
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot+1 >= len(cur) {
			break
		}
		cur = cur[dot+1:]
	}
	return "", false
}

// CheckHost returns true if host matches built-in threat/tracker domains or custom blocklist when enabled.
func (b *Blocklist) CheckHost(rawHost string, source string) bool {
	if b == nil || !b.enabled.Load() {
		return false
	}
	host := NormalizeHost(rawHost)
	if host == "" || net.ParseIP(host) != nil {
		// Still allow custom exact IP blocking if user explicitly added one
		if host != "" {
			b.mu.RLock()
			_, ipMatched := b.custom[host]
			b.mu.RUnlock()
			if ipMatched {
				b.recordHit(host, "Custom", source)
				return true
			}
		}
		return false
	}

	b.mu.RLock()
	cat, matched := b.matchLocked(host)
	b.mu.RUnlock()
	if !matched {
		return false
	}

	b.recordHit(host, cat, source)
	return true
}

func (b *Blocklist) recordHit(host, category, source string) {
	b.hits.Add(1)
	evt := BlockedEvent{
		Domain:        host,
		Category:      category,
		Source:        source,
		TimestampUnix: time.Now().Unix(),
	}
	b.mu.Lock()
	b.recent = append([]BlockedEvent{evt}, b.recent...)
	if len(b.recent) > 20 {
		b.recent = b.recent[:20]
	}
	b.mu.Unlock()
}

func (b *Blocklist) Stats() Stats {
	if b == nil {
		return Stats{}
	}
	b.mu.RLock()
	customCopy := append([]string(nil), b.customOrdered...)
	recentCopy := append([]BlockedEvent(nil), b.recent...)
	builtInCount := len(b.builtIn)
	customCount := len(b.custom)
	b.mu.RUnlock()

	return Stats{
		Enabled:          b.enabled.Load(),
		BuiltInRuleCount: builtInCount,
		CustomRuleCount:  customCount,
		BlockedHits:      b.hits.Load(),
		CustomDomains:    customCopy,
		RecentBlocked:    recentCopy,
	}
}
