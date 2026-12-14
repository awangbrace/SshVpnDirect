package main

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/binary"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed cn_ipv4.txt
var cnIPv4Raw string

type ipInterval struct {
	start uint32
	end   uint32
}

type routeDecision struct {
	direct      bool
	connectHost string
	expiresAt   time.Time
}

type directRule struct {
	network *net.IPNet
	domain  string
}

type ChinaIPRouter struct {
	intervals   []ipInterval
	physIfIdx   uint32
	directRules []directRule

	mu    sync.RWMutex
	cache map[string]routeDecision
}

func NewChinaIPRouter(physIfIdx uint32) *ChinaIPRouter {
	var raw []ipInterval
	sc := bufio.NewScanner(strings.NewReader(cnIPv4Raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "/")
		if len(parts) != 2 {
			continue
		}
		ip := net.ParseIP(parts[0]).To4()
		if ip == nil {
			continue
		}
		prefix, err := strconv.Atoi(parts[1])
		if err != nil || prefix < 0 || prefix > 32 {
			continue
		}
		ipVal := binary.BigEndian.Uint32(ip)
		var mask uint32
		if prefix > 0 {
			mask = ^uint32(0) << (32 - prefix)
		}
		start := ipVal & mask
		end := start | ^mask
		raw = append(raw, ipInterval{start: start, end: end})
	}
	sort.Slice(raw, func(i, j int) bool { return raw[i].start < raw[j].start })
	var merged []ipInterval
	for _, iv := range raw {
		if len(merged) > 0 && uint64(iv.start) <= uint64(merged[len(merged)-1].end)+1 {
			if iv.end > merged[len(merged)-1].end {
				merged[len(merged)-1].end = iv.end
			}
		} else {
			merged = append(merged, iv)
		}
	}
	return &ChinaIPRouter{
		intervals: merged,
		physIfIdx: physIfIdx,
		cache:     make(map[string]routeDecision, 512),
	}
}

func (r *ChinaIPRouter) IntervalCount() int {
	return len(r.intervals)
}

func (r *ChinaIPRouter) IsChinaIPv4(ip uint32) bool {
	lo, hi := 0, len(r.intervals)-1
	for lo <= hi {
		mid := int(uint(lo+hi) >> 1)
		iv := r.intervals[mid]
		if ip < iv.start {
			hi = mid - 1
		} else if ip > iv.end {
			lo = mid + 1
		} else {
			return true
		}
	}
	return false
}

func isPrivateIPv4(ip uint32) bool {
	b0 := byte(ip >> 24)
	b1 := byte(ip >> 16)
	switch {
	case b0 == 0, b0 == 10, b0 == 127:
		return true
	case b0 == 169 && b1 == 254:
		return true
	case b0 == 172 && b1 >= 16 && b1 <= 31:
		return true
	case b0 == 192 && b1 == 168:
		return true
	case b0 == 100 && b1 >= 64 && b1 <= 127:
		return true
	default:
		return false
	}
}

// SetDirectHosts registers user-forced direct targets (IP, CIDR or domain suffix).
// These always connect directly, even when the rest of the traffic is proxied.
func (r *ChinaIPRouter) SetDirectHosts(hosts []string) {
	for _, raw := range hosts {
		h := strings.TrimSpace(raw)
		if h == "" {
			continue
		}
		if strings.Contains(h, "/") {
			if _, n, err := net.ParseCIDR(h); err == nil {
				r.directRules = append(r.directRules, directRule{network: n})
				continue
			}
		}
		if ip := net.ParseIP(h); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			r.directRules = append(r.directRules, directRule{network: &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}})
			continue
		}
		r.directRules = append(r.directRules, directRule{domain: strings.ToLower(strings.TrimSuffix(h, "."))})
	}
}

func (r *ChinaIPRouter) isDirectHost(host string) bool {
	if len(r.directRules) == 0 {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, rule := range r.directRules {
			if rule.network != nil && rule.network.Contains(ip) {
				return true
			}
		}
		return false
	}
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, rule := range r.directRules {
		if rule.domain == "" {
			continue
		}
		if d == rule.domain || strings.HasSuffix(d, "."+rule.domain) {
			return true
		}
	}
	return false
}

// normalizeDirectHosts trims, drops empty entries and removes duplicates.
func normalizeDirectHosts(hosts []string) []string {
	seen := make(map[string]bool, len(hosts))
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}

func (r *ChinaIPRouter) ResolveRoute(host string, bypassChina, bypassLan bool) (bool, string) {
	if r != nil && r.isDirectHost(host) {
		return true, host
	}
	if !bypassChina && !bypassLan {
		return false, host
	}
	if ip := net.ParseIP(host); ip != nil {
		ip4 := ip.To4()
		if ip4 == nil {
			return false, host
		}
		v := binary.BigEndian.Uint32(ip4)
		if bypassLan && isPrivateIPv4(v) {
			return true, host
		}
		if bypassChina && r.IsChinaIPv4(v) {
			return true, host
		}
		return false, host
	}

	if !bypassChina {
		return false, host
	}

	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if isForceProxyDomain(domain) {
		return false, domain
	}
	now := time.Now()
	r.mu.RLock()
	if entry, ok := r.cache[domain]; ok && entry.expiresAt.After(now) {
		r.mu.RUnlock()
		return entry.direct, entry.connectHost
	}
	r.mu.RUnlock()

	direct, connectHost := r.resolveDomainDomesticDNS(domain)

	r.mu.Lock()
	if len(r.cache) > 2000 {
		r.cache = make(map[string]routeDecision, 512)
	}
	r.cache[domain] = routeDecision{
		direct:      direct,
		connectHost: connectHost,
		expiresAt:   now.Add(5 * time.Minute),
	}
	r.mu.Unlock()
	return direct, connectHost
}

func (r *ChinaIPRouter) resolveDomainDomesticDNS(domain string) (bool, string) {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := &net.Dialer{
				Timeout: 600 * time.Millisecond,
				Control: bindSocketToInterface(r.physIfIdx),
			}
			return d.DialContext(ctx, "udp4", "223.5.5.5:53")
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	ips, err := resolver.LookupIP(ctx, "ip4", domain)
	if err != nil {
		return false, domain
	}
	for _, ip := range ips {
		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}
		v := binary.BigEndian.Uint32(ip4)
		if !isPrivateIPv4(v) && r.IsChinaIPv4(v) {
			return true, ip4.String()
		}
	}
	return false, domain
}

var forceProxySuffixes = []string{
	"google.com", "google.com.hk", "google.co.jp", "google.dev", "googleapis.com",
	"gstatic.com", "googleusercontent.com", "googlevideo.com", "ggpht.com",
	"gvt1.com", "gvt2.com", "youtube.com", "youtu.be", "ytimg.com", "gmail.com",
	"android.com", "chromium.org", "withgoogle.com", "deepmind.com", "firebaseapp.com",
	"web.app", "recaptcha.net", "googlesyndication.com", "googletagmanager.com",
	"google-analytics.com", "goog", "google", "1e100.net", "g.co", "goo.gl", "doubleclick.net", "googleadservices.com", "msftconnecttest.com", "msftncsi.com",
	"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
	"anthropic.com", "claude.ai", "github.com", "githubusercontent.com",
	"githubassets.com", "gitlab.com", "stackoverflow.com", "cloudflare.com",
	"fastly.net", "amazonaws.com", "cloudfront.net", "x.com", "twitter.com",
	"twimg.com", "t.co", "telegram.org", "t.me", "discord.com", "discordapp.com",
	"discord.gg", "reddit.com", "redd.it", "wikipedia.org", "wikimedia.org",
	"whatsapp.com", "instagram.com", "facebook.com", "fbcdn.net", "netflix.com",
	"nflxvideo.net", "spotify.com", "twitch.tv", "medium.com", "notion.so",
	"vercel.app", "huggingface.co", "npmjs.org", "pypi.org", "docker.io",
	"docker.com", "golang.org", "pkg.go.dev",
}

func isForceProxyDomain(domain string) bool {
	for _, suffix := range forceProxySuffixes {
		if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
			return true
		}
	}
	return false
}
