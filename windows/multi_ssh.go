//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Dialer is the minimal surface the SOCKS5 bridge and DNS proxy need, so they can
// work with either a single SSHPool or a MultiSSH routing between two pools.
type Dialer interface {
	Dial(network, addr string) (net.Conn, error)
}

// workTargetRouter lets the SOCKS5 bridge ask "should this target use the work
// endpoint?" before applying bypassChina / bypassLan direct-connect rules.
type workTargetRouter interface {
	IsWorkTarget(host string) bool
}

// MultiSSH routes each dial to either the default endpoint or the optional work
// endpoint. Targets matching WorkRoutes / WorkDomains go through Work; everything
// else keeps the old behaviour (default endpoint, subject to bypass rules).
type MultiSSH struct {
	Default     *SSHPool
	Work        *SSHPool
	workNets    []*net.IPNet
	workDomains []string
}

// normalizeCIDRString accepts both "172.16.0.0/12" and a bare "172.16.0.5".
func normalizeCIDRString(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("空网段")
	}
	if strings.Contains(s, "/") {
		if _, _, err := net.ParseCIDR(s); err != nil {
			return "", err
		}
		return s, nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return "", fmt.Errorf("无效 IP/CIDR: %s", s)
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.String() + "/32", nil
	}
	return s + "/128", nil
}

func parseWorkCIDRs(raw []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, line := range raw {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cidr, err := normalizeCIDRString(line)
		if err != nil {
			return nil, fmt.Errorf("工作网网段 %q 无效: %w", line, err)
		}
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("工作网网段 %q 无效: %w", line, err)
		}
		out = append(out, ipNet)
	}
	return out, nil
}

func NewMultiSSH(def, work *SSHPool, workRoutes, workDomains []string) (*MultiSSH, error) {
	nets, err := parseWorkCIDRs(workRoutes)
	if err != nil {
		return nil, err
	}
	var domains []string
	for _, d := range workDomains {
		d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if d != "" && !strings.HasPrefix(d, "#") {
			domains = append(domains, d)
		}
	}
	return &MultiSSH{
		Default:     def,
		Work:        work,
		workNets:    nets,
		workDomains: domains,
	}, nil
}

// WorkNets returns the normalized work-network CIDRs that are active.
func (m *MultiSSH) WorkNets() []string {
	out := make([]string, 0, len(m.workNets))
	for _, n := range m.workNets {
		out = append(out, n.String())
	}
	return out
}

// WorkDomains returns the configured work-domain suffixes.
func (m *MultiSSH) WorkDomains() []string {
	return append([]string(nil), m.workDomains...)
}

// IsWorkTarget reports whether host should be dialed through the work endpoint.
func (m *MultiSSH) IsWorkTarget(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, n := range m.workNets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, d := range m.workDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func (m *MultiSSH) Dial(network, addr string) (net.Conn, error) {
	pool := m.Default
	if m.Work != nil {
		if host, _, err := net.SplitHostPort(addr); err == nil && m.IsWorkTarget(host) {
			pool = m.Work
		}
	}
	if pool == nil {
		if m.Work != nil {
			if host, _, err := net.SplitHostPort(addr); err == nil && m.IsWorkTarget(host) {
				return nil, fmt.Errorf("工作网 SSH 隧道尚未就绪")
			}
		}
		return nil, fmt.Errorf("主 SSH 隧道尚未就绪（正在重连或未配置）")
	}
	return pool.Dial(network, addr)
}

func (m *MultiSSH) AliveCount() (int, int) {
	alive, total := 0, 0
	if m.Default != nil {
		a, t := m.Default.AliveCount()
		alive += a
		total += t
	}
	if m.Work != nil {
		a, t := m.Work.AliveCount()
		alive += a
		total += t
	}
	return alive, total
}

func (m *MultiSSH) Close() {
	if m.Default != nil {
		m.Default.Close()
	}
	if m.Work != nil {
		m.Work.Close()
	}
}

// cidrToDestMask converts "172.16.0.0/12" to ("172.16.0.0", "255.240.0.0").
func cidrToDestMask(cidr string) (string, string, error) {
	cidr, err := normalizeCIDRString(cidr)
	if err != nil {
		return "", "", err
	}
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", "", err
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return "", "", fmt.Errorf("仅支持 IPv4 网段: %s", cidr)
	}
	mask := net.IP(ipNet.Mask).To4()
	if mask == nil {
		return "", "", fmt.Errorf("仅支持 IPv4 网段: %s", cidr)
	}
	return ip4.String(), mask.String(), nil
}

// buildEndpointSSHConfig builds auth + TOFU host-key verification for one endpoint.
// onLearnFingerprint is called once when ExpectedHostHash was empty.
func buildEndpointSSHConfig(e EndpointConfig, onLearnFingerprint func(string)) (*ssh.ClientConfig, error) {
	var authMethods []ssh.AuthMethod
	if e.AuthType == "password" {
		if e.Password == "" {
			return nil, fmt.Errorf("请填写 SSH 密码")
		}
		authMethods = append(authMethods, ssh.Password(e.Password))
	} else {
		pem := strings.TrimSpace(e.PrivateKeyPem)
		if pem == "" {
			return nil, fmt.Errorf("请导入或粘贴 SSH 私钥")
		}
		var signer ssh.Signer
		var err error
		if e.KeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(pem), []byte(e.KeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(pem))
		}
		if err != nil {
			return nil, fmt.Errorf("解析私钥失败: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}

	expected := strings.TrimSpace(e.ExpectedHostHash)
	var mu sync.Mutex
	hostKeyCb := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		sum := sha256.Sum256(key.Marshal())
		actualFP := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
		mu.Lock()
		exp := expected
		mu.Unlock()
		if exp == "" {
			mu.Lock()
			expected = actualFP
			mu.Unlock()
			if onLearnFingerprint != nil {
				onLearnFingerprint(actualFP)
			}
			return nil
		}
		if actualFP != exp {
			return fmt.Errorf("服务器主机指纹不匹配! 期望 %s, 实际 %s", exp, actualFP)
		}
		return nil
	}

	return &ssh.ClientConfig{
		User:            strings.TrimSpace(e.Username),
		Auth:            authMethods,
		HostKeyCallback: hostKeyCb,
		Timeout:         15 * time.Second,
	}, nil
}

// resolveIPv4 resolves an SSH host to an IPv4 literal (for pinning its route to
// the physical NIC in TUN mode).
func resolveIPv4(host string) string {
	host = strings.TrimSpace(host)
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		return ip.To4().String()
	}
	if ips, err := net.LookupIP(host); err == nil {
		for _, ip := range ips {
			if ip4 := ip.To4(); ip4 != nil {
				return ip4.String()
			}
		}
	}
	return ""
}
