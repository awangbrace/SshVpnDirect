//go:build linux || darwin

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// EndpointConfig describes one SSH endpoint. The top-level Profile fields are the
// default endpoint (usually the internet exit); Work reuses this shape for the
// optional second endpoint that can reach the intranet.
type EndpointConfig struct {
	Host             string `json:"host"`
	Port             int    `json:"port"`
	Username         string `json:"username"`
	AuthType         string `json:"authType"` // "private_key" or "password"
	Password         string `json:"password"`
	PrivateKeyPem    string `json:"privateKeyPem"`
	KeyPassphrase    string `json:"keyPassphrase"`
	ExpectedHostHash string `json:"expectedHostHash"`
	PoolSize         int    `json:"poolSize"`
}

type Profile struct {
	Host             string `json:"host"`
	Port             int    `json:"port"`
	Username         string `json:"username"`
	AuthType         string `json:"authType"` // "private_key" or "password"
	Password         string `json:"password"`
	PrivateKeyPem    string `json:"privateKeyPem"`
	KeyPassphrase    string `json:"keyPassphrase"`
	ExpectedHostHash string `json:"expectedHostHash"`
	BypassChina      bool   `json:"bypassChina"`
	BypassLan        bool   `json:"bypassLan"`
	SocksOnly        bool   `json:"socksOnly"`
	SocksListenPort  int    `json:"socksListenPort"`
	SetSystemProxy   bool   `json:"setSystemProxy"`
	DnsServer        string `json:"dnsServer"`
	DnsPort          int    `json:"dnsPort"`
	PoolSize         int    `json:"poolSize"`

	// DirectHosts 强制直连的目标（IP / CIDR / 域名），如 120.26.116.164。
	// 命中后不走 SSH，也会加入 Windows 系统代理例外，让浏览器完全绕过本地代理。
	DirectHosts []string `json:"directHosts"`

	// 工作网第二出口（可选）。命中 WorkRoutes / WorkDomains 的目标走 Work 这台 SSH，
	// 其余目标仍走上面的默认出口。Work.Host 留空即保持旧的单出口行为。
	Work        EndpointConfig `json:"work"`
	WorkRoutes  []string       `json:"workRoutes"`  // CIDR 列表，如 172.16.0.0/12
	WorkDomains []string       `json:"workDomains"` // 域名后缀列表，如 corp.example.com
}

var customConfigPath string

func defaultProfile() Profile {
	return Profile{
		Port:            22,
		AuthType:        "private_key",
		BypassChina:     true,
		BypassLan:       true,
		SocksOnly:       false,
		SocksListenPort: 10808,
		SetSystemProxy:  true,
		DnsServer:       "8.8.8.8",
		DnsPort:         53,
		PoolSize:        3,
		Work: EndpointConfig{
			Port:     22,
			AuthType: "private_key",
			PoolSize: 2,
		},
	}
}

// normalizeEndpoint fills safe defaults for a secondary endpoint.
func normalizeEndpoint(e *EndpointConfig, defaultPool int) {
	if e.Port <= 0 || e.Port > 65535 {
		e.Port = 22
	}
	if e.AuthType != "password" && e.AuthType != "private_key" {
		e.AuthType = "private_key"
	}
	if e.PoolSize < 1 || e.PoolSize > 4 {
		e.PoolSize = defaultPool
	}
}

func configFilePath() string {
	if customConfigPath != "" {
		return customConfigPath
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dir := filepath.Join(home, ".config", "sshvpndirect")
		_ = os.MkdirAll(dir, 0700)
		return filepath.Join(dir, "config.json")
	}
	return "sshvpn_config.json"
}

func saveProfile(p Profile) error {
	path := configFilePath()
	_ = os.MkdirAll(filepath.Dir(path), 0700)
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0600)
}

func loadProfile() Profile {
	p := defaultProfile()
	raw, err := os.ReadFile(configFilePath())
	if err != nil || len(raw) == 0 {
		return p
	}
	_ = json.Unmarshal(raw, &p)
	if p.Port <= 0 || p.Port > 65535 {
		p.Port = 22
	}
	if p.AuthType != "password" && p.AuthType != "private_key" {
		p.AuthType = "private_key"
	}
	if p.SocksListenPort <= 0 || p.SocksListenPort > 65535 {
		p.SocksListenPort = 10808
	}
	if p.DnsServer == "" {
		p.DnsServer = "8.8.8.8"
	}
	if p.DnsPort <= 0 || p.DnsPort > 65535 {
		p.DnsPort = 53
	}
	if p.PoolSize < 1 || p.PoolSize > 4 {
		p.PoolSize = 3
	}
	normalizeEndpoint(&p.Work, 2)
	p.DirectHosts = normalizeDirectHosts(p.DirectHosts)
	return p
}
