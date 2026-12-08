//go:build linux || darwin

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
)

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
	return p
}
