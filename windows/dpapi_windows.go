//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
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
	exe, err := os.Executable()
	if err != nil {
		return "sshvpn_config.dpapi"
	}
	return filepath.Join(filepath.Dir(exe), "sshvpn_config.dpapi")
}

func saveProfileEncrypted(p Profile) error {
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	var outBlob windows.DataBlob
	inBlob := windows.DataBlob{
		Size: uint32(len(raw)),
		Data: &raw[0],
	}
	if err := windows.CryptProtectData(&inBlob, nil, nil, 0, nil, 0, &outBlob); err != nil {
		return err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
	enc := unsafe.Slice(outBlob.Data, outBlob.Size)
	return os.WriteFile(configFilePath(), enc, 0600)
}

func loadProfileEncrypted() Profile {
	p := defaultProfile()
	enc, err := os.ReadFile(configFilePath())
	if err != nil || len(enc) == 0 {
		return p
	}
	var outBlob windows.DataBlob
	inBlob := windows.DataBlob{
		Size: uint32(len(enc)),
		Data: &enc[0],
	}
	if err := windows.CryptUnprotectData(&inBlob, nil, nil, 0, nil, 0, &outBlob); err != nil {
		return p
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
	dec := unsafe.Slice(outBlob.Data, outBlob.Size)
	_ = json.Unmarshal(dec, &p)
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
