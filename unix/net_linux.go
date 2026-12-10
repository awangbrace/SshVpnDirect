//go:build linux

package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

type PhysicalRoute struct {
	Gateway string
	IfIndex uint32
	DevName string
}

var (
	linuxOrigResolv    []byte
	linuxResolvBacked  bool
	linuxPhysDevCached string
)

func isAdmin() bool {
	return os.Geteuid() == 0
}

func getPhysicalDefaultRoute() (PhysicalRoute, error) {
	out, err := exec.Command("ip", "-4", "route", "show", "default").CombinedOutput()
	if err != nil {
		return PhysicalRoute{}, fmt.Errorf("ip route show default 失败: %w (%s)", err, string(out))
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		var gw, dev string
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "via" {
				gw = fields[i+1]
			}
			if fields[i] == "dev" {
				dev = fields[i+1]
			}
		}
		if dev != "" && dev != "tun0" && dev != "sshvpn0" {
			iface, err := net.InterfaceByName(dev)
			ifIdx := uint32(0)
			if err == nil {
				ifIdx = uint32(iface.Index)
			}
			linuxPhysDevCached = dev
			return PhysicalRoute{Gateway: gw, IfIndex: ifIdx, DevName: dev}, nil
		}
	}
	return PhysicalRoute{}, fmt.Errorf("未找到物理默认网卡路由")
}

func bindSocketToInterface(ifIndex uint32) func(network, address string, c syscall.RawConn) error {
	dev := linuxPhysDevCached
	if dev == "" && ifIndex > 0 {
		if iface, err := net.InterfaceByIndex(int(ifIndex)); err == nil {
			dev = iface.Name
		}
	}
	return func(network, address string, c syscall.RawConn) error {
		if dev == "" {
			return nil
		}
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev)
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}

func defaultTunName() string {
	return "sshvpn0"
}

func hevBinaryName() string {
	return "hev-socks5-tunnel"
}

func configureTunAndRoutes(tunName, tunIP, peerIP string, phys PhysicalRoute, sshServerIPs []string, workRoutes []string, bypassLan bool) ([][]string, error) {
	// Wait for hev-socks5-tunnel to create sshvpn0
	deadline := time.Now().Add(10 * time.Second)
	found := false
	for time.Now().Before(deadline) {
		if _, err := net.InterfaceByName(tunName); err == nil {
			found = true
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !found {
		return nil, fmt.Errorf("等待虚拟网卡 %s 创建超时", tunName)
	}

	_ = exec.Command("ip", "link", "set", "dev", tunName, "up", "mtu", "8500").Run()
	_ = exec.Command("ip", "addr", "replace", tunIP+"/30", "dev", tunName).Run()

	var cleanup [][]string
	addRoute := func(args ...string) error {
		cmdArgs := append([]string{"route", "replace"}, args...)
		out, err := exec.Command("ip", cmdArgs...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("ip %v 失败: %v (%s)", cmdArgs, err, strings.TrimSpace(string(out)))
		}
		cleanup = append(cleanup, append([]string{"route", "del"}, args...))
		return nil
	}

	pinHost := func(dest string) {
		if phys.Gateway != "" {
			_ = addRoute(dest, "via", phys.Gateway, "dev", phys.DevName)
		} else {
			_ = addRoute(dest, "dev", phys.DevName)
		}
	}
	for _, ip := range sshServerIPs {
		if ip != "" {
			pinHost(ip + "/32")
		}
	}
	pinHost("223.5.5.5/32")
	pinHost("119.29.29.29/32")

	if bypassLan {
		pinHost("10.0.0.0/8")
		pinHost("172.16.0.0/12")
		pinHost("192.168.0.0/16")
	}

	if err := addRoute("0.0.0.0/1", "dev", tunName); err != nil {
		return cleanup, err
	}
	if err := addRoute("128.0.0.0/1", "dev", tunName); err != nil {
		return cleanup, err
	}

	// Work-network CIDRs must go into the tunnel even when bypassLan pinned
	// 10/8, 172.16/12 or 192.168/16 to the physical NIC above. A more specific
	// replace overrides those pins.
	for _, cidr := range workRoutes {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		normalized, err := normalizeCIDRString(cidr)
		if err != nil {
			return cleanup, err
		}
		if err := addRoute(normalized, "dev", tunName); err != nil {
			return cleanup, err
		}
	}

	// Backup /etc/resolv.conf and point to our real local DNS proxy 198.18.0.1
	if orig, err := os.ReadFile("/etc/resolv.conf"); err == nil && !linuxResolvBacked {
		linuxOrigResolv = orig
		linuxResolvBacked = true
	}
	_ = os.WriteFile("/etc/resolv.conf", []byte("# Managed by SshVpnDirect\nnameserver "+tunIP+"\n"), 0644)

	return cleanup, nil
}

func cleanupPlatformRoutes(routes [][]string) {
	for i := len(routes) - 1; i >= 0; i-- {
		_ = exec.Command("ip", routes[i]...).Run()
	}
	if linuxResolvBacked && len(linuxOrigResolv) > 0 {
		_ = os.WriteFile("/etc/resolv.conf", linuxOrigResolv, 0644)
		linuxResolvBacked = false
	}
}

func setSystemProxy(enable bool, httpAddr, socksAddr string) {
	// Linux systemd/headless mode does not mutate desktop proxy settings; apps use HTTP/SOCKS5 env vars or TUN
}

func openBrowser(url string) {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return
	}
	_ = exec.Command("xdg-open", url).Start()
}
