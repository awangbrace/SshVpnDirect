//go:build darwin

package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const ipBoundIf = 25 // IP_BOUND_IF on macOS

type PhysicalRoute struct {
	Gateway        string
	IfIndex        uint32
	DevName        string
	NetworkService string
}

var (
	macOrigDNSService string
	macOrigDNSServers []string
	macProxyService   string
)

func isAdmin() bool {
	return os.Geteuid() == 0
}

func findMacNetworkService(devName string) string {
	out, err := exec.Command("networksetup", "-listallhardwareports").CombinedOutput()
	if err != nil {
		return "Wi-Fi"
	}
	lines := strings.Split(string(out), "\n")
	var currentPort string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Hardware Port:") {
			currentPort = strings.TrimSpace(strings.TrimPrefix(line, "Hardware Port:"))
		} else if strings.HasPrefix(line, "Device:") {
			dev := strings.TrimSpace(strings.TrimPrefix(line, "Device:"))
			if dev == devName && currentPort != "" {
				return currentPort
			}
		}
	}
	return "Wi-Fi"
}

func getPhysicalDefaultRoute() (PhysicalRoute, error) {
	out, err := exec.Command("route", "-n", "get", "default").CombinedOutput()
	if err != nil {
		return PhysicalRoute{}, fmt.Errorf("route get default 失败: %w", err)
	}
	var gw, dev string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "gateway:") {
			gw = strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
		} else if strings.HasPrefix(line, "interface:") {
			dev = strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
		}
	}
	if dev == "" {
		return PhysicalRoute{}, fmt.Errorf("未找到 macOS 默认物理网卡")
	}
	ifIdx := uint32(0)
	if iface, err := net.InterfaceByName(dev); err == nil {
		ifIdx = uint32(iface.Index)
	}
	return PhysicalRoute{
		Gateway:        gw,
		IfIndex:        ifIdx,
		DevName:        dev,
		NetworkService: findMacNetworkService(dev),
	}, nil
}

func bindSocketToInterface(ifIndex uint32) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if ifIndex == 0 {
			return nil
		}
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBoundIf, int(ifIndex))
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}

func defaultTunName() string {
	return "utun9"
}

func hevBinaryName() string {
	return "hev-socks5-tunnel"
}

func configureTunAndRoutes(tunName, tunIP, peerIP string, phys PhysicalRoute, sshServerIPs []string, workRoutes []string, bypassLan bool) ([][]string, error) {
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
		return nil, fmt.Errorf("等待 macOS 虚拟网卡 %s 创建超时", tunName)
	}

	_ = exec.Command("ifconfig", tunName, "inet", tunIP, peerIP, "netmask", "255.255.255.252", "mtu", "8500", "up").Run()

	var cleanup [][]string
	addRoute := func(args ...string) error {
		cmdArgs := append([]string{"-n", "add"}, args...)
		out, err := exec.Command("route", cmdArgs...).CombinedOutput()
		if err != nil && !strings.Contains(strings.ToLower(string(out)), "file exists") {
			return fmt.Errorf("route %v 失败: %v (%s)", cmdArgs, err, strings.TrimSpace(string(out)))
		}
		cleanup = append(cleanup, append([]string{"-n", "delete"}, args...))
		return nil
	}

	if phys.Gateway != "" {
		for _, ip := range sshServerIPs {
			if ip != "" {
				_ = addRoute("-host", ip, phys.Gateway)
			}
		}
		_ = addRoute("-host", "223.5.5.5", phys.Gateway)
		_ = addRoute("-host", "119.29.29.29", phys.Gateway)
		if bypassLan {
			_ = addRoute("-net", "10.0.0.0/8", phys.Gateway)
			_ = addRoute("-net", "172.16.0.0/12", phys.Gateway)
			_ = addRoute("-net", "192.168.0.0/16", phys.Gateway)
		}
	}

	if err := addRoute("-net", "0.0.0.0/1", peerIP); err != nil {
		return cleanup, err
	}
	if err := addRoute("-net", "128.0.0.0/1", peerIP); err != nil {
		return cleanup, err
	}

	// Work-network CIDRs override the bypassLan pins above.
	for _, cidr := range workRoutes {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		normalized, err := normalizeCIDRString(cidr)
		if err != nil {
			return cleanup, err
		}
		if err := addRoute("-net", normalized, peerIP); err != nil {
			return cleanup, err
		}
	}

	// Backup and set macOS DNS server to 198.18.0.1
	if phys.NetworkService != "" {
		out, err := exec.Command("networksetup", "-getdnsservers", phys.NetworkService).CombinedOutput()
		if err == nil {
			txt := strings.TrimSpace(string(out))
			macOrigDNSService = phys.NetworkService
			if strings.Contains(txt, "There aren't any DNS Servers") || txt == "" {
				macOrigDNSServers = []string{"Empty"}
			} else {
				macOrigDNSServers = strings.Fields(txt)
			}
		}
		_ = exec.Command("networksetup", "-setdnsservers", phys.NetworkService, tunIP).Run()
		_ = exec.Command("dscacheutil", "-flushcache").Run()
	}

	return cleanup, nil
}

func cleanupPlatformRoutes(routes [][]string) {
	for i := len(routes) - 1; i >= 0; i-- {
		_ = exec.Command("route", routes[i]...).Run()
	}
	if macOrigDNSService != "" && len(macOrigDNSServers) > 0 {
		args := append([]string{"-setdnsservers", macOrigDNSService}, macOrigDNSServers...)
		_ = exec.Command("networksetup", args...).Run()
		_ = exec.Command("dscacheutil", "-flushcache").Run()
		macOrigDNSService = ""
		macOrigDNSServers = nil
	}
}

func setSystemProxy(enable bool, httpAddr, socksAddr string) {
	svc := macProxyService
	if svc == "" {
		if phys, err := getPhysicalDefaultRoute(); err == nil && phys.NetworkService != "" {
			svc = phys.NetworkService
		} else {
			svc = "Wi-Fi"
		}
		macProxyService = svc
	}
	if enable {
		if h, p, err := net.SplitHostPort(httpAddr); err == nil {
			_ = exec.Command("networksetup", "-setwebproxy", svc, h, p).Run()
			_ = exec.Command("networksetup", "-setsecurewebproxy", svc, h, p).Run()
			_ = exec.Command("networksetup", "-setwebproxystate", svc, "on").Run()
			_ = exec.Command("networksetup", "-setsecurewebproxystate", svc, "on").Run()
		}
		if h, p, err := net.SplitHostPort(socksAddr); err == nil {
			_ = exec.Command("networksetup", "-setsocksfirewallproxy", svc, h, p).Run()
			_ = exec.Command("networksetup", "-setsocksfirewallproxystate", svc, "on").Run()
		}
		_ = exec.Command("networksetup", "-setproxybypassdomains", svc, "localhost", "127.0.0.1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "*.local").Run()
	} else {
		_ = exec.Command("networksetup", "-setwebproxystate", svc, "off").Run()
		_ = exec.Command("networksetup", "-setsecurewebproxystate", svc, "off").Run()
		_ = exec.Command("networksetup", "-setsocksfirewallproxystate", svc, "off").Run()
		macProxyService = ""
	}
	_ = strconv.Itoa(0)
}

func openBrowser(url string) {
	_ = exec.Command("open", url).Start()
}
