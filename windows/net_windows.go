//go:build windows

package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ipUnicastIf = 31 // IP_UNICAST_IF in WinSock2
)

var (
	modIphlpapi      = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetBestRoute = modIphlpapi.NewProc("GetBestRoute")
)

type mibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

type PhysicalRoute struct {
	Gateway string
	IfIndex uint32
}

func isAdmin() bool {
	var sid *windows.SID
	err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY,
		2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0,
		&sid,
	)
	if err != nil {
		return false
	}
	defer windows.FreeSid(sid)
	member, err := windows.Token(0).IsMember(sid)
	return err == nil && member
}

func getPhysicalDefaultRoute() (PhysicalRoute, error) {
	// Query best route to 1.1.1.1 (0x01010101)
	dest := binary.LittleEndian.Uint32(net.IPv4(1, 1, 1, 1).To4())
	var row mibIPForwardRow
	r1, _, _ := procGetBestRoute.Call(uintptr(dest), 0, uintptr(unsafe.Pointer(&row)))
	if r1 != 0 {
		return PhysicalRoute{}, fmt.Errorf("GetBestRoute failed with code %d", r1)
	}
	gwBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(gwBytes, row.ForwardNextHop)
	gw := net.IP(gwBytes).String()
	return PhysicalRoute{
		Gateway: gw,
		IfIndex: row.ForwardIfIndex,
	}, nil
}

func htonl(v uint32) uint32 {
	return ((v & 0xFF) << 24) |
		((v & 0xFF00) << 8) |
		((v >> 8) & 0xFF00) |
		((v >> 24) & 0xFF)
}

func bindSocketToInterface(ifIndex uint32) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if ifIndex == 0 {
			return nil
		}
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, int(htonl(ifIndex)))
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}

func runHiddenCmd(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func findInterfaceIndexByName(ifName string, timeout time.Duration) (int, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		ifaces, err := net.Interfaces()
		if err == nil {
			for _, iface := range ifaces {
				if strings.EqualFold(iface.Name, ifName) {
					return iface.Index, nil
				}
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return 0, fmt.Errorf("等待虚拟网卡 %s 创建超时", ifName)
}

func configureTunAndRoutes(tunName string, tunIP string, dnsIP string, phys PhysicalRoute, sshServerIPs []string, workRoutes []string, bypassLan bool) (int, [][]string, error) {
	tunIdx, err := findInterfaceIndexByName(tunName, 10*time.Second)
	if err != nil {
		return 0, nil, err
	}

	// Configure IPv4 address, DNS, MTU, and low interface metric so Windows prefers mapdns
	// Assign on-link peer 198.18.0.2 as default gateway (metric 5) and our real local DNS proxy 198.18.0.1 as DNS
	_, _ = runHiddenCmd("netsh", "interface", "ip", "set", "address",
		"name="+tunName, "static", tunIP, "255.255.255.252", dnsIP, "5")
	_, _ = runHiddenCmd("netsh", "interface", "ip", "set", "dns",
		"name="+tunName, "static", tunIP, "validate=no")
	_, _ = runHiddenCmd("netsh", "interface", "ipv4", "set", "interface",
		tunName, "metric=1")
	_, _ = runHiddenCmd("netsh", "interface", "ipv4", "set", "subinterface",
		tunName, "mtu=8500", "store=active")

	var cleanupRoutes [][]string
	addRoute := func(dest, mask, gw string, ifIdx int, metric int) error {
		args := []string{"add", dest, "mask", mask, gw, "metric", strconv.Itoa(metric), "if", strconv.Itoa(ifIdx)}
		out, err := runHiddenCmd("route", args...)
		if err != nil && !strings.Contains(strings.ToLower(out), "already exists") {
			return fmt.Errorf("route %s failed: %v (%s)", dest, err, out)
		}
		cleanupRoutes = append(cleanupRoutes, []string{"delete", dest, "mask", mask, gw})
		return nil
	}

	// Pin SSH servers + domestic DNS servers to physical NIC
	for _, ip := range sshServerIPs {
		if ip != "" {
			_ = addRoute(ip, "255.255.255.255", phys.Gateway, int(phys.IfIndex), 1)
		}
	}
	_ = addRoute("223.5.5.5", "255.255.255.255", phys.Gateway, int(phys.IfIndex), 1)
	_ = addRoute("119.29.29.29", "255.255.255.255", phys.Gateway, int(phys.IfIndex), 1)

	if bypassLan {
		_ = addRoute("10.0.0.0", "255.0.0.0", phys.Gateway, int(phys.IfIndex), 2)
		_ = addRoute("172.16.0.0", "255.240.0.0", phys.Gateway, int(phys.IfIndex), 2)
		_ = addRoute("192.168.0.0", "255.255.0.0", phys.Gateway, int(phys.IfIndex), 2)
	}

	// Route 0.0.0.0/1 + 128.0.0.0/1 + 198.19.0.0/16 (FakeIP) on-link (gateway 0.0.0.0) into Wintun
	if err := addRoute("0.0.0.0", "128.0.0.0", "0.0.0.0", tunIdx, 5); err != nil {
		return tunIdx, cleanupRoutes, err
	}
	if err := addRoute("128.0.0.0", "128.0.0.0", "0.0.0.0", tunIdx, 5); err != nil {
		return tunIdx, cleanupRoutes, err
	}

	// Work-network CIDRs point at the TUN interface with a lower metric so they
	// win over the bypassLan pins above; the SOCKS layer then dials them via the
	// work-network SSH pool.
	for _, cidr := range workRoutes {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		dest, mask, err := cidrToDestMask(cidr)
		if err != nil {
			return tunIdx, cleanupRoutes, err
		}
		if err := addRoute(dest, mask, "0.0.0.0", tunIdx, 3); err != nil {
			return tunIdx, cleanupRoutes, err
		}
	}
	_, _ = runHiddenCmd("netsh", "interface", "ipv6", "set", "address", "interface="+tunName, "address=fc00::1/126", "store=active")
	_, _ = runHiddenCmd("netsh", "interface", "ipv6", "set", "interface", tunName, "metric=1")
	_, _ = runHiddenCmd("netsh", "interface", "ipv6", "add", "route", "::/1", tunName, "metric=5", "store=active")
	_, _ = runHiddenCmd("netsh", "interface", "ipv6", "add", "route", "8000::/1", tunName, "metric=5", "store=active")
	_, _ = runHiddenCmd("ipconfig", "/flushdns")

	return tunIdx, cleanupRoutes, nil
}

func cleanupWindowsRoutes(routes [][]string) {
	_, _ = runHiddenCmd("netsh", "interface", "ipv6", "delete", "route", "::/1", "SshVpnTun", "store=active")
	_, _ = runHiddenCmd("netsh", "interface", "ipv6", "delete", "route", "8000::/1", "SshVpnTun", "store=active")
	for i := len(routes) - 1; i >= 0; i-- {
		_, _ = runHiddenCmd("route", routes[i]...)
	}
	_, _ = runHiddenCmd("ipconfig", "/flushdns")
}

func openBrowser(url string) {
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

var (
	modWininet             = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOptionW = modWininet.NewProc("InternetSetOptionW")
)

const (
	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37
)

func notifyWinInetProxyChanged() {
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
}

func setWindowsSystemProxy(enable bool, httpAddr string, workRoutes, directHosts []string) {
	regKey := `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	if enable {
		_, _ = runHiddenCmd("reg", "add", regKey, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f")
		_, _ = runHiddenCmd("reg", "add", regKey, "/v", "ProxyServer", "/t", "REG_SZ", "/d", httpAddr, "/f")
		_, _ = runHiddenCmd("reg", "add", regKey, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", proxyOverride(workRoutes, directHosts), "/f")
	} else {
		_, _ = runHiddenCmd("reg", "add", regKey, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f")
	}
	notifyWinInetProxyChanged()
}

// proxyOverride builds the WinINET bypass list. Work-network CIDRs must NOT be
// bypassed in system-proxy mode, otherwise the browser would connect to them
// directly (via the physical gateway) instead of through the work-network pool.
func proxyOverride(workRoutes, directHosts []string) string {
	drop10, drop172, drop192 := false, false, false
	for _, raw := range workRoutes {
		cidr, err := normalizeCIDRString(raw)
		if err != nil {
			continue
		}
		ip, _, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}
		switch {
		case ip4[0] == 10:
			drop10 = true
		case ip4[0] == 172 && ip4[1] == 16:
			drop172 = true
		case ip4[0] == 192 && ip4[1] == 168:
			drop192 = true
		}
	}
	parts := []string{"localhost", "127.*", "<local>"}
	if !drop10 {
		parts = append(parts, "10.*")
	}
	if !drop172 {
		parts = append(parts, "172.16.*")
	}
	if !drop192 {
		parts = append(parts, "192.168.*")
	}
	for _, h := range directHosts {
		if v := winInetHostPattern(h); v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, ";")
}

// winInetHostPattern converts a user direct-host entry into WinINET override
// syntax. Exact IPs and domains pass through; a CIDR becomes an octet wildcard
// (e.g. 120.26.0.0/16 -> 120.26.*), which is the closest WinINET equivalent.
func winInetHostPattern(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return ""
	}
	if _, n, err := net.ParseCIDR(h); err == nil {
		ones, _ := n.Mask.Size()
		ip4 := n.IP.To4()
		if ip4 == nil {
			return ""
		}
		full := ones / 8
		if full >= 4 {
			return ip4.String()
		}
		parts := make([]string, 0, full+1)
		for i := 0; i < full; i++ {
			parts = append(parts, strconv.Itoa(int(ip4[i])))
		}
		parts = append(parts, "*")
		return strings.Join(parts, ".")
	}
	return h
}
