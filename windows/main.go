//go:build windows

package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

//go:embed ui.html
var uiHTML string

type AppState struct {
	mu                 sync.Mutex
	connGen            atomic.Uint64
	status             string
	detail             string
	isAdmin            bool
	learnedFingerprint string
	logs               []string

	sshPool       *MultiSSH
	socks         *EmbeddedSocks5
	httpProxy     *EmbeddedHTTPProxy
	dnsProxy      *LocalDNSProxy
	sysProxySet   bool
	tunCmd        *exec.Cmd
	tempYamlPath  string
	cleanupRoutes [][]string
}

func newAppState() *AppState {
	return &AppState{
		status:  "disconnected",
		detail:  "未连接",
		isAdmin: isAdmin(),
	}
}

func (a *AppState) logf(format string, args ...any) {
	line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
	fmt.Println(line)
	a.mu.Lock()
	a.logs = append(a.logs, line)
	if len(a.logs) > 80 {
		a.logs = a.logs[len(a.logs)-80:]
	}
	a.mu.Unlock()
}

func (a *AppState) setStatus(status, detail string) {
	a.mu.Lock()
	a.status = status
	a.detail = detail
	a.mu.Unlock()
}

func (a *AppState) connect(p Profile) error {
	if !p.SocksOnly && !a.isAdmin {
		return fmt.Errorf("VPN 模式需要以管理员身份运行；若只需本地代理，可切换为「仅 SOCKS5 模式」")
	}
	if p.SocksOnly && (p.SocksListenPort <= 0 || p.SocksListenPort > 65535) {
		return fmt.Errorf("本地 SOCKS5 监听端口必须在 1-65535 之间")
	}
	mainCfgSet := strings.TrimSpace(p.Host) != ""
	workCfgSet := strings.TrimSpace(p.Work.Host) != ""
	if !mainCfgSet && !workCfgSet {
		return fmt.Errorf("请至少填写主 SSH 或工作网 SSH 服务器地址")
	}
	if mainCfgSet {
		if strings.TrimSpace(p.Username) == "" {
			return fmt.Errorf("请填写主 SSH 用户名")
		}
		if p.Port <= 0 || p.Port > 65535 {
			return fmt.Errorf("SSH 端口必须在 1-65535 之间")
		}
	}
	_ = saveProfileEncrypted(p)

	a.disconnect("正在重置旧连接…")
	gen := a.connGen.Add(1)
	a.setStatus("connecting", "正在建立 SSH 隧道…")

	go func() {
		if err := a.connectPipeline(p, gen); err != nil {
			if a.connGen.Load() != gen {
				return
			}
			a.logf("连接失败: %v", err)
			a.cleanupResources()
			a.setStatus("error", "连接失败: "+err.Error())
		}
	}()
	return nil
}

func (a *AppState) connectPipeline(p Profile, gen uint64) error {
	// 1. Capture physical default route (only required for Wintun VPN mode)
	var phys PhysicalRoute
	var err error
	if !p.SocksOnly {
		phys, err = getPhysicalDefaultRoute()
		if err != nil {
			return fmt.Errorf("获取物理默认网关失败: %w", err)
		}
		a.logf("检测到物理网卡: ifIndex=%d, gateway=%s", phys.IfIndex, phys.Gateway)
	} else {
		a.logf("运行模式: 仅启动本地 SOCKS5 代理 (不创建虚拟网卡)")
	}

	// 2. Resolve SSH server IPv4 so we can pin its host route to physical NIC
	sshHost := strings.TrimSpace(p.Host)
	mainEnabled := sshHost != ""
	workEnabled := strings.TrimSpace(p.Work.Host) != ""
	if !mainEnabled && !workEnabled {
		return fmt.Errorf("请至少填写主 SSH 或工作网 SSH 服务器地址")
	}
	if workEnabled {
		if strings.TrimSpace(p.Work.Username) == "" {
			return fmt.Errorf("已填写工作网 SSH 地址，但用户名为空")
		}
		if p.Work.Port <= 0 || p.Work.Port > 65535 {
			return fmt.Errorf("工作网 SSH 端口必须在 1-65535 之间")
		}
	}

	var sshServerIP, workServerIP string
	if mainEnabled {
		sshServerIP = resolveIPv4(sshHost)
	}
	if workEnabled {
		workServerIP = resolveIPv4(p.Work.Host)
	}

	modeLabel := "全局代理"
	if p.BypassChina {
		modeLabel = "国内直连"
	}
	if workEnabled && len(p.WorkRoutes) > 0 {
		modeLabel += fmt.Sprintf(" · 工作网 %d 段", len(p.WorkRoutes))
	}

	var (
		stateMu        sync.Mutex
		defPool        *SSHPool
		workPool       *SSHPool
		boundSocksPort int
		boundHttpPort  int
		pipelineReady  atomic.Bool
	)
	updatePoolStatus := func() {
		if !pipelineReady.Load() || a.connGen.Load() != gen {
			return
		}
		stateMu.Lock()
		dp, wp := defPool, workPool
		sPort, hPort := boundSocksPort, boundHttpPort
		stateMu.Unlock()
		a.mu.Lock()
		curStatus := a.status
		a.mu.Unlock()
		if curStatus == "disconnected" {
			return
		}
		var parts []string
		totalAlive := 0
		if dp != nil {
			al, tot := dp.AliveCount()
			totalAlive += al
			parts = append(parts, fmt.Sprintf("主 %d/%d", al, tot))
		}
		if wp != nil {
			al, tot := wp.AliveCount()
			totalAlive += al
			parts = append(parts, fmt.Sprintf("工作网 %d/%d", al, tot))
		}
		summary := strings.Join(parts, " · ")
		if totalAlive == 0 {
			a.setStatus("connecting", fmt.Sprintf("断线自动重连中 (%s)…", summary))
		} else if p.SocksOnly {
			if hPort > 0 {
				a.setStatus("connected", fmt.Sprintf("代理运行中 (%s | %s): SOCKS5 :%d / HTTP :%d", modeLabel, summary, sPort, hPort))
			} else {
				a.setStatus("connected", fmt.Sprintf("代理运行中 (%s | %s): SOCKS5 :%d", modeLabel, summary, sPort))
			}
		} else {
			endpoint := sshHost
			port := p.Port
			if !mainEnabled && workEnabled {
				endpoint = strings.TrimSpace(p.Work.Host)
				port = p.Work.Port
			}
			a.setStatus("connected", fmt.Sprintf("VPN 已连接 (%s | %s): %s:%d", modeLabel, summary, endpoint, port))
		}
	}

	// Build configs first so invalid local config fails fast.
	var defCfg *ssh.ClientConfig
	var targetAddr string
	poolSize := p.PoolSize
	if poolSize < 1 || poolSize > 4 {
		poolSize = 3
	}
	if mainEnabled {
		onDefaultFP := func(fp string) {
			a.logf("主 SSH 首次连接已自动锁定服务器指纹: %s", fp)
			a.mu.Lock()
			a.learnedFingerprint = fp
			a.mu.Unlock()
			stateMu.Lock()
			p.ExpectedHostHash = fp
			_ = saveProfileEncrypted(p)
			stateMu.Unlock()
		}
		defCfg, err = buildEndpointSSHConfig(EndpointConfig{
			Host:             p.Host,
			Port:             p.Port,
			Username:         p.Username,
			AuthType:         p.AuthType,
			Password:         p.Password,
			PrivateKeyPem:    p.PrivateKeyPem,
			KeyPassphrase:    p.KeyPassphrase,
			ExpectedHostHash: p.ExpectedHostHash,
			PoolSize:         p.PoolSize,
		}, onDefaultFP)
		if err != nil {
			return fmt.Errorf("主 SSH 配置无效: %w", err)
		}
		targetAddr = net.JoinHostPort(sshHost, strconv.Itoa(p.Port))
	}

	var workCfg *ssh.ClientConfig
	var workTargetAddr string
	workPoolSize := p.Work.PoolSize
	if workPoolSize < 1 || workPoolSize > 4 {
		workPoolSize = 2
	}
	if workEnabled {
		onWorkFP := func(fp string) {
			a.logf("工作网 SSH 首次连接已自动锁定服务器指纹: %s", fp)
			stateMu.Lock()
			p.Work.ExpectedHostHash = fp
			_ = saveProfileEncrypted(p)
			stateMu.Unlock()
		}
		var cfgErr error
		workCfg, cfgErr = buildEndpointSSHConfig(p.Work, onWorkFP)
		if cfgErr != nil {
			return fmt.Errorf("工作网 SSH 配置无效: %w", cfgErr)
		}
		workTargetAddr = net.JoinHostPort(strings.TrimSpace(p.Work.Host), strconv.Itoa(p.Work.Port))
	}

	// Connect main SSH and work SSH independently in parallel so a failure in one
	// never blocks or tears down the other.
	var wg sync.WaitGroup
	var defErr, workErr error
	if mainEnabled {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.logf("正在建立主 SSH 隧道 %d 条并行连接 %s@%s (AES-GCM/ChaCha20 优先，支持断线自动重连)…", poolSize, p.Username, targetAddr)
			dp, e := NewSSHPool(targetAddr, defCfg, phys.IfIndex, poolSize, "主 SSH", a.logf, func(alive, total int) {
				updatePoolStatus()
			})
			if e != nil {
				defErr = e
				return
			}
			stateMu.Lock()
			defPool = dp
			stateMu.Unlock()
		}()
	}
	if workEnabled {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.logf("正在建立工作网 SSH 隧道 %d 条并行连接 %s@%s (分流网段 %d 条)…", workPoolSize, p.Work.Username, workTargetAddr, len(p.WorkRoutes))
			wp, e := NewSSHPool(workTargetAddr, workCfg, phys.IfIndex, workPoolSize, "工作网 SSH", a.logf, func(alive, total int) {
				a.logf("工作网 SSH 隧道状态: %d/%d 在线", alive, total)
				updatePoolStatus()
			})
			if e != nil {
				workErr = e
				return
			}
			stateMu.Lock()
			workPool = wp
			stateMu.Unlock()
		}()
	}
	wg.Wait()

	if a.connGen.Load() != gen {
		if defPool != nil {
			defPool.Close()
		}
		if workPool != nil {
			workPool.Close()
		}
		return nil
	}

	if defPool == nil && workPool == nil {
		if mainEnabled && workEnabled {
			return fmt.Errorf("主 SSH 与工作网 SSH 均连接失败 | 主: %v | 工作网: %v", defErr, workErr)
		}
		if defErr != nil {
			return fmt.Errorf("SSH 连接失败: %w", defErr)
		}
		return fmt.Errorf("工作网 SSH 连接失败: %w", workErr)
	}

	// If one endpoint succeeded while the other failed, keep the failed endpoint
	// reconnecting asynchronously so it recovers automatically without blocking work.
	if mainEnabled && defPool == nil {
		a.logf("警告: 主 SSH 首次连接失败 (%v)，已先保持工作网 SSH 正常可用，并在后台自动重连主 SSH…", defErr)
		stateMu.Lock()
		defPool = NewSSHPoolAsync(targetAddr, defCfg, phys.IfIndex, poolSize, "主 SSH", a.logf, func(alive, total int) {
			updatePoolStatus()
		})
		stateMu.Unlock()
	}
	if workEnabled && workPool == nil {
		a.logf("警告: 工作网 SSH 首次连接失败 (%v)，已先保持主 SSH 正常可用，并在后台自动重连工作网 SSH…", workErr)
		stateMu.Lock()
		workPool = NewSSHPoolAsync(workTargetAddr, workCfg, phys.IfIndex, workPoolSize, "工作网 SSH", a.logf, func(alive, total int) {
			a.logf("工作网 SSH 隧道状态: %d/%d 在线", alive, total)
			updatePoolStatus()
		})
		stateMu.Unlock()
	}

	multi, err := NewMultiSSH(defPool, workPool, p.WorkRoutes, p.WorkDomains)
	if err != nil {
		if defPool != nil {
			defPool.Close()
		}
		if workPool != nil {
			workPool.Close()
		}
		return fmt.Errorf("工作网分流规则无效: %w", err)
	}
	a.mu.Lock()
	a.sshPool = multi
	a.mu.Unlock()
	if nets := multi.WorkNets(); len(nets) > 0 {
		a.logf("工作网分流已生效: 网段 %s", strings.Join(nets, ", "))
	}
	if domains := multi.WorkDomains(); len(domains) > 0 {
		a.logf("工作网分流已生效: 域名 %s", strings.Join(domains, ", "))
	}

	// 4. Load China IPv4 router
	var router *ChinaIPRouter
	if p.BypassChina || p.BypassLan || len(p.DirectHosts) > 0 {
		router = NewChinaIPRouter(phys.IfIndex)
		router.SetDirectHosts(p.DirectHosts)
		if len(p.DirectHosts) > 0 {
			a.logf("直连例外: %s", strings.Join(p.DirectHosts, ", "))
		}
		if p.BypassChina {
			a.logf("分流模式: 绕过中国大陆 IP (%d 条合并网段，国内直连 / 海外走 SSH)", router.IntervalCount())
		} else {
			a.logf("代理模式: 全局代理 (仅绕过局域网)")
		}
	} else {
		a.logf("代理模式: 全局代理 (所有流量走 SSH)")
	}

	// 5. Start embedded SOCKS5 server (no-auth on chosen port for SOCKS5-only; random port + RFC1929 auth for VPN)
	listenPort := 0
	requireAuth := true
	if p.SocksOnly {
		listenPort = p.SocksListenPort
		if listenPort <= 0 || listenPort > 65535 {
			listenPort = 10808
		}
		requireAuth = false
	}
	socks, socksPort, err := StartEmbeddedSocks5(multi, router, phys.IfIndex, p.BypassChina, p.BypassLan, listenPort, requireAuth)
	if err != nil {
		return fmt.Errorf("启动本地 SOCKS5 服务失败: %w", err)
	}
	a.mu.Lock()
	a.socks = socks
	a.mu.Unlock()

	if p.SocksOnly {
		httpPort := socksPort + 1
		if httpPort > 65535 {
			httpPort = 10809
		}
		hp, actualHttpPort, err := StartEmbeddedHTTPProxy(socks, httpPort)
		if err != nil {
			a.logf("启动本地 HTTP 代理失败: %v", err)
		} else {
			a.mu.Lock()
			a.httpProxy = hp
			a.mu.Unlock()
			a.logf("本地 HTTP 代理已就绪: http://127.0.0.1:%d", actualHttpPort)
			if p.SetSystemProxy {
				var workRouteList []string
				if workEnabled {
					workRouteList = p.WorkRoutes
				}
				setWindowsSystemProxy(true, fmt.Sprintf("127.0.0.1:%d", actualHttpPort), workRouteList, p.DirectHosts)
				a.mu.Lock()
				a.sysProxySet = true
				a.mu.Unlock()
				a.logf("已自动启用 Windows 系统代理 -> 127.0.0.1:%d", actualHttpPort)
			}
		}
		a.logf("本地 SOCKS5 代理已就绪: socks5://127.0.0.1:%d (%s)", socksPort, modeLabel)
		stateMu.Lock()
		boundSocksPort = socksPort
		boundHttpPort = actualHttpPort
		stateMu.Unlock()
		pipelineReady.Store(true)
		updatePoolStatus()
	} else {
		a.logf("内置认证 SOCKS5 桥接已启动 (127.0.0.1:%d)", socksPort)

		// 6. Launch hev-socks5-tunnel.exe next to our binary
		exePath, _ := os.Executable()
		exeDir := filepath.Dir(exePath)
		hevExe := filepath.Join(exeDir, "hev-socks5-tunnel.exe")
		if _, err := os.Stat(hevExe); err != nil {
			return fmt.Errorf("未找到 %s，请确保 hev-socks5-tunnel.exe 与 wintun.dll 在同一目录", hevExe)
		}

		tunName := "SshVpnTun"
		tunIP := "198.18.0.1"
		mapDnsIP := "198.18.0.2"
		yamlContent := buildTunnelYaml(tunName, tunIP, socksPort, socks.username, socks.password)
		tmpFile := filepath.Join(os.TempDir(), fmt.Sprintf("sshvpn_hev_%d.yml", time.Now().UnixNano()))
		if err := os.WriteFile(tmpFile, []byte(yamlContent), 0600); err != nil {
			return fmt.Errorf("写入临时配置失败: %w", err)
		}

		cmd := exec.Command(hevExe, tmpFile)
		cmd.Dir = exeDir
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if err := cmd.Start(); err != nil {
			_ = os.Remove(tmpFile)
			return fmt.Errorf("启动 hev-socks5-tunnel.exe 失败: %w", err)
		}
		a.mu.Lock()
		a.tunCmd = cmd
		a.tempYamlPath = tmpFile
		a.mu.Unlock()

		// 7. Configure Wintun IP, DNS & Routes
		sshServerIPs := make([]string, 0, 2)
		if sshServerIP != "" {
			sshServerIPs = append(sshServerIPs, sshServerIP)
		}
		if workServerIP != "" {
			sshServerIPs = append(sshServerIPs, workServerIP)
		}
		var workRoutes []string
		if workEnabled {
			workRoutes = p.WorkRoutes
		}
		_, routes, err := configureTunAndRoutes(tunName, tunIP, mapDnsIP, phys, sshServerIPs, workRoutes, p.BypassLan)
		a.mu.Lock()
		a.cleanupRoutes = routes
		a.mu.Unlock()
		if err != nil {
			return fmt.Errorf("配置虚拟网卡或路由失败: %w", err)
		}

		// 8. Start built-in real DNS-over-TCP proxy on 198.18.0.1:53
		dnsSrv := strings.TrimSpace(p.DnsServer)
		if dnsSrv == "" {
			dnsSrv = "8.8.8.8"
		}
		dnsPort := p.DnsPort
		if dnsPort <= 0 || dnsPort > 65535 {
			dnsPort = 53
		}
		dp, err := StartLocalDNSProxy(tunIP, multi, router, phys.IfIndex, p.BypassChina, dnsSrv, dnsPort)
		if err != nil {
			return err
		}
		a.mu.Lock()
		a.dnsProxy = dp
		a.mu.Unlock()
		_, _ = runHiddenCmd("ipconfig", "/flushdns")
		pipelineReady.Store(true)
		updatePoolStatus()
		a.logf("内置真实 DNS 代理已启动 (198.18.0.1:53 -> SSH TCP %s:%d，无 FakeIP)", dnsSrv, dnsPort)
	}

	return nil
}

func (a *AppState) cleanupResources() {
	a.mu.Lock()
	routes := a.cleanupRoutes
	a.cleanupRoutes = nil
	tunCmd := a.tunCmd
	a.tunCmd = nil
	tmpYaml := a.tempYamlPath
	a.tempYamlPath = ""
	httpProxy := a.httpProxy
	a.httpProxy = nil
	dnsProxy := a.dnsProxy
	a.dnsProxy = nil
	sysProxySet := a.sysProxySet
	a.sysProxySet = false
	socks := a.socks
	a.socks = nil
	sshPool := a.sshPool
	a.sshPool = nil
	a.mu.Unlock()
	if sysProxySet {
		setWindowsSystemProxy(false, "", nil, nil)
	}
	if dnsProxy != nil {
		dnsProxy.Stop()
	}
	if httpProxy != nil {
		httpProxy.Stop()
	}

	if len(routes) > 0 {
		cleanupWindowsRoutes(routes)
	}
	if tunCmd != nil && tunCmd.Process != nil {
		_ = tunCmd.Process.Kill()
		_ = tunCmd.Wait()
	}
	if tmpYaml != "" {
		_ = os.Remove(tmpYaml)
	}
	if socks != nil {
		socks.Stop()
	}
	if sshPool != nil {
		sshPool.Close()
	}
}

func (a *AppState) disconnect(reason string) {
	a.connGen.Add(1)
	a.cleanupResources()
	a.setStatus("disconnected", reason)
	a.logf("%s", reason)
}

func main() {
	state := newAppState()
	authToken := randHex(16)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != authToken {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(uiHTML))
	})

	checkToken := func(r *http.Request) bool {
		return r.Header.Get("X-Auth-Token") == authToken
	}

	mux.HandleFunc("/api/profile", func(w http.ResponseWriter, r *http.Request) {
		if !checkToken(r) {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(loadProfileEncrypted())
			return
		}
		var p Profile
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if err := saveProfileEncrypted(p); err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		if !checkToken(r) {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		state.mu.Lock()
		var stats TrafficStats
		if state.socks != nil {
			stats = state.socks.Stats()
		}
		poolAlive, poolTotal := 0, 0
		if state.sshPool != nil {
			poolAlive, poolTotal = state.sshPool.AliveCount()
		}
		resp := map[string]any{
			"status":             state.status,
			"detail":             state.detail,
			"isAdmin":            state.isAdmin,
			"learnedFingerprint": state.learnedFingerprint,
			"logs":               append([]string(nil), state.logs...),
			"txBytes":            stats.TxBytes,
			"rxBytes":            stats.RxBytes,
			"activeConns":        stats.ActiveConns,
			"proxyConns":         stats.ProxyConns,
			"directConns":        stats.DirectConns,
			"poolAlive":          poolAlive,
			"poolTotal":          poolTotal,
		}
		state.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("/api/connect", func(w http.ResponseWriter, r *http.Request) {
		if !checkToken(r) {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		var p Profile
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
			return
		}
		err := state.connect(p)
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/disconnect", func(w http.ResponseWriter, r *http.Request) {
		if !checkToken(r) {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		state.disconnect("用户已断开连接")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Println("启动本地控制面板失败:", err)
		os.Exit(1)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	uiURL := fmt.Sprintf("http://127.0.0.1:%d/?token=%s", port, authToken)
	fmt.Println("==========================================")
	fmt.Println("  SSH Direct VPN (Windows 11 x64) v1.5.6")
	fmt.Println("  控制面板:", uiURL)
	fmt.Println("  按 Ctrl+C 或关闭此窗口将自动断开并恢复路由")
	fmt.Println("==========================================")

	go openBrowser(uiURL)

	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(ln)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	fmt.Println("\n正在断开 VPN 并恢复系统路由…")
	state.disconnect("程序退出，已恢复路由")
}
