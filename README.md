# SshVpnDirect

将 **SSH 隧道（动态端口转发）** 与 **系统级 VPN（TUN / Wintun / utun）** 整合为单应用，替代「后台手动起 SSH SOCKS5 + 第三方 VPN 转发」两段式流程，现已支持 **Android、Windows 11、Linux（systemd 服务）与 macOS** 全平台。

## 核心特性

- **SSH 多连接池 + 断线自动重连（v1.4.0）**：支持 1–4 条并行 SSH 隧道轮询分担并发，优先协商 `AES-128-GCM` / `ChaCha20-Poly1305`；每条隧道独立心跳检测，掉线或切网后按指数退避后台自动重连。
- **Android 分应用代理（v1.5.0）**：支持「全部应用 / 绕过选中（黑名单）/ 仅代理选中（白名单）」三种模式，内置应用搜索与系统应用过滤，零额外转发开销。
- **绕过中国大陆 IP（国内直连，仅代理海外）**：内置 `17mon/china_ip_list` 合并网段（4,744 区间，微秒级二分查找）+ 常见海外域名强制代理表 + 600ms 国内 DNS 快速探测。
- **单进程闭环与防 MITM**：VPN 模式内置随机端口 + 32 字节一次性 RFC 1929 认证 SOCKS5 桥接；首次连接自动锁定服务器 `SHA256` 主机指纹（TOFU）；凭据分别通过 Android Keystore / Windows DPAPI / Unix `0600` 保护。
- **桌面端双运行模式 + 真实 DNS-over-TCP**：
  - **全局 VPN 模式**：内置 `198.18.0.1:53` 本地真实 DNS 代理，经 SSH TCP 请求自定义上游 DNS（默认 `8.8.8.8:53`），避免 FakeIP 兼容性问题。
  - **仅代理模式（免管理员/root）**：同时开启本地 `SOCKS5` 与 `HTTP/HTTPS` 代理，Windows 与 macOS 支持一键托管系统代理（断开/退出自动恢复）。

## 目录结构

- `android/`：Android Kotlin + Material 3 工程（基于 `mwiede/jsch` 与 `heiher/hev-socks5-tunnel`）
- `windows/`：Windows 11 x64 Go 工程（Wintun + DPAPI + Web UI）
- `unix/`：Linux（systemd 服务）与 macOS（Apple Silicon / Intel）统一 Go 工程，含 `unix/linux-systemd/` 安装脚本与单元文件
- `server/optimize-ssh-server.sh`：Linux SSH 服务端一键优化脚本（自动识别宿主机/Docker 容器，开启 BBR + `fq` + 16 MB 缓冲区 + `sshd` 并发调优）
- `.github/workflows/build.yml`：全平台自动编译流水线

## 下载成品（Releases v1.5.0）

- **Android**：`SshVpnDirect-v1.5.0-release.apk`（Android 10+，已 R8 压缩签名，4.7 MB）
- **Windows 11 x64**：`SshVpnDirect-win11-x64-v1.4.0.zip`
- **Linux systemd 服务**：`SshVpnDirect-linux-amd64-v1.4.0.tar.gz` / `SshVpnDirect-linux-arm64-v1.4.0.tar.gz`
- **macOS**：`SshVpnDirect-macos-arm64-v1.4.0.zip`（Apple Silicon） / `SshVpnDirect-macos-amd64-v1.4.0.zip`（Intel）
