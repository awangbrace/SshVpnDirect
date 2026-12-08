# SshVpnDirect

将 **SSH 隧道（动态端口转发）** 与 **系统级 VPN（TUN / Wintun）** 整合为单应用，替代「后台手动起 SSH SOCKS5 + 第三方 VPN 转发」两段式流程，提供 **Android** 与 **Windows 11 x64** 双端实现。

## 核心特性

- **单进程闭环与本地安全隔离**：VPN 模式下内置 SOCKS5 桥接仅绑定 `127.0.0.1` 随机临时端口，并强制每次会话随机生成 32 字节 RFC 1929 认证口令，防止本机其他应用蹭用代理。
- **SSH 多连接池 + 断线自动重连（v1.4.0）**：支持 1–4 条并行 SSH 隧道轮询分担高并发请求，优先协商 `AES-128-GCM` / `ChaCha20-Poly1305` 高速加密套件；每条隧道独立心跳检测，掉线或切网后按指数退避自动重连，不中断 VPN/系统代理。
- **绕过中国大陆 IP（国内直连，仅代理海外）**：内置 `17mon/china_ip_list` 合并网段（4,744 区间，微秒级二分查找）+ 常见海外域名强制代理表 + 600ms 国内 DNS 快速探测。
- **零明文凭据 & 防 MITM**：Android 使用 `Android Keystore (EncryptedSharedPreferences)`，Windows 使用 `DPAPI (CryptProtectData)` 加密存储私钥与密码；首次连接自动锁定服务器 `SHA256` 主机指纹（TOFU），也支持手动预填指纹严格校验。
- **Windows 双运行模式 + 真实 DNS-over-TCP**：
  - **全局 VPN 模式（Wintun）**：内置 `198.18.0.1:53` 本地真实 DNS 代理，经 SSH TCP 请求自定义上游 DNS（默认 `8.8.8.8:53`），避免 FakeIP 兼容性问题。
  - **仅代理模式（免管理员权限）**：同时开启本地 `SOCKS5` 与 `HTTP/HTTPS` 代理，并支持一键托管 Windows 系统代理（断开/退出自动恢复）。

## 目录结构

- `android/`：Android Kotlin + Material 3 工程（基于 `mwiede/jsch` 与 `heiher/hev-socks5-tunnel`）
- `windows/`：Windows 11 x64 Go 工程（基于 `golang.org/x/crypto/ssh`、`hev-socks5-tunnel` 与 `Wintun`）
- `.github/workflows/build.yml`：双端自动编译流水线

## 下载成品

前往本仓库的 **Releases** 页面直接下载：
- **Android**：`SshVpnDirect-v1.4.0-release.apk`（Android 10+，已 R8 压缩签名，约 4.7 MB）
- **Windows 11 x64**：`SshVpnDirect-win11-x64-v1.4.0.zip`（含 `SshVpnDirect.exe`、`hev-socks5-tunnel.exe`、`wintun.dll` 与一键提权启动脚本 `Start-Admin.bat`）
