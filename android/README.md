# SSH Direct VPN (Android)

将 **SSH 隧道（动态端口转发）** 与 **Android VpnService（tun2socks）** 整合进单个 Android 应用，替代「后台手动起 SSH SOCKS5 + SocksDroid」两段式流程，一键直连 VPN。

## 架构与安全改进

1. **单进程闭环，消除裸露端口风险**
   - 内置 `EmbeddedSocks5Server` 仅监听 `127.0.0.1:0`（系统随机临时端口），并在每次建立 VPN 会话时用 `SecureRandom` 动态生成一次性 32 字节 RFC 1929 用户名/密码。
   - 相比在后台运行无认证的 `ssh -D 1080`，本机其他 App 无法蹭用或探测你的本地代理端口。
2. **原生 tun2socks + FakeIP 零 DNS 泄露**
   - 集成 `heiher/hev-socks5-tunnel` 预编译 Android AAR（支持 `arm64-v8a` / `armeabi-v7a` / `x86_64`，无需配置 NDK）。
   - 开启 `mapdns`（`198.18.0.2:53` -> `240.0.0.0/4`），将所有 DNS 请求转为域名级 SOCKS5 CONNECT，直接通过 SSH `direct-tcpip` 在远端服务器解析，既不需要 UDP-over-SSH，又彻底防止本地 DNS 泄露。
3. **防中间人攻击与凭据加密**
   - 内置现代 `mwiede/jsch`（支持 Ed25519 / RSA-SHA2-256/512 / OpenSSH 私钥格式），首次连接自动锁定服务器 `SHA256` 主机指纹（TOFU），也可手动预填指纹严格校验。
   - 密码与私钥通过 Android Keystore (`EncryptedSharedPreferences`) 加密存储，禁止系统云备份 (`allowBackup="false"`)。
4. **防路由环路**
   - 通过 `VpnService.Builder.addDisallowedApplication(packageName)` 自动排除本应用自身流量，确保 SSH 外层连接始终走物理网络直连服务器。

## 编译生成 APK

### 方式一：Android Studio 本地编译（推荐）
1. 解压 `SshVpnDirect-android.zip`，用 **Android Studio (Ladybug / 2024.2+)** 打开根目录。
2. Gradle Sync 时会自动执行 `downloadHevSocks5TunnelAar` 任务，从 GitHub Releases 下载官方 `hev-socks5-tunnel.aar` 到 `app/libs/`（若网络受限，也可手动从 `https://github.com/heiher/hev-socks5-tunnel/releases` 下载 `hev-socks5-tunnel.aar` 放入 `app/libs/`）。
3. 点击 **Build -> Build Bundle(s) / APK(s) -> Build APK(s)**，输出路径：
   `app/build/outputs/apk/debug/app-debug.apk`

### 方式二：GitHub Actions 云端一键编译（免装本地环境）
1. 将解压后的工程推送到你的私有 GitHub 仓库。
2. 在仓库的 **Actions -> Build Android APK** 页面点击 **Run workflow**。
3. 等待约 2 分钟，直接在构建产物（Artifacts）中下载 `SshVpnDirect-debug-apk` 安装到手机即可。
