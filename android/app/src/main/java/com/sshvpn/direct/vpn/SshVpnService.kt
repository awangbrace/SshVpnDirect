package com.sshvpn.direct.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.sshvpn.direct.R
import com.sshvpn.direct.model.PerAppMode
import com.sshvpn.direct.proxy.EmbeddedSocks5Server
import com.sshvpn.direct.routing.ChinaIpRouter
import com.sshvpn.direct.ssh.MultiSshRouter
import com.sshvpn.direct.ssh.SshSessionManager
import com.sshvpn.direct.storage.SecureProfileStore
import com.sshvpn.direct.ui.MainActivity
import hev.htproxy.TProxyService
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class SshVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val connGen = AtomicLong(0L)
    private var startJob: Job? = null
    private var monitorJob: Job? = null

    private var sshRouter: MultiSshRouter? = null
    private var chinaIpRouter: ChinaIpRouter? = null
    private var socks5Server: EmbeddedSocks5Server? = null
    private var tunInterface: ParcelFileDescriptor? = null
    private var tunnelConfigFile: File? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpnInternal("用户已断开连接")
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                ensureNotificationChannel()
                startForegroundCompat(buildNotification("正在连接 SSH 隧道…"))
                startVpnPipeline()
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        stopVpnInternal("系统已撤销 VPN 权限")
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpnInternal("VPN 服务已停止")
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startVpnPipeline() {
        startJob?.cancel()
        val gen = connGen.incrementAndGet()
        startJob = serviceScope.launch {
            try {
                stopVpnResources()
                if (connGen.get() != gen) return@launch
                VpnStateBus.updateStatus(VpnStatus.CONNECTING, "正在建立 SSH 隧道…")

                val store = SecureProfileStore(applicationContext)
                val profile = store.load()
                val validationError = profile.validate()
                if (validationError != null) {
                    throw IllegalArgumentException(validationError)
                }

                val mainEnabled = profile.isMainEnabled()
                val workEnabled = profile.isWorkEnabled()
                val modeLabel = buildString {
                    append(if (profile.bypassChina) "国内直连" else "全局代理")
                    if (workEnabled && profile.workRoutes.isNotEmpty()) {
                        append(" · 工作网 ${profile.workRoutes.size} 段")
                    }
                }
                val endpointLabel = if (!mainEnabled && workEnabled) {
                    "${profile.work.host.trim()}:${profile.work.port}"
                } else {
                    "${profile.host.trim()}:${profile.port}"
                }

                val stateLock = Any()
                val pipelineReady = AtomicBoolean(false)
                var defPool: SshSessionManager? = null
                var workPool: SshSessionManager? = null

                fun updatePoolStatus() {
                    if (!pipelineReady.get() || connGen.get() != gen) return
                    val router = synchronized(stateLock) { sshRouter } ?: return
                    val (alive, total) = router.aliveCount()
                    val summary = router.statusSummary()
                    VpnStateBus.updatePool(alive, total)
                    if (TProxyService.TProxyIsRunning()) {
                        if (alive == 0) {
                            val text = "断线自动重连中 ($summary)…"
                            VpnStateBus.updateStatus(VpnStatus.CONNECTING, text)
                            updateNotification(text)
                        } else {
                            val text = "已连接 ($modeLabel | $summary): $endpointLabel"
                            VpnStateBus.updateStatus(VpnStatus.CONNECTED, text)
                            updateNotification(text)
                        }
                    }
                }

                // Step 1: Connect Main SSH & Work SSH independently in parallel so a failure in one
                // never blocks or tears down the other.
                val mainDeferred: Deferred<Result<SshSessionManager>>? = if (mainEnabled) {
                    async(Dispatchers.IO) {
                        val mgr = SshSessionManager(
                            label = "主 SSH",
                            onLog = { VpnStateBus.appendLog(it) },
                            onHostFingerprintLearned = { fp ->
                                store.saveHostFingerprint(fp)
                                VpnStateBus.setLearnedFingerprint(fp)
                            },
                            onPoolStateChanged = { _, _ -> updatePoolStatus() }
                        )
                        try {
                            mgr.connect(profile.mainEndpoint(), profile.keepAliveIntervalSec)
                            Result.success(mgr)
                        } catch (e: Exception) {
                            runCatching { mgr.disconnect() }
                            Result.failure(e)
                        }
                    }
                } else null

                val workDeferred: Deferred<Result<SshSessionManager>>? = if (workEnabled) {
                    async(Dispatchers.IO) {
                        val mgr = SshSessionManager(
                            label = "工作网 SSH",
                            onLog = { VpnStateBus.appendLog(it) },
                            onHostFingerprintLearned = { fp ->
                                store.saveWorkHostFingerprint(fp)
                                VpnStateBus.setLearnedWorkFingerprint(fp)
                            },
                            onPoolStateChanged = { alive, total ->
                                VpnStateBus.appendLog("工作网 SSH 隧道状态: $alive/$total 在线")
                                updatePoolStatus()
                            }
                        )
                        try {
                            mgr.connect(profile.work, profile.keepAliveIntervalSec)
                            Result.success(mgr)
                        } catch (e: Exception) {
                            runCatching { mgr.disconnect() }
                            Result.failure(e)
                        }
                    }
                } else null

                val mainRes = mainDeferred?.await()
                val workRes = workDeferred?.await()

                defPool = mainRes?.getOrNull()
                workPool = workRes?.getOrNull()

                if (connGen.get() != gen) {
                    runCatching { defPool?.disconnect() }
                    runCatching { workPool?.disconnect() }
                    return@launch
                }

                if (defPool == null && workPool == null) {
                    val mainErr = mainRes?.exceptionOrNull()?.message
                    val workErr = workRes?.exceptionOrNull()?.message
                    val msg = when {
                        mainEnabled && workEnabled -> "主 SSH 与工作网 SSH 均连接失败 | 主: $mainErr | 工作网: $workErr"
                        mainErr != null -> mainErr
                        workErr != null -> "工作网 SSH 连接失败: $workErr"
                        else -> "SSH 连接失败"
                    }
                    throw IllegalStateException(msg)
                }

                // If one endpoint failed while the other succeeded, keep the healthy one running
                // and retry the failed endpoint asynchronously in the background.
                if (mainEnabled && defPool == null) {
                    val errMsg = mainRes?.exceptionOrNull()?.message ?: "连接失败"
                    VpnStateBus.appendLog("警告: 主 SSH 首次连接失败 ($errMsg)，已先保持工作网 SSH 正常可用，并在后台自动重连主 SSH…")
                    defPool = SshSessionManager(
                        label = "主 SSH",
                        onLog = { VpnStateBus.appendLog(it) },
                        onHostFingerprintLearned = { fp ->
                            store.saveHostFingerprint(fp)
                            VpnStateBus.setLearnedFingerprint(fp)
                        },
                        onPoolStateChanged = { _, _ -> updatePoolStatus() }
                    ).also { it.connectAsync(profile.mainEndpoint(), profile.keepAliveIntervalSec) }
                }
                if (workEnabled && workPool == null) {
                    val errMsg = workRes?.exceptionOrNull()?.message ?: "连接失败"
                    VpnStateBus.appendLog("警告: 工作网 SSH 首次连接失败 ($errMsg)，已先保持主 SSH 正常可用，并在后台自动重连工作网 SSH…")
                    workPool = SshSessionManager(
                        label = "工作网 SSH",
                        onLog = { VpnStateBus.appendLog(it) },
                        onHostFingerprintLearned = { fp ->
                            store.saveWorkHostFingerprint(fp)
                            VpnStateBus.setLearnedWorkFingerprint(fp)
                        },
                        onPoolStateChanged = { alive, total ->
                            VpnStateBus.appendLog("工作网 SSH 隧道状态: $alive/$total 在线")
                            updatePoolStatus()
                        }
                    ).also { it.connectAsync(profile.work, profile.keepAliveIntervalSec) }
                }

                val multi = MultiSshRouter(
                    defaultPool = defPool,
                    workPool = workPool,
                    rawWorkRoutes = if (workEnabled) profile.workRoutes else emptyList(),
                    rawWorkDomains = if (workEnabled) profile.workDomains else emptyList()
                )
                synchronized(stateLock) {
                    sshRouter = multi
                }
                if (multi.workCidrStrings().isNotEmpty()) {
                    VpnStateBus.appendLog("工作网分流已生效: 网段 ${multi.workCidrStrings().joinToString(", ")}")
                }
                if (multi.workDomainList().isNotEmpty()) {
                    VpnStateBus.appendLog("工作网分流已生效: 域名 ${multi.workDomainList().joinToString(", ")}")
                }

                // Step 2: Load China IP routing table + directHosts exceptions
                val router = if (profile.bypassChina || profile.bypassLan || profile.directHosts.isNotEmpty()) {
                    ChinaIpRouter(applicationContext).also { r ->
                        r.setDirectHosts(profile.directHosts)
                        chinaIpRouter = r
                        if (profile.directHosts.isNotEmpty()) {
                            VpnStateBus.appendLog("直连例外: ${profile.directHosts.joinToString(", ")}")
                        }
                        if (profile.bypassChina) {
                            VpnStateBus.appendLog("分流模式: 绕过中国大陆 IP (${r.intervalCount} 条合并网段 + 常见海外强制代理)")
                        } else {
                            VpnStateBus.appendLog("代理模式: 全局代理 (仅绕过局域网)")
                        }
                    }
                } else {
                    VpnStateBus.appendLog("代理模式: 全局代理 (所有流量走 SSH)")
                    null
                }

                // Step 3: Start local authenticated SOCKS5 bridge
                val socks = EmbeddedSocks5Server(
                    sshRouter = multi,
                    chinaIpRouter = router,
                    bypassChina = profile.bypassChina,
                    bypassLan = profile.bypassLan,
                    onLog = { VpnStateBus.appendLog(it) }
                )
                socks5Server = socks
                val socksPort = socks.start()

                // Step 4: Build Android TUN interface (IPv4 + 5G IPv6 capture)
                val builder = Builder()
                    .setSession("SSH Direct VPN")
                    .setMtu(TUN_MTU)
                    .addAddress(TUN_IPV4, 30)
                    .addAddress("fc00::1", 128)
                    .addDnsServer(MAPDNS_IPV4)

                when (profile.perAppMode) {
                    PerAppMode.ALL -> {
                        builder.addDisallowedApplication(packageName)
                    }
                    PerAppMode.BYPASS -> {
                        builder.addDisallowedApplication(packageName)
                        var bypassed = 0
                        for (pkg in profile.selectedPackages) {
                            if (pkg != packageName && runCatching { builder.addDisallowedApplication(pkg) }.isSuccess) {
                                bypassed++
                            }
                        }
                        VpnStateBus.appendLog("分应用模式: 黑名单绕过 ($bypassed 个应用直连不进 VPN)")
                    }
                    PerAppMode.ALLOW_ONLY -> {
                        var allowed = 0
                        for (pkg in profile.selectedPackages) {
                            if (pkg != packageName && runCatching { builder.addAllowedApplication(pkg) }.isSuccess) {
                                allowed++
                            }
                        }
                        if (allowed == 0) {
                            throw IllegalArgumentException("白名单中没有可用的已安装应用，请重新选择")
                        }
                        VpnStateBus.appendLog("分应用模式: 白名单 (仅 $allowed 个选中应用走 VPN)")
                    }
                }

                if (profile.bypassLan) {
                    addPublicOnlyRoutes(builder)
                    // Ensure configured private work-network CIDRs are still routed into TUN
                    for ((ip, prefix) in multi.workRoutePairs()) {
                        runCatching { builder.addRoute(ip, prefix) }
                    }
                } else {
                    builder.addRoute("0.0.0.0", 0)
                }
                // Capture IPv6 so 5G carrier IPv6 does not bypass VPN
                runCatching { builder.addRoute("::", 0) }

                val tunFd = builder.establish()
                    ?: throw IllegalStateException("无法创建 TUN 接口，请确认已授予 VPN 权限")
                tunInterface = tunFd

                // Step 5: Start hev-socks5-tunnel
                val cfgFile = File(cacheDir, "hev_tunnel_${System.currentTimeMillis()}.yml")
                cfgFile.writeText(
                    buildTunnelYaml(
                        socksPort = socksPort,
                        socksUser = socks.username,
                        socksPass = socks.password
                    )
                )
                cfgFile.setReadable(false, false)
                cfgFile.setReadable(true, true)
                tunnelConfigFile = cfgFile

                val started = TProxyService.TProxyStartService(cfgFile.absolutePath, tunFd.fd)
                if (!started) {
                    throw IllegalStateException("hev-socks5-tunnel 启动失败")
                }

                registerNetworkCallback()

                pipelineReady.set(true)
                updatePoolStatus()
                VpnStateBus.appendLog("VPN 隧道已就绪 (双出口独立重连 + 5G IPv6 捕获已启用)")

                startMonitorLoop()
            } catch (_: CancellationException) {
                // Cancelled by disconnect or reconnect
            } catch (e: Exception) {
                if (connGen.get() != gen) return@launch
                val msg = "连接失败: ${e.message ?: e.javaClass.simpleName}"
                VpnStateBus.appendLog(msg)
                stopVpnResources()
                VpnStateBus.updateStatus(VpnStatus.ERROR, msg)
                stopSelf()
            }
        }
    }

    private fun registerNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                sshRouter?.triggerNetworkRefresh()
            }
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        }
    }

    private fun startMonitorLoop() {
        monitorJob?.cancel()
        monitorJob = serviceScope.launch {
            while (isActive) {
                delay(1500)
                if (!TProxyService.TProxyIsRunning() || sshRouter?.isRunning() != true) {
                    VpnStateBus.appendLog("VPN 引擎已停止")
                    stopVpnInternal("VPN 已断开")
                    stopSelf()
                    break
                }
                val stats = runCatching { TProxyService.TProxyGetStats() }.getOrNull()
                if (stats != null && stats.size >= 4) {
                    VpnStateBus.updateTraffic(txBytes = stats[1], rxBytes = stats[3])
                }
            }
        }
    }

    private fun stopVpnInternal(reason: String) {
        connGen.incrementAndGet()
        startJob?.cancel()
        monitorJob?.cancel()
        stopVpnResources()
        VpnStateBus.updateTraffic(0L, 0L)
        VpnStateBus.updatePool(0, 0)
        VpnStateBus.updateStatus(VpnStatus.DISCONNECTED, reason)
        VpnStateBus.appendLog(reason)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private fun stopVpnResources() {
        networkCallback?.let { cb ->
            runCatching { getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) }
        }
        networkCallback = null

        runCatching {
            if (TProxyService.TProxyIsRunning()) {
                TProxyService.TProxyStopService()
            }
        }
        runCatching { tunInterface?.close() }
        tunInterface = null

        runCatching { socks5Server?.stop() }
        socks5Server = null

        runCatching { chinaIpRouter?.shutdown() }
        chinaIpRouter = null

        runCatching { sshRouter?.disconnect() }
        sshRouter = null

        runCatching { tunnelConfigFile?.delete() }
        tunnelConfigFile = null
    }

    private fun buildTunnelYaml(socksPort: Int, socksUser: String, socksPass: String): String =
        """
        tunnel:
          mtu: $TUN_MTU
          ipv4: $TUN_IPV4
          ipv6: 'fc00::1'

        socks5:
          port: $socksPort
          address: 127.0.0.1
          udp: 'tcp'
          username: '$socksUser'
          password: '$socksPass'

        mapdns:
          address: $MAPDNS_IPV4
          port: 53
          network: 240.0.0.0
          netmask: 240.0.0.0
          cache-size: 10000

        misc:
          task-stack-size: 81920
          connect-timeout: 10000
          read-write-timeout: 60000
          log-level: warn
        """.trimIndent()

    private fun addPublicOnlyRoutes(builder: Builder) {
        val routes = listOf(
            "0.0.0.0" to 5, "8.0.0.0" to 7, "11.0.0.0" to 8, "12.0.0.0" to 6,
            "16.0.0.0" to 4, "32.0.0.0" to 3, "64.0.0.0" to 2, "128.0.0.0" to 3,
            "160.0.0.0" to 5, "168.0.0.0" to 6, "172.0.0.0" to 12, "172.32.0.0" to 11,
            "172.64.0.0" to 10, "172.128.0.0" to 9, "173.0.0.0" to 8, "174.0.0.0" to 7,
            "176.0.0.0" to 4, "192.0.0.0" to 9, "192.128.0.0" to 11, "192.160.0.0" to 13,
            "192.169.0.0" to 16, "192.170.0.0" to 15, "192.172.0.0" to 14, "192.176.0.0" to 12,
            "192.192.0.0" to 10, "193.0.0.0" to 8, "194.0.0.0" to 7, "196.0.0.0" to 6,
            "200.0.0.0" to 5, "208.0.0.0" to 4, "224.0.0.0" to 4, "240.0.0.0" to 4
        )
        for ((ip, prefix) in routes) {
            builder.addRoute(ip, prefix)
        }
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        if (nm.getNotificationChannel(NOTIF_CHANNEL_ID) == null) {
            val channel = NotificationChannel(
                NOTIF_CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW
            )
            nm.createNotificationChannel(channel)
        }
    }

    private fun updateNotification(contentText: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(contentText))
    }

    private fun buildNotification(contentText: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, SshVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, NOTIF_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_key)
            .setContentTitle(getString(R.string.notif_title))
            .setContentText(contentText)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, getString(R.string.notif_disconnect), stopIntent)
            .build()
    }

    companion object {
        const val ACTION_START = "com.sshvpn.direct.ACTION_START"
        const val ACTION_STOP = "com.sshvpn.direct.ACTION_STOP"

        private const val TUN_MTU = 8500
        private const val TUN_IPV4 = "198.18.0.1"
        private const val MAPDNS_IPV4 = "198.18.0.2"
        private const val NOTIF_CHANNEL_ID = "ssh_vpn_channel"
        private const val NOTIF_ID = 1001
    }
}
