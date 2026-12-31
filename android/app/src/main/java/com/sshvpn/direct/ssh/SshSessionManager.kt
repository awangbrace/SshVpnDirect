package com.sshvpn.direct.ssh

import android.util.Base64
import com.jcraft.jsch.ChannelDirectTCPIP
import com.jcraft.jsch.HostKey
import com.jcraft.jsch.HostKeyRepository
import com.jcraft.jsch.JSch
import com.jcraft.jsch.Session
import com.jcraft.jsch.UserInfo
import com.sshvpn.direct.model.AuthType
import com.sshvpn.direct.model.SshEndpoint
import java.security.MessageDigest
import java.util.Properties
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Multi-connection SSH2 pool (1-4 parallel sessions) with round-robin direct-tcpip dialing,
 * fast AES-GCM / ChaCha20 cipher preference, strict SHA-256 TOFU host key pinning,
 * and automatic background reconnection with exponential backoff.
 */
class SshSessionManager(
    val label: String = "主 SSH",
    private val onLog: (String) -> Unit,
    private val onHostFingerprintLearned: (String) -> Unit,
    private val onPoolStateChanged: (alive: Int, total: Int) -> Unit
) {
    private val closed = AtomicBoolean(false)
    private val rrCounter = AtomicInteger(0)
    private val lock = Any()
    private val fpLock = Any()

    private var activeEndpoint: SshEndpoint? = null
    private var keepAliveSec: Int = 15

    @Volatile
    private var pinnedFingerprint: String = ""

    private var sessions: Array<Session?> = emptyArray()
    private var reconnecting: BooleanArray = BooleanArray(0)
    private var poolSize: Int = 1

    private var reconnectPool: ExecutorService? = null
    private var monitorScheduler: ScheduledExecutorService? = null

    fun connect(endpoint: SshEndpoint, keepAliveIntervalSec: Int = 15) {
        initPool(endpoint, keepAliveIntervalSec)
        onLog("正在建立 $label 隧道 $poolSize 条并行连接 ${endpoint.username}@${endpoint.host}:${endpoint.port} (支持断线自动重连)…")

        // Connect primary slot #1 synchronously to validate credentials & TOFU host key
        val first = dialSingleSession(endpoint)
        synchronized(lock) {
            sessions[0] = first
        }
        onLog("$label 隧道 #1 握手成功 (${first.serverVersion})")
        notifyPoolState()

        // Connect remaining slots asynchronously
        for (i in 1 until poolSize) {
            scheduleReconnectSlot(i)
        }
        startHealthMonitor()
    }

    /**
     * Starts all pool slots reconnecting asynchronously in the background without
     * blocking startup. Used when the peer endpoint is healthy and this endpoint
     * should recover independently.
     */
    fun connectAsync(endpoint: SshEndpoint, keepAliveIntervalSec: Int = 15) {
        initPool(endpoint, keepAliveIntervalSec)
        for (i in 0 until poolSize) {
            scheduleReconnectSlot(i)
        }
        startHealthMonitor()
    }

    private fun initPool(endpoint: SshEndpoint, keepAliveIntervalSec: Int) {
        disconnect()
        closed.set(false)
        activeEndpoint = endpoint
        keepAliveSec = keepAliveIntervalSec.coerceAtLeast(5)
        pinnedFingerprint = endpoint.expectedHostKeySha256.trim()
        poolSize = endpoint.poolSize.coerceIn(1, 4)

        synchronized(lock) {
            sessions = arrayOfNulls(poolSize)
            reconnecting = BooleanArray(poolSize)
        }
        reconnectPool = Executors.newCachedThreadPool()
        monitorScheduler = Executors.newSingleThreadScheduledExecutor()
    }

    private fun startHealthMonitor() {
        monitorScheduler?.scheduleWithFixedDelay({
            if (closed.get()) return@scheduleWithFixedDelay
            for (i in 0 until poolSize) {
                val sess: Session?
                val isRec: Boolean
                synchronized(lock) {
                    sess = sessions.getOrNull(i)
                    isRec = reconnecting.getOrNull(i) ?: false
                }
                if (sess == null) {
                    if (!isRec) scheduleReconnectSlot(i)
                } else if (!sess.isConnected) {
                    onLog("检测到 $label 隧道 #${i + 1} 已断开，自动重连中…")
                    markDeadAndReconnect(i, sess)
                }
            }
        }, 10, 10, TimeUnit.SECONDS)
    }

    fun aliveCount(): Pair<Int, Int> {
        synchronized(lock) {
            val alive = sessions.count { it?.isConnected == true }
            return alive to poolSize
        }
    }

    fun isRunning(): Boolean = !closed.get()

    /**
     * Triggers an immediate health check & reconnect of any disconnected slots (e.g. on Wi-Fi/5G switch).
     */
    fun triggerNetworkRefresh() {
        if (closed.get()) return
        for (i in 0 until poolSize) {
            val sess: Session?
            val isRec: Boolean
            synchronized(lock) {
                sess = sessions.getOrNull(i)
                isRec = reconnecting.getOrNull(i) ?: false
            }
            if (sess == null || !sess.isConnected) {
                if (!isRec) scheduleReconnectSlot(i)
            }
        }
    }

    fun openDirectTcpIp(targetHost: String, targetPort: Int, connectTimeoutMs: Int = 10_000): ChannelDirectTCPIP {
        if (closed.get()) {
            throw IllegalStateException("$label 连接池已关闭")
        }
        val startIdx = (rrCounter.getAndIncrement() and 0x7FFFFFFF) % poolSize
        var lastErr: Exception? = null

        for (offset in 0 until poolSize) {
            val idx = (startIdx + offset) % poolSize
            val sess = synchronized(lock) { sessions.getOrNull(idx) }
            if (sess == null || !sess.isConnected) {
                continue
            }
            try {
                val channel = sess.openChannel("direct-tcpip") as ChannelDirectTCPIP
                channel.setHost(targetHost)
                channel.setPort(targetPort)
                channel.setOrgIPAddress("127.0.0.1")
                channel.setOrgPort(0)
                channel.connect(connectTimeoutMs)
                return channel
            } catch (e: Exception) {
                lastErr = e
                if (!sess.isConnected) {
                    markDeadAndReconnect(idx, sess)
                }
            }
        }
        throw lastErr ?: IllegalStateException("$label 所有隧道正在重连中")
    }

    fun disconnect() {
        closed.set(true)
        monitorScheduler?.shutdownNow()
        monitorScheduler = null
        reconnectPool?.shutdownNow()
        reconnectPool = null
        synchronized(lock) {
            for (i in sessions.indices) {
                runCatching { sessions[i]?.disconnect() }
                sessions[i] = null
                reconnecting[i] = false
            }
        }
    }

    private fun markDeadAndReconnect(idx: Int, dead: Session) {
        if (closed.get()) return
        var shouldLaunch = false
        synchronized(lock) {
            if (idx < sessions.size && sessions[idx] === dead) {
                runCatching { dead.disconnect() }
                sessions[idx] = null
            }
            if (idx < reconnecting.size && !reconnecting[idx]) {
                reconnecting[idx] = true
                shouldLaunch = true
            }
        }
        notifyPoolState()
        if (shouldLaunch) {
            launchReconnectWorker(idx)
        }
    }

    private fun scheduleReconnectSlot(idx: Int) {
        if (closed.get()) return
        var shouldLaunch = false
        synchronized(lock) {
            if (idx < reconnecting.size && !reconnecting[idx]) {
                reconnecting[idx] = true
                shouldLaunch = true
            }
        }
        if (shouldLaunch) {
            launchReconnectWorker(idx)
        }
    }

    private fun launchReconnectWorker(idx: Int) {
        val endpoint = activeEndpoint ?: return
        reconnectPool?.execute {
            var backoffMs = 2000L
            try {
                while (!closed.get()) {
                    try {
                        val newSess = dialSingleSession(endpoint)
                        if (closed.get()) {
                            runCatching { newSess.disconnect() }
                            return@execute
                        }
                        synchronized(lock) {
                            runCatching { sessions[idx]?.disconnect() }
                            sessions[idx] = newSess
                        }
                        onLog("$label 隧道 #${idx + 1} 已连接就绪")
                        notifyPoolState()
                        return@execute
                    } catch (e: Exception) {
                        if (closed.get()) return@execute
                        onLog("$label 隧道 #${idx + 1} 重连失败 (${e.message ?: "网络异常"})，${backoffMs / 1000}s 后重试…")
                        try {
                            Thread.sleep(backoffMs)
                        } catch (_: InterruptedException) {
                            return@execute
                        }
                        backoffMs = (backoffMs * 2).coerceAtMost(15_000L)
                    }
                }
            } finally {
                synchronized(lock) {
                    if (idx < reconnecting.size) {
                        reconnecting[idx] = false
                    }
                }
            }
        }
    }

    private fun dialSingleSession(endpoint: SshEndpoint): Session {
        val jsch = JSch()
        jsch.hostKeyRepository = PinningHostKeyRepository(
            getExpectedSha256 = { synchronized(fpLock) { pinnedFingerprint } },
            onLearned = { fp ->
                var learnedNow = false
                synchronized(fpLock) {
                    if (pinnedFingerprint.isBlank()) {
                        pinnedFingerprint = fp
                        learnedNow = true
                    }
                }
                if (learnedNow) {
                    onLog("$label 首次连接已自动锁定服务器指纹: $fp")
                    onHostFingerprintLearned(fp)
                }
            }
        )

        if (endpoint.authType == AuthType.PRIVATE_KEY) {
            val keyBytes = endpoint.privateKeyPem.toByteArray(Charsets.UTF_8)
            val passBytes = if (endpoint.keyPassphrase.isNotEmpty()) {
                endpoint.keyPassphrase.toByteArray(Charsets.UTF_8)
            } else {
                null
            }
            jsch.addIdentity("ssh_vpn_identity", keyBytes, null, passBytes)
        }

        val newSession = jsch.getSession(endpoint.username.trim(), endpoint.host.trim(), endpoint.port)
        if (endpoint.authType == AuthType.PASSWORD) {
            newSession.setPassword(endpoint.password.toByteArray(Charsets.UTF_8))
        }

        val fastCiphers = "aes128-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes256-ctr"
        val config = Properties().apply {
            put("StrictHostKeyChecking", "yes")
            put("PreferredAuthentications", when (endpoint.authType) {
                AuthType.PRIVATE_KEY -> "publickey,keyboard-interactive,password"
                AuthType.PASSWORD -> "password,keyboard-interactive,publickey"
            })
            put("cipher.c2s", fastCiphers)
            put("cipher.s2c", fastCiphers)
            put("compression.s2c", "none")
            put("compression.c2s", "none")
        }
        newSession.setConfig(config)
        newSession.serverAliveInterval = keepAliveSec * 1000
        newSession.serverAliveCountMax = 3
        newSession.connect(12_000)
        return newSession
    }

    private fun notifyPoolState() {
        val (alive, total) = aliveCount()
        onPoolStateChanged(alive, total)
    }

    private class PinningHostKeyRepository(
        private val getExpectedSha256: () -> String,
        private val onLearned: (String) -> Unit
    ) : HostKeyRepository {

        override fun check(host: String?, key: ByteArray?): Int {
            if (key == null) return HostKeyRepository.NOT_INCLUDED
            val actualFp = sha256Fingerprint(key)
            val expected = getExpectedSha256()
            if (expected.isBlank()) {
                onLearned(actualFp)
                return HostKeyRepository.OK
            }
            return if (actualFp.equals(expected, ignoreCase = false)) {
                HostKeyRepository.OK
            } else {
                HostKeyRepository.CHANGED
            }
        }

        override fun add(hostkey: HostKey?, ui: UserInfo?) = Unit
        override fun remove(host: String?, type: String?) = Unit
        override fun remove(host: String?, type: String?, key: ByteArray?) = Unit
        override fun getKnownHostsRepositoryID(): String = "in-memory-pinning"
        override fun getHostKey(): Array<HostKey> = emptyArray()
        override fun getHostKey(host: String?, type: String?): Array<HostKey> = emptyArray()

        private fun sha256Fingerprint(keyBytes: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(keyBytes)
            val b64 = Base64.encodeToString(digest, Base64.NO_WRAP or Base64.NO_PADDING)
            return "SHA256:$b64"
        }
    }
}
