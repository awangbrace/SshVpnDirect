package com.sshvpn.direct.proxy

import com.jcraft.jsch.ChannelDirectTCPIP
import com.sshvpn.direct.routing.ChinaIpRouter
import com.sshvpn.direct.routing.RouteDecision
import com.sshvpn.direct.ssh.MultiSshRouter
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * In-process RFC 1928 + RFC 1929 SOCKS5 server bridging hev-socks5-tunnel to:
 *  1. Work SSH pool (highest priority when target matches workRoutes/workDomains)
 *  2. Direct physical network Socket (explicit directHosts, China IP, or LAN when bypass enabled)
 *  3. Default main SSH pool (for all remaining overseas traffic)
 */
class EmbeddedSocks5Server(
    private val sshRouter: MultiSshRouter,
    private val chinaIpRouter: ChinaIpRouter?,
    private val bypassChina: Boolean,
    private val bypassLan: Boolean,
    private val onLog: (String) -> Unit
) {
    private val running = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null
    private var acceptThread: Thread? = null
    private var workerPool: ExecutorService? = null

    val username: String = randomHex(16)
    val password: String = randomHex(24)

    val localPort: Int
        get() = serverSocket?.localPort ?: -1

    fun start(): Int {
        if (!running.compareAndSet(false, true)) {
            return localPort
        }
        val loopback = InetAddress.getByName("127.0.0.1")
        val socket = ServerSocket(0, 128, loopback)
        serverSocket = socket
        workerPool = Executors.newCachedThreadPool()

        acceptThread = Thread({
            while (running.get()) {
                try {
                    val client = socket.accept()
                    client.tcpNoDelay = true
                    client.soTimeout = 30_000
                    workerPool?.execute { handleClient(client) }
                } catch (e: IOException) {
                    if (running.get()) {
                        onLog("本地 SOCKS5 接收异常: ${e.message}")
                    }
                }
            }
        }, "ssh-socks5-accept").apply {
            isDaemon = true
            start()
        }

        onLog("内置认证 SOCKS5 桥接已启动 (127.0.0.1:${socket.localPort})")
        return socket.localPort
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        runCatching { serverSocket?.close() }
        serverSocket = null
        workerPool?.shutdownNow()
        workerPool = null
        acceptThread?.interrupt()
        acceptThread = null
    }

    private fun handleClient(client: Socket) {
        var channel: ChannelDirectTCPIP? = null
        var directSocket: Socket? = null
        try {
            client.use { sock ->
                val rawIn = DataInputStream(BufferedInputStream(sock.getInputStream()))
                val rawOut = sock.getOutputStream()

                // 1. SOCKS5 Greeting (RFC 1928)
                val ver = rawIn.readUnsignedByte()
                if (ver != 0x05) return
                val nMethods = rawIn.readUnsignedByte()
                val methods = ByteArray(nMethods)
                rawIn.readFully(methods)

                // Require RFC 1929 Username/Password Auth (0x02)
                if (!methods.contains(0x02.toByte())) {
                    rawOut.write(byteArrayOf(0x05, 0xFF.toByte()))
                    rawOut.flush()
                    return
                }
                rawOut.write(byteArrayOf(0x05, 0x02))
                rawOut.flush()

                // 2. RFC 1929 Username/Password Subnegotiation
                val authVer = rawIn.readUnsignedByte()
                if (authVer != 0x01) {
                    rawOut.write(byteArrayOf(0x01, 0x01))
                    rawOut.flush()
                    return
                }
                val uLen = rawIn.readUnsignedByte()
                val uBytes = ByteArray(uLen)
                rawIn.readFully(uBytes)
                val pLen = rawIn.readUnsignedByte()
                val pBytes = ByteArray(pLen)
                rawIn.readFully(pBytes)

                val userOk = MessageDigest.isEqual(uBytes, username.toByteArray(Charsets.UTF_8))
                val passOk = MessageDigest.isEqual(pBytes, password.toByteArray(Charsets.UTF_8))
                if (!userOk || !passOk) {
                    rawOut.write(byteArrayOf(0x01, 0x01))
                    rawOut.flush()
                    return
                }
                rawOut.write(byteArrayOf(0x01, 0x00))
                rawOut.flush()

                // 3. SOCKS5 Request
                val reqVer = rawIn.readUnsignedByte()
                val cmd = rawIn.readUnsignedByte()
                rawIn.readUnsignedByte() // RSV
                val atyp = rawIn.readUnsignedByte()

                if (reqVer != 0x05 || cmd != 0x01) {
                    sendReply(rawOut, 0x07)
                    return
                }

                val targetHost = when (atyp) {
                    0x01 -> { // IPv4
                        val addr = ByteArray(4)
                        rawIn.readFully(addr)
                        InetAddress.getByAddress(addr).hostAddress ?: return
                    }
                    0x03 -> { // Domain name (used by hev-socks5-tunnel mapdns)
                        val len = rawIn.readUnsignedByte()
                        val domain = ByteArray(len)
                        rawIn.readFully(domain)
                        String(domain, Charsets.UTF_8)
                    }
                    0x04 -> { // IPv6
                        val addr = ByteArray(16)
                        rawIn.readFully(addr)
                        InetAddress.getByAddress(addr).hostAddress ?: return
                    }
                    else -> {
                        sendReply(rawOut, 0x08)
                        return
                    }
                }
                val targetPort = rawIn.readUnsignedShort()

                // 4. Route decision: work endpoint > direct (directHosts / China IP / LAN) > main SSH
                val isWork = sshRouter.isWorkTarget(targetHost)
                val decision = if (isWork) {
                    RouteDecision.Proxy(targetHost)
                } else {
                    chinaIpRouter?.resolveRoute(targetHost, bypassChina, bypassLan)
                        ?: RouteDecision.Proxy(targetHost)
                }

                val remoteIn: InputStream
                val remoteOut: OutputStream

                when (decision) {
                    is RouteDecision.Direct -> {
                        val dSock = try {
                            Socket().apply {
                                tcpNoDelay = true
                                connect(InetSocketAddress(decision.connectHost, targetPort), 10_000)
                            }
                        } catch (_: Exception) {
                            sendReply(rawOut, 0x05)
                            return
                        }
                        directSocket = dSock
                        remoteIn = dSock.getInputStream()
                        remoteOut = dSock.getOutputStream()
                    }
                    is RouteDecision.Proxy -> {
                        val ch = try {
                            sshRouter.openDirectTcpIp(decision.targetHost, targetPort)
                        } catch (_: Exception) {
                            sendReply(rawOut, 0x05)
                            return
                        }
                        channel = ch
                        remoteIn = ch.inputStream
                        remoteOut = ch.outputStream
                    }
                }

                // Clear handshake read timeout for long-lived proxied TCP streams
                sock.soTimeout = 0
                sendReply(rawOut, 0x00) // Succeeded

                // 5. Bidirectional Relay
                val uplink = workerPool?.submit {
                    pipe(rawIn, remoteOut)
                    runCatching {
                        directSocket?.shutdownOutput() ?: remoteOut.close()
                    }
                }
                pipe(remoteIn, rawOut)
                runCatching { sock.shutdownOutput() }
                runCatching { uplink?.get() }
            }
        } catch (_: Exception) {
            // Normal connection close or timeout
        } finally {
            runCatching { directSocket?.close() }
            runCatching { channel?.disconnect() }
        }
    }

    private fun pipe(input: InputStream, output: OutputStream) {
        val buf = ByteArray(16 * 1024)
        try {
            while (running.get()) {
                val read = input.read(buf)
                if (read <= 0) break
                output.write(buf, 0, read)
                output.flush()
            }
        } catch (_: IOException) {
            // Stream closed
        }
    }

    private fun sendReply(out: OutputStream, rep: Int) {
        out.write(
            byteArrayOf(
                0x05,
                rep.toByte(),
                0x00,
                0x01,
                0x00, 0x00, 0x00, 0x00,
                0x00, 0x00
            )
        )
        out.flush()
    }

    private companion object {
        fun randomHex(byteCount: Int): String {
            val bytes = ByteArray(byteCount)
            SecureRandom().nextBytes(bytes)
            return bytes.joinToString("") { "%02x".format(it) }
        }
    }
}
