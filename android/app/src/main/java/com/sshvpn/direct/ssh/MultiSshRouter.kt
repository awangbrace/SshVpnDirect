package com.sshvpn.direct.ssh

import com.jcraft.jsch.ChannelDirectTCPIP
import com.sshvpn.direct.model.SshProfile
import com.sshvpn.direct.routing.ChinaIpRouter

/**
 * Dual-endpoint SSH router matching desktop MultiSSH:
 *  - Targets matching workRoutes (IPv4/CIDR) or workDomains (suffix) go through workPool.
 *  - All other proxied targets go through defaultPool.
 *  - Either pool may be null or reconnecting independently without affecting the other.
 */
class MultiSshRouter(
    val defaultPool: SshSessionManager?,
    val workPool: SshSessionManager?,
    rawWorkRoutes: List<String>,
    rawWorkDomains: List<String>
) {
    private data class Ipv4Range(val start: Long, val end: Long, val cidrText: String, val ip: String, val prefix: Int)

    private val workRanges: List<Ipv4Range>
    private val workDomains: List<String>

    init {
        val parsed = ArrayList<Ipv4Range>()
        for (raw in rawWorkRoutes) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val pair = SshProfile.parseIpv4CidrOrNull(line) ?: continue
            val ipLong = ChinaIpRouter.parseIpv4OrNull(pair.first) ?: continue
            val prefix = pair.second
            val mask = if (prefix == 0) 0L else (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
            val start = ipLong and mask
            val end = start or (mask.inv() and 0xFFFFFFFFL)
            parsed.add(Ipv4Range(start, end, "${pair.first}/$prefix", pair.first, prefix))
        }
        workRanges = parsed
        workDomains = rawWorkDomains
            .map { it.trim().lowercase().trimEnd('.') }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
    }

    fun workCidrStrings(): List<String> = workRanges.map { it.cidrText }

    fun workRoutePairs(): List<Pair<String, Int>> = workRanges.map { it.ip to it.prefix }

    fun workDomainList(): List<String> = workDomains

    fun isWorkTarget(host: String): Boolean {
        if (workPool == null) return false
        val normalized = host.trim().lowercase().trimEnd('.')
        if (normalized.isEmpty()) return false
        val ip = ChinaIpRouter.parseIpv4OrNull(normalized)
        if (ip != null) {
            for (r in workRanges) {
                if (ip in r.start..r.end) return true
            }
            return false
        }
        for (d in workDomains) {
            if (normalized == d || normalized.endsWith(".$d")) return true
        }
        return false
    }

    fun openDirectTcpIp(targetHost: String, targetPort: Int, connectTimeoutMs: Int = 10_000): ChannelDirectTCPIP {
        val isWork = isWorkTarget(targetHost)
        val pool = if (isWork) workPool else defaultPool
        if (pool == null) {
            val msg = if (isWork) "工作网 SSH 隧道尚未就绪" else "主 SSH 隧道尚未就绪（正在重连或未配置）"
            throw IllegalStateException(msg)
        }
        return pool.openDirectTcpIp(targetHost, targetPort, connectTimeoutMs)
    }

    fun aliveCount(): Pair<Int, Int> {
        var alive = 0
        var total = 0
        defaultPool?.aliveCount()?.let { (a, t) ->
            alive += a
            total += t
        }
        workPool?.aliveCount()?.let { (a, t) ->
            alive += a
            total += t
        }
        return alive to total
    }

    fun statusSummary(): String {
        val parts = ArrayList<String>(2)
        defaultPool?.aliveCount()?.let { (a, t) -> parts.add("主 $a/$t") }
        workPool?.aliveCount()?.let { (a, t) -> parts.add("工作网 $a/$t") }
        return parts.joinToString(" · ")
    }

    fun isRunning(): Boolean {
        return (defaultPool?.isRunning() == true) || (workPool?.isRunning() == true)
    }

    fun triggerNetworkRefresh() {
        defaultPool?.triggerNetworkRefresh()
        workPool?.triggerNetworkRefresh()
    }

    fun disconnect() {
        runCatching { defaultPool?.disconnect() }
        runCatching { workPool?.disconnect() }
    }
}
