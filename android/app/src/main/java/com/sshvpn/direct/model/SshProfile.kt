package com.sshvpn.direct.model

import com.sshvpn.direct.routing.ChinaIpRouter

enum class AuthType {
    PRIVATE_KEY,
    PASSWORD
}

enum class PerAppMode {
    ALL,
    BYPASS,
    ALLOW_ONLY
}

data class SshEndpoint(
    val host: String = "",
    val port: Int = 22,
    val username: String = "",
    val authType: AuthType = AuthType.PRIVATE_KEY,
    val password: String = "",
    val privateKeyPem: String = "",
    val keyPassphrase: String = "",
    val expectedHostKeySha256: String = "",
    val poolSize: Int = 3
) {
    fun isConfigured(): Boolean = host.isNotBlank()

    fun validate(label: String): String? {
        if (host.isBlank()) return "请填写 $label 服务器地址"
        if (port !in 1..65535) return "$label 端口必须在 1-65535 之间"
        if (username.isBlank()) return "请填写 $label 用户名"
        if (poolSize !in 1..4) return "$label 并行隧道数必须在 1-4 之间"
        return when (authType) {
            AuthType.PASSWORD -> if (password.isEmpty()) "请填写 $label 密码" else null
            AuthType.PRIVATE_KEY -> if (privateKeyPem.isBlank()) "请导入或粘贴 $label 私钥" else null
        }
    }
}

data class SshProfile(
    val host: String = "",
    val port: Int = 22,
    val username: String = "",
    val authType: AuthType = AuthType.PRIVATE_KEY,
    val password: String = "",
    val privateKeyPem: String = "",
    val keyPassphrase: String = "",
    val expectedHostKeySha256: String = "",
    val bypassChina: Boolean = true,
    val bypassLan: Boolean = true,
    val directHosts: List<String> = emptyList(),
    val poolSize: Int = 3,
    val perAppMode: PerAppMode = PerAppMode.ALL,
    val selectedPackages: Set<String> = emptySet(),
    val keepAliveIntervalSec: Int = 15,
    val work: SshEndpoint = SshEndpoint(poolSize = 2),
    val workRoutes: List<String> = emptyList(),
    val workDomains: List<String> = emptyList()
) {
    fun mainEndpoint(): SshEndpoint = SshEndpoint(
        host = host.trim(),
        port = port,
        username = username.trim(),
        authType = authType,
        password = password,
        privateKeyPem = privateKeyPem.trim(),
        keyPassphrase = keyPassphrase,
        expectedHostKeySha256 = expectedHostKeySha256.trim(),
        poolSize = poolSize.coerceIn(1, 4)
    )

    fun isMainEnabled(): Boolean = host.isNotBlank()

    fun isWorkEnabled(): Boolean = work.isConfigured()

    fun validate(): String? {
        val mainEnabled = isMainEnabled()
        val workEnabled = isWorkEnabled()
        if (!mainEnabled && !workEnabled) {
            return "请至少填写主 SSH 或工作网 SSH 服务器地址"
        }
        if (mainEnabled) {
            mainEndpoint().validate("主 SSH")?.let { return it }
        }
        if (workEnabled) {
            work.copy(poolSize = work.poolSize.coerceIn(1, 4)).validate("工作网 SSH")?.let { return it }
            for (raw in workRoutes) {
                val line = raw.trim()
                if (line.isEmpty() || line.startsWith("#")) continue
                if (parseIpv4CidrOrNull(line) == null) {
                    return "工作网网段无效: $line（请填写 IPv4 或 IPv4/CIDR）"
                }
            }
        }
        if (perAppMode == PerAppMode.ALLOW_ONLY && selectedPackages.isEmpty()) {
            return "白名单模式下请至少选择一个需要代理的应用"
        }
        return null
    }

    companion object {
        fun parseIpv4CidrOrNull(raw: String): Pair<String, Int>? {
            val s = raw.trim()
            if (s.isEmpty()) return null
            val slash = s.indexOf('/')
            return if (slash >= 0) {
                val ipStr = s.substring(0, slash).trim()
                val prefix = s.substring(slash + 1).trim().toIntOrNull() ?: return null
                if (prefix !in 0..32) return null
                val ipLong = ChinaIpRouter.parseIpv4OrNull(ipStr) ?: return null
                val mask = if (prefix == 0) 0L else (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
                val netIp = ipLong and mask
                formatIpv4(netIp) to prefix
            } else {
                val ipLong = ChinaIpRouter.parseIpv4OrNull(s) ?: return null
                formatIpv4(ipLong) to 32
            }
        }

        fun formatIpv4(ip: Long): String {
            return "${(ip ushr 24) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 8) and 0xFF}.${ip and 0xFF}"
        }
    }
}
