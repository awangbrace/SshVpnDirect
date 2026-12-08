package com.sshvpn.direct.model

enum class AuthType {
    PRIVATE_KEY,
    PASSWORD
}

enum class PerAppMode {
    ALL,
    BYPASS,
    ALLOW_ONLY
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
    val poolSize: Int = 3,
    val perAppMode: PerAppMode = PerAppMode.ALL,
    val selectedPackages: Set<String> = emptySet(),
    val keepAliveIntervalSec: Int = 15
) {
    fun validate(): String? {
        if (host.isBlank()) return "请填写 SSH 服务器地址"
        if (port !in 1..65535) return "SSH 端口必须在 1-65535 之间"
        if (username.isBlank()) return "请填写 SSH 用户名"
        if (poolSize !in 1..4) return "SSH 并行隧道数必须在 1-4 之间"
        if (perAppMode == PerAppMode.ALLOW_ONLY && selectedPackages.isEmpty()) {
            return "白名单模式下请至少选择一个需要代理的应用"
        }
        return when (authType) {
            AuthType.PASSWORD -> if (password.isEmpty()) "请填写 SSH 密码" else null
            AuthType.PRIVATE_KEY -> if (privateKeyPem.isBlank()) "请导入或粘贴 SSH 私钥" else null
        }
    }
}
