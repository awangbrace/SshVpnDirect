package com.sshvpn.direct.storage

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.sshvpn.direct.model.AuthType
import com.sshvpn.direct.model.PerAppMode
import com.sshvpn.direct.model.SshEndpoint
import com.sshvpn.direct.model.SshProfile

class SecureProfileStore(context: Context) {

    private val prefs: SharedPreferences = run {
        val masterKey = MasterKey.Builder(context.applicationContext)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        EncryptedSharedPreferences.create(
            context.applicationContext,
            "ssh_vpn_secure_profile",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    fun load(): SshProfile {
        val authName = prefs.getString(KEY_AUTH_TYPE, AuthType.PRIVATE_KEY.name)
        val authType = runCatching { AuthType.valueOf(authName ?: AuthType.PRIVATE_KEY.name) }
            .getOrDefault(AuthType.PRIVATE_KEY)

        val workAuthName = prefs.getString(KEY_WORK_AUTH_TYPE, AuthType.PRIVATE_KEY.name)
        val workAuthType = runCatching { AuthType.valueOf(workAuthName ?: AuthType.PRIVATE_KEY.name) }
            .getOrDefault(AuthType.PRIVATE_KEY)

        val modeName = prefs.getString(KEY_PER_APP_MODE, PerAppMode.ALL.name)
        val perAppMode = runCatching { PerAppMode.valueOf(modeName ?: PerAppMode.ALL.name) }
            .getOrDefault(PerAppMode.ALL)

        val selectedPkgs = splitLines(prefs.getString(KEY_SELECTED_PKGS, "") ?: "").toSet()
        val directHosts = splitLines(prefs.getString(KEY_DIRECT_HOSTS, "") ?: "")
        val workRoutes = splitLines(prefs.getString(KEY_WORK_ROUTES, "") ?: "")
        val workDomains = splitLines(prefs.getString(KEY_WORK_DOMAINS, "") ?: "")

        val workEndpoint = SshEndpoint(
            host = prefs.getString(KEY_WORK_HOST, "") ?: "",
            port = prefs.getInt(KEY_WORK_PORT, 22),
            username = prefs.getString(KEY_WORK_USER, "") ?: "",
            authType = workAuthType,
            password = prefs.getString(KEY_WORK_PASSWORD, "") ?: "",
            privateKeyPem = prefs.getString(KEY_WORK_PRIVATE_KEY, "") ?: "",
            keyPassphrase = prefs.getString(KEY_WORK_PASSPHRASE, "") ?: "",
            expectedHostKeySha256 = prefs.getString(KEY_WORK_HOST_FINGERPRINT, "") ?: "",
            poolSize = prefs.getInt(KEY_WORK_POOL_SIZE, 2).coerceIn(1, 4)
        )

        return SshProfile(
            host = prefs.getString(KEY_HOST, "") ?: "",
            port = prefs.getInt(KEY_PORT, 22),
            username = prefs.getString(KEY_USER, "") ?: "",
            authType = authType,
            password = prefs.getString(KEY_PASSWORD, "") ?: "",
            privateKeyPem = prefs.getString(KEY_PRIVATE_KEY, "") ?: "",
            keyPassphrase = prefs.getString(KEY_PASSPHRASE, "") ?: "",
            expectedHostKeySha256 = prefs.getString(KEY_HOST_FINGERPRINT, "") ?: "",
            bypassChina = prefs.getBoolean(KEY_BYPASS_CHINA, true),
            bypassLan = prefs.getBoolean(KEY_BYPASS_LAN, true),
            directHosts = directHosts,
            poolSize = prefs.getInt(KEY_POOL_SIZE, 3).coerceIn(1, 4),
            perAppMode = perAppMode,
            selectedPackages = selectedPkgs,
            work = workEndpoint,
            workRoutes = workRoutes,
            workDomains = workDomains
        )
    }

    fun save(profile: SshProfile) {
        prefs.edit()
            .putString(KEY_HOST, profile.host.trim())
            .putInt(KEY_PORT, profile.port)
            .putString(KEY_USER, profile.username.trim())
            .putString(KEY_AUTH_TYPE, profile.authType.name)
            .putString(KEY_PASSWORD, profile.password)
            .putString(KEY_PRIVATE_KEY, profile.privateKeyPem.trim())
            .putString(KEY_PASSPHRASE, profile.keyPassphrase)
            .putString(KEY_HOST_FINGERPRINT, profile.expectedHostKeySha256.trim())
            .putBoolean(KEY_BYPASS_CHINA, profile.bypassChina)
            .putBoolean(KEY_BYPASS_LAN, profile.bypassLan)
            .putString(KEY_DIRECT_HOSTS, profile.directHosts.joinToString("\n"))
            .putInt(KEY_POOL_SIZE, profile.poolSize.coerceIn(1, 4))
            .putString(KEY_PER_APP_MODE, profile.perAppMode.name)
            .putString(KEY_SELECTED_PKGS, profile.selectedPackages.sorted().joinToString("\n"))
            .putString(KEY_WORK_HOST, profile.work.host.trim())
            .putInt(KEY_WORK_PORT, profile.work.port)
            .putString(KEY_WORK_USER, profile.work.username.trim())
            .putString(KEY_WORK_AUTH_TYPE, profile.work.authType.name)
            .putString(KEY_WORK_PASSWORD, profile.work.password)
            .putString(KEY_WORK_PRIVATE_KEY, profile.work.privateKeyPem.trim())
            .putString(KEY_WORK_PASSPHRASE, profile.work.keyPassphrase)
            .putString(KEY_WORK_HOST_FINGERPRINT, profile.work.expectedHostKeySha256.trim())
            .putInt(KEY_WORK_POOL_SIZE, profile.work.poolSize.coerceIn(1, 4))
            .putString(KEY_WORK_ROUTES, profile.workRoutes.joinToString("\n"))
            .putString(KEY_WORK_DOMAINS, profile.workDomains.joinToString("\n"))
            .apply()
    }

    @Synchronized
    fun saveHostFingerprint(fingerprint: String) {
        prefs.edit().putString(KEY_HOST_FINGERPRINT, fingerprint.trim()).apply()
    }

    @Synchronized
    fun saveWorkHostFingerprint(fingerprint: String) {
        prefs.edit().putString(KEY_WORK_HOST_FINGERPRINT, fingerprint.trim()).apply()
    }

    private fun splitLines(raw: String): List<String> =
        raw.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()

    private companion object {
        const val KEY_HOST = "host"
        const val KEY_PORT = "port"
        const val KEY_USER = "user"
        const val KEY_AUTH_TYPE = "auth_type"
        const val KEY_PASSWORD = "password"
        const val KEY_PRIVATE_KEY = "private_key"
        const val KEY_PASSPHRASE = "passphrase"
        const val KEY_HOST_FINGERPRINT = "host_fingerprint"
        const val KEY_BYPASS_CHINA = "bypass_china"
        const val KEY_BYPASS_LAN = "bypass_lan"
        const val KEY_DIRECT_HOSTS = "direct_hosts"
        const val KEY_POOL_SIZE = "pool_size"
        const val KEY_PER_APP_MODE = "per_app_mode"
        const val KEY_SELECTED_PKGS = "selected_pkgs"

        const val KEY_WORK_HOST = "work_host"
        const val KEY_WORK_PORT = "work_port"
        const val KEY_WORK_USER = "work_user"
        const val KEY_WORK_AUTH_TYPE = "work_auth_type"
        const val KEY_WORK_PASSWORD = "work_password"
        const val KEY_WORK_PRIVATE_KEY = "work_private_key"
        const val KEY_WORK_PASSPHRASE = "work_passphrase"
        const val KEY_WORK_HOST_FINGERPRINT = "work_host_fingerprint"
        const val KEY_WORK_POOL_SIZE = "work_pool_size"
        const val KEY_WORK_ROUTES = "work_routes"
        const val KEY_WORK_DOMAINS = "work_domains"
    }
}
