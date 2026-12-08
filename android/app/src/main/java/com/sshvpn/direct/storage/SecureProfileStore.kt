package com.sshvpn.direct.storage

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.sshvpn.direct.model.AuthType
import com.sshvpn.direct.model.PerAppMode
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

        val modeName = prefs.getString(KEY_PER_APP_MODE, PerAppMode.ALL.name)
        val perAppMode = runCatching { PerAppMode.valueOf(modeName ?: PerAppMode.ALL.name) }
            .getOrDefault(PerAppMode.ALL)

        val pkgRaw = prefs.getString(KEY_SELECTED_PKGS, "") ?: ""
        val selectedPkgs = pkgRaw.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .toSet()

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
            poolSize = prefs.getInt(KEY_POOL_SIZE, 3).coerceIn(1, 4),
            perAppMode = perAppMode,
            selectedPackages = selectedPkgs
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
            .putInt(KEY_POOL_SIZE, profile.poolSize.coerceIn(1, 4))
            .putString(KEY_PER_APP_MODE, profile.perAppMode.name)
            .putString(KEY_SELECTED_PKGS, profile.selectedPackages.sorted().joinToString("\n"))
            .apply()
    }

    fun saveHostFingerprint(fingerprint: String) {
        prefs.edit().putString(KEY_HOST_FINGERPRINT, fingerprint.trim()).apply()
    }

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
        const val KEY_POOL_SIZE = "pool_size"
        const val KEY_PER_APP_MODE = "per_app_mode"
        const val KEY_SELECTED_PKGS = "selected_pkgs"
    }
}
