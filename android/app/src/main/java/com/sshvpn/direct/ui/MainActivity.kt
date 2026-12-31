package com.sshvpn.direct.ui

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.View
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.sshvpn.direct.R
import com.sshvpn.direct.databinding.ActivityMainBinding
import com.sshvpn.direct.model.AuthType
import com.sshvpn.direct.model.PerAppMode
import com.sshvpn.direct.model.SshEndpoint
import com.sshvpn.direct.model.SshProfile
import com.sshvpn.direct.storage.SecureProfileStore
import com.sshvpn.direct.vpn.SshVpnService
import com.sshvpn.direct.vpn.VpnStateBus
import com.sshvpn.direct.vpn.VpnStatus
import kotlinx.coroutines.launch
import java.util.Locale

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var profileStore: SecureProfileStore
    private var lastTxBytes = 0L
    private var lastRxBytes = 0L
    private var lastStatsTimeMs = 0L
    private var selectedPackages: Set<String> = emptySet()

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            launchVpnService()
        } else {
            Toast.makeText(this, "需要授予 VPN 权限才能启动隧道", Toast.LENGTH_SHORT).show()
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        prepareAndStartVpn()
    }

    private val appPickerLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            val list = result.data?.getStringArrayListExtra(AppPickerActivity.EXTRA_SELECTED_PACKAGES)
            selectedPackages = list?.toSet() ?: emptySet()
            updateSelectAppsButton()
            val updated = readProfileFromUi()
            profileStore.save(updated)
            val status = VpnStateBus.state.value.status
            if (status == VpnStatus.CONNECTED || status == VpnStatus.CONNECTING) {
                Toast.makeText(this, "已保存分应用列表，正在重连使其生效…", Toast.LENGTH_SHORT).show()
                launchVpnService()
            }
        }
    }

    private val importKeyLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            runCatching {
                contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
            }.onSuccess { keyText ->
                if (!keyText.isNullOrBlank()) {
                    binding.etPrivateKey.setText(keyText.trim())
                    Toast.makeText(this, "已导入主 SSH 私钥", Toast.LENGTH_SHORT).show()
                }
            }.onFailure {
                Toast.makeText(this, "读取私钥文件失败: ${it.message}", Toast.LENGTH_SHORT).show()
            }
        }
    }

    private val importWorkKeyLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            runCatching {
                contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
            }.onSuccess { keyText ->
                if (!keyText.isNullOrBlank()) {
                    binding.etWorkPrivateKey.setText(keyText.trim())
                    Toast.makeText(this, "已导入工作网 SSH 私钥", Toast.LENGTH_SHORT).show()
                }
            }.onFailure {
                Toast.makeText(this, "读取工作网私钥文件失败: ${it.message}", Toast.LENGTH_SHORT).show()
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        profileStore = SecureProfileStore(this)
        bindProfileToUi(profileStore.load())
        setupListeners()
        observeVpnState()
    }

    private fun setupListeners() {
        binding.toggleAuthType.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked) return@addOnButtonCheckedListener
            val useKey = checkedId == R.id.btnAuthKey
            binding.layoutPrivateKey.visibility = if (useKey) View.VISIBLE else View.GONE
            binding.layoutPassword.visibility = if (useKey) View.GONE else View.VISIBLE
        }

        binding.toggleWorkAuthType.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked) return@addOnButtonCheckedListener
            val useKey = checkedId == R.id.btnWorkAuthKey
            binding.layoutWorkPrivateKey.visibility = if (useKey) View.VISIBLE else View.GONE
            binding.layoutWorkPassword.visibility = if (useKey) View.GONE else View.VISIBLE
        }

        binding.togglePerAppMode.addOnButtonCheckedListener { _, _, isChecked ->
            if (!isChecked) return@addOnButtonCheckedListener
            updateSelectAppsButton()
        }

        binding.btnSelectApps.setOnClickListener {
            val mode = currentPerAppMode()
            val title = if (mode == PerAppMode.BYPASS) "选择要绕过(直连)的应用" else "选择仅代理的应用"
            val i = Intent(this, AppPickerActivity::class.java)
                .putExtra(AppPickerActivity.EXTRA_TITLE, title)
                .putStringArrayListExtra(AppPickerActivity.EXTRA_SELECTED_PACKAGES, ArrayList(selectedPackages))
            appPickerLauncher.launch(i)
        }

        binding.btnImportKey.setOnClickListener {
            importKeyLauncher.launch(arrayOf("*/*"))
        }

        binding.btnImportWorkKey.setOnClickListener {
            importWorkKeyLauncher.launch(arrayOf("*/*"))
        }

        binding.btnSaveProfile.setOnClickListener {
            val profile = readProfileFromUi()
            profileStore.save(profile)
            Toast.makeText(this, "配置已使用 Android Keystore 加密保存", Toast.LENGTH_SHORT).show()
        }

        binding.btnToggleVpn.setOnClickListener {
            val current = VpnStateBus.state.value.status
            if (current == VpnStatus.CONNECTED || current == VpnStatus.CONNECTING) {
                startService(Intent(this, SshVpnService::class.java).setAction(SshVpnService.ACTION_STOP))
            } else {
                val profile = readProfileFromUi()
                val err = profile.validate()
                if (err != null) {
                    Toast.makeText(this, err, Toast.LENGTH_SHORT).show()
                    return@setOnClickListener
                }
                profileStore.save(profile)
                requestPermissionsAndStart()
            }
        }
    }

    private fun requestPermissionsAndStart() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            prepareAndStartVpn()
        }
    }

    private fun prepareAndStartVpn() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            launchVpnService()
        }
    }

    private fun launchVpnService() {
        val intent = Intent(this, SshVpnService::class.java).setAction(SshVpnService.ACTION_START)
        ContextCompat.startForegroundService(this, intent)
    }

    private fun observeVpnState() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                VpnStateBus.state.collect { uiState ->
                    binding.tvStatus.text = uiState.statusDetail
                    val statusColor = when (uiState.status) {
                        VpnStatus.CONNECTED -> R.color.status_connected
                        VpnStatus.CONNECTING -> R.color.status_connecting
                        VpnStatus.ERROR -> R.color.status_error
                        VpnStatus.DISCONNECTED -> R.color.status_disconnected
                    }
                    binding.tvStatus.setTextColor(ContextCompat.getColor(this@MainActivity, statusColor))

                    val isActive = uiState.status == VpnStatus.CONNECTED ||
                        uiState.status == VpnStatus.CONNECTING
                    binding.btnToggleVpn.text = getString(
                        if (isActive) R.string.action_disconnect else R.string.action_connect
                    )

                    val now = System.currentTimeMillis()
                    val dtSec = ((now - lastStatsTimeMs).coerceAtLeast(200L)) / 1000.0
                    val txRate = if (lastStatsTimeMs > 0L && uiState.txBytes >= lastTxBytes) ((uiState.txBytes - lastTxBytes) / dtSec).toLong() else 0L
                    val rxRate = if (lastStatsTimeMs > 0L && uiState.rxBytes >= lastRxBytes) ((uiState.rxBytes - lastRxBytes) / dtSec).toLong() else 0L
                    lastTxBytes = uiState.txBytes
                    lastRxBytes = uiState.rxBytes
                    lastStatsTimeMs = now
                    binding.tvStats.text = "↑ ${formatBytes(uiState.txBytes)} (${formatBytes(txRate)}/s)   ↓ ${formatBytes(uiState.rxBytes)} (${formatBytes(rxRate)}/s)  |  隧道: ${uiState.poolAlive}/${uiState.poolTotal}"

                    if (!uiState.learnedHostFingerprint.isNullOrBlank() &&
                        binding.etHostKeyFingerprint.text.isNullOrBlank()
                    ) {
                        binding.etHostKeyFingerprint.setText(uiState.learnedHostFingerprint)
                    }
                    if (!uiState.learnedWorkHostFingerprint.isNullOrBlank() &&
                        binding.etWorkHostKeyFingerprint.text.isNullOrBlank()
                    ) {
                        binding.etWorkHostKeyFingerprint.setText(uiState.learnedWorkHostFingerprint)
                    }

                    if (uiState.logs.isNotEmpty()) {
                        binding.tvLogs.text = uiState.logs.joinToString("\n")
                    }
                }
            }
        }
    }

    private fun bindProfileToUi(profile: SshProfile) {
        binding.etHost.setText(profile.host)
        binding.etPort.setText(profile.port.toString())
        binding.etUsername.setText(profile.username)
        binding.etPassword.setText(profile.password)
        binding.etPrivateKey.setText(profile.privateKeyPem)
        binding.etPassphrase.setText(profile.keyPassphrase)
        binding.etHostKeyFingerprint.setText(profile.expectedHostKeySha256)
        binding.etPoolSize.setText(profile.poolSize.toString())
        binding.switchBypassChina.isChecked = profile.bypassChina
        binding.switchBypassLan.isChecked = profile.bypassLan
        binding.etDirectHosts.setText(profile.directHosts.joinToString("\n"))
        selectedPackages = profile.selectedPackages
        binding.togglePerAppMode.check(
            when (profile.perAppMode) {
                PerAppMode.ALL -> R.id.btnPerAppAll
                PerAppMode.BYPASS -> R.id.btnPerAppBypass
                PerAppMode.ALLOW_ONLY -> R.id.btnPerAppAllow
            }
        )
        updateSelectAppsButton()

        val useKey = profile.authType == AuthType.PRIVATE_KEY
        binding.toggleAuthType.check(if (useKey) R.id.btnAuthKey else R.id.btnAuthPassword)
        binding.layoutPrivateKey.visibility = if (useKey) View.VISIBLE else View.GONE
        binding.layoutPassword.visibility = if (useKey) View.GONE else View.VISIBLE

        // Work SSH fields
        val w = profile.work
        binding.etWorkHost.setText(w.host)
        binding.etWorkPort.setText(w.port.toString())
        binding.etWorkUsername.setText(w.username)
        binding.etWorkPassword.setText(w.password)
        binding.etWorkPrivateKey.setText(w.privateKeyPem)
        binding.etWorkPassphrase.setText(w.keyPassphrase)
        binding.etWorkHostKeyFingerprint.setText(w.expectedHostKeySha256)
        binding.etWorkPoolSize.setText(w.poolSize.toString())
        binding.etWorkRoutes.setText(profile.workRoutes.joinToString("\n"))
        binding.etWorkDomains.setText(profile.workDomains.joinToString("\n"))

        val workUseKey = w.authType == AuthType.PRIVATE_KEY
        binding.toggleWorkAuthType.check(if (workUseKey) R.id.btnWorkAuthKey else R.id.btnWorkAuthPassword)
        binding.layoutWorkPrivateKey.visibility = if (workUseKey) View.VISIBLE else View.GONE
        binding.layoutWorkPassword.visibility = if (workUseKey) View.GONE else View.VISIBLE
    }

    private fun readProfileFromUi(): SshProfile {
        val port = binding.etPort.text?.toString()?.trim()?.toIntOrNull() ?: 22
        val authType = if (binding.toggleAuthType.checkedButtonId == R.id.btnAuthKey) {
            AuthType.PRIVATE_KEY
        } else {
            AuthType.PASSWORD
        }
        val workPort = binding.etWorkPort.text?.toString()?.trim()?.toIntOrNull() ?: 22
        val workAuthType = if (binding.toggleWorkAuthType.checkedButtonId == R.id.btnWorkAuthKey) {
            AuthType.PRIVATE_KEY
        } else {
            AuthType.PASSWORD
        }
        val workEndpoint = SshEndpoint(
            host = binding.etWorkHost.text?.toString().orEmpty().trim(),
            port = workPort,
            username = binding.etWorkUsername.text?.toString().orEmpty().trim(),
            authType = workAuthType,
            password = binding.etWorkPassword.text?.toString().orEmpty(),
            privateKeyPem = binding.etWorkPrivateKey.text?.toString().orEmpty().trim(),
            keyPassphrase = binding.etWorkPassphrase.text?.toString().orEmpty(),
            expectedHostKeySha256 = binding.etWorkHostKeyFingerprint.text?.toString().orEmpty().trim(),
            poolSize = (binding.etWorkPoolSize.text?.toString()?.trim()?.toIntOrNull() ?: 2).coerceIn(1, 4)
        )
        return SshProfile(
            host = binding.etHost.text?.toString().orEmpty().trim(),
            port = port,
            username = binding.etUsername.text?.toString().orEmpty().trim(),
            authType = authType,
            password = binding.etPassword.text?.toString().orEmpty(),
            privateKeyPem = binding.etPrivateKey.text?.toString().orEmpty().trim(),
            keyPassphrase = binding.etPassphrase.text?.toString().orEmpty(),
            expectedHostKeySha256 = binding.etHostKeyFingerprint.text?.toString().orEmpty().trim(),
            bypassChina = binding.switchBypassChina.isChecked,
            bypassLan = binding.switchBypassLan.isChecked,
            directHosts = splitLines(binding.etDirectHosts.text?.toString().orEmpty()),
            poolSize = (binding.etPoolSize.text?.toString()?.trim()?.toIntOrNull() ?: 3).coerceIn(1, 4),
            perAppMode = currentPerAppMode(),
            selectedPackages = selectedPackages,
            work = workEndpoint,
            workRoutes = splitLines(binding.etWorkRoutes.text?.toString().orEmpty()),
            workDomains = splitLines(binding.etWorkDomains.text?.toString().orEmpty())
        )
    }

    private fun splitLines(raw: String): List<String> =
        raw.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()

    private fun currentPerAppMode(): PerAppMode = when (binding.togglePerAppMode.checkedButtonId) {
        R.id.btnPerAppBypass -> PerAppMode.BYPASS
        R.id.btnPerAppAllow -> PerAppMode.ALLOW_ONLY
        else -> PerAppMode.ALL
    }

    private fun updateSelectAppsButton() {
        val mode = currentPerAppMode()
        binding.btnSelectApps.visibility = if (mode == PerAppMode.ALL) View.GONE else View.VISIBLE
        val actionLabel = if (mode == PerAppMode.BYPASS) "选择要绕过(直连)的应用" else "选择要代理的应用"
        binding.btnSelectApps.text = "$actionLabel (已选 ${selectedPackages.size} 个)"
    }

    private fun formatBytes(bytes: Long): String {
        if (bytes < 1024) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024) return String.format(Locale.US, "%.1f KB", kb)
        val mb = kb / 1024.0
        if (mb < 1024) return String.format(Locale.US, "%.2f MB", mb)
        return String.format(Locale.US, "%.2f GB", mb / 1024.0)
    }
}
