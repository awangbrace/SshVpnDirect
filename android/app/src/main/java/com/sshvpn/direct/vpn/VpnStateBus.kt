package com.sshvpn.direct.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class VpnStatus {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    ERROR
}

data class VpnUiState(
    val status: VpnStatus = VpnStatus.DISCONNECTED,
    val statusDetail: String = "未连接",
    val txBytes: Long = 0L,
    val rxBytes: Long = 0L,
    val poolAlive: Int = 0,
    val poolTotal: Int = 0,
    val learnedHostFingerprint: String? = null,
    val learnedWorkHostFingerprint: String? = null,
    val logs: List<String> = emptyList()
)

object VpnStateBus {
    private val _state = MutableStateFlow(VpnUiState())
    val state: StateFlow<VpnUiState> = _state.asStateFlow()

    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    fun updateStatus(status: VpnStatus, detail: String) {
        _state.value = _state.value.copy(status = status, statusDetail = detail)
    }

    fun updateTraffic(txBytes: Long, rxBytes: Long) {
        _state.value = _state.value.copy(txBytes = txBytes, rxBytes = rxBytes)
    }

    fun updatePool(alive: Int, total: Int) {
        _state.value = _state.value.copy(poolAlive = alive, poolTotal = total)
    }

    fun setLearnedFingerprint(fp: String) {
        _state.value = _state.value.copy(learnedHostFingerprint = fp)
    }

    fun setLearnedWorkFingerprint(fp: String) {
        _state.value = _state.value.copy(learnedWorkHostFingerprint = fp)
    }

    @Synchronized
    fun appendLog(message: String) {
        val line = "[${timeFmt.format(Date())}] $message"
        val updated = (_state.value.logs + line).takeLast(80)
        _state.value = _state.value.copy(logs = updated)
    }
}
