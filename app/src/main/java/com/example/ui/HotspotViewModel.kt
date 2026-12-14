package com.example.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.HotspotApplication
import com.example.data.HotspotRepository
import com.example.model.HotspotUiState
import com.example.model.PauseMethodCandidate
import com.example.model.RestBindMode
import com.example.model.RestServerStatus
import com.example.model.TestClient
import com.example.reporting.ClientUsageReport
import com.example.reporting.UsageSummaryReport
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

class HotspotViewModel(application: Application) : AndroidViewModel(application) {

  private val repository: HotspotRepository =
    if (application is HotspotApplication) {
      application.container.repository
    } else {
      HotspotRepository(application)
    }

  val uiState: StateFlow<HotspotUiState> = repository.uiState

  private val _usageSummaryReport = MutableStateFlow<UsageSummaryReport?>(null)
  val usageSummaryReport: StateFlow<UsageSummaryReport?> = _usageSummaryReport.asStateFlow()

  private val _selectedClientReport = MutableStateFlow<ClientUsageReport?>(null)
  val selectedClientReport: StateFlow<ClientUsageReport?> = _selectedClientReport.asStateFlow()

  private val _reportsLoading = MutableStateFlow(false)
  val reportsLoading: StateFlow<Boolean> = _reportsLoading.asStateFlow()

  init {
    repository.start()
  }

  fun refreshProbe() = repository.refreshNow()

  fun requestShizukuPermission() = repository.requestShizukuAuthorization()

  fun requestPauseClient(client: TestClient) = repository.requestPauseClient(client)

  fun requestResumeClient(client: TestClient) = repository.requestResumeClient(client)

  fun requestTestNativeClientLimit(client: TestClient, limitType: String, rawValue: Long) =
    repository.requestTestNativeClientLimit(client, limitType, rawValue)

  fun refreshGlobalQuota() = repository.refreshGlobalQuotaNow()

  fun requestTestGlobalQuota(rawLimitValue: Long) =
    repository.requestTestGlobalQuota(rawLimitValue)

  fun requestRestoreGlobalQuota() = repository.requestRestoreGlobalQuota()

  fun inspectNativePause() = repository.inspectNativePauseNow()

  fun capturePauseBaseline() = repository.capturePauseBaseline()

  fun capturePauseAfterAndDiff() = repository.capturePauseAfterAndDiff()

  fun selectPauseCandidate(candidate: PauseMethodCandidate?) =
    repository.selectPauseCandidate(candidate)

  fun requestRestoreOriginalConfig() = repository.requestRestoreOriginalConfig()

  fun confirmPendingAction() = repository.confirmPendingAction()

  fun dismissConfirmation() = repository.dismissConfirmation()

  fun updateClientLabel(mac: String, label: String) = repository.setClientLabel(mac, label)

  fun configureClientPolicy(mac: String, timeLimitMinutes: Int?, dataQuotaMb: Long?) =
    repository.configureClientPolicy(mac, timeLimitMinutes, dataQuotaMb)

  fun renewClientCredits(mac: String, addMinutes: Int?, addQuotaMb: Long?) =
    repository.renewClientCredits(mac, addMinutes, addQuotaMb)

  fun resetClientUsageBaseline(mac: String) = repository.resetClientUsageBaseline(mac)

  fun clearClientPolicyLimits(mac: String) = repository.clearClientPolicyLimits(mac)

  fun startRestServer() = repository.startRestServer()

  fun stopRestServer() = repository.stopRestServer()

  fun restartRestServer() = repository.restartRestServer()

  fun updateServerConfig(
    port: Int,
    bindMode: RestBindMode,
    selectedInterfaceName: String?,
    allowedCorsOrigins: List<String>? = null,
    customBindIp: String? = null,
  ) = repository.updateServerConfig(port, bindMode, selectedInterfaceName, allowedCorsOrigins, customBindIp)

  fun rotateBearerToken() = repository.rotateBearerToken()

  fun revokeBearerToken() = repository.revokeBearerToken()

  suspend fun getActiveBearerTokenForCopy(): String? = repository.getActiveBearerTokenForCopy()

  fun approveBrowserPairing(pairId: String) = repository.approveBrowserPairing(pairId)

  fun denyBrowserPairing(pairId: String) = repository.denyBrowserPairing(pairId)

  fun revokeBrowserSession(sessionId: String) = repository.revokeBrowserSession(sessionId)

  fun revokeAllBrowserSessions() = repository.revokeAllBrowserSessions()

  fun setMasterPassword(password: String): Result<Unit> = repository.setMasterPassword(password)

  fun clearMasterPassword() = repository.clearMasterPassword()

  fun updateDefaultSettings(quotaMb: Long?, timeMinutes: Int?) =
    repository.updateDefaultSettings(quotaMb, timeMinutes)

  fun markNotificationPermissionMissing(missing: Boolean) =
    repository.markNotificationPermissionMissing(missing)

  fun loadUsageReports(
    days: Int? = 30,
    fromDate: String? = null,
    toDate: String? = null,
    clientMac: String? = null,
  ) {
    viewModelScope.launch {
      _reportsLoading.value = true
      try {
        _usageSummaryReport.value = repository.getUsageSummaryReport(days, fromDate, toDate)
        _selectedClientReport.value =
          if (!clientMac.isNullOrBlank()) {
            repository.getClientUsageReport(clientMac, days, fromDate, toDate)
          } else {
            null
          }
      } finally {
        _reportsLoading.value = false
      }
    }
  }

  fun exportClientUsageCsv(report: ClientUsageReport): String =
    repository.exportClientUsageCsv(report)

  fun exportClientUsageJson(report: ClientUsageReport): String =
    repository.exportClientUsageJson(report)

  fun buildDiagnosticReport(): String = repository.buildDiagnosticReport()

  override fun onCleared() {
    if (uiState.value.restServer.status != RestServerStatus.RUNNING) {
      repository.stop()
    }
    super.onCleared()
  }
}
