package com.example.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.HotspotApplication
import com.example.data.HotspotRepository
import com.example.dns.DnsPreset
import com.example.dns.DnsTestTarget
import com.example.dns.DomainEnforcementMode
import com.example.dns.DomainMatchMode
import com.example.dns.DomainRuleScope
import com.example.model.HotspotUiState
import com.example.model.LimitEnforcementMode
import com.example.model.PauseMethodCandidate
import com.example.model.RestBindMode
import com.example.model.RestServerStatus
import com.example.model.TestClient
import com.example.reporting.ClientUsageReport
import com.example.reporting.UsageSummaryReport
import com.example.schedule.ScheduleWindow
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

  private val _dnsDomainFeedback = MutableStateFlow<String?>(null)
  val dnsDomainFeedback: StateFlow<String?> = _dnsDomainFeedback.asStateFlow()

  init {
    repository.start()
  }

  fun clearDnsDomainFeedback() {
    _dnsDomainFeedback.value = null
  }

  fun refreshProbe() = repository.refreshNow()

  fun refreshHostDevice() {
    repository.getHostDeviceDiagnostics(forceRefresh = true)
  }

  fun requestShizukuPermission() = repository.requestShizukuAuthorization()

  fun requestPauseClient(client: TestClient) = repository.requestPauseClient(client)

  fun requestResumeClient(client: TestClient) = repository.requestResumeClient(client)

  fun requestAllowReconnect(client: TestClient) = repository.allowClientReconnect(client.associationMac)

  fun saveClientSchedules(mac: String, windows: List<ScheduleWindow>) =
    repository.saveClientScheduleWindows(mac, windows)

  fun deleteClientSchedules(mac: String) = repository.deleteClientScheduleWindows(mac)

  fun overrideClientSchedule(mac: String, overrideMinutes: Int?, reason: String? = "Temporary UI override") =
    repository.overrideClientScheduleTemporary(mac, overrideMinutes, reason)

  fun refreshSchedulePrecision() = repository.refreshSchedulePermissionState()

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
    selectedInterfaceAddresses: List<String>? = null,
  ) =
    repository.updateServerConfig(
      port = port,
      bindMode = bindMode,
      selectedInterfaceName = selectedInterfaceName,
      allowedCorsOrigins = allowedCorsOrigins,
      customBindIp = customBindIp,
      selectedInterfaceAddresses = selectedInterfaceAddresses,
    )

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

  fun updateLimitEnforcementMode(mode: LimitEnforcementMode) =
    repository.updateLimitEnforcementMode(mode)

  fun markNotificationPermissionMissing(missing: Boolean) =
    repository.markNotificationPermissionMissing(missing)

  fun probeDnsDomainCapabilities() {
    viewModelScope.launch {
      val probe = repository.probeDnsDomainCapabilities()
      _dnsDomainFeedback.value = probe.summary
    }
  }

  fun updateDnsConfig(
    preset: DnsPreset,
    customPrimaryIpv4: String = "",
    customSecondaryIpv4: String = "",
    customPrimaryIpv6: String = "",
    customSecondaryIpv6: String = "",
  ) {
    viewModelScope.launch {
      val res =
        repository.updateDnsConfig(
          preset = preset,
          customPrimaryIpv4 = customPrimaryIpv4,
          customSecondaryIpv4 = customSecondaryIpv4,
          customPrimaryIpv6 = customPrimaryIpv6,
          customSecondaryIpv6 = customSecondaryIpv6,
          caller = "UI",
        )
      _dnsDomainFeedback.value =
        if (res.ok) "DNS saved: ${res.uiState.dnsSettings.displaySummary()}"
        else res.errorMessage ?: "Invalid DNS configuration"
    }
  }

  fun restoreSystemDns() {
    viewModelScope.launch {
      val res = repository.restoreSystemDns(caller = "UI")
      _dnsDomainFeedback.value =
        if (res.ok) "Restored System Default DNS (no override)."
        else res.errorMessage ?: "Failed to restore system DNS"
    }
  }

  fun runDnsTest(target: DnsTestTarget, hostname: String) {
    viewModelScope.launch {
      val result = repository.runDnsTest(target = target, hostname = hostname)
      _dnsDomainFeedback.value =
        if (result.ok) {
          "${result.targetLabel}: ${result.resolvedAddresses.joinToString(", ").ifBlank { "No addresses" }} (${result.latencyMs}ms)"
        } else {
          result.errorMessage ?: "${result.targetLabel}: test unavailable"
        }
    }
  }

  fun setGlobalDomainBlocking(enabled: Boolean) {
    viewModelScope.launch {
      val res = repository.setGlobalDomainBlocking(enabled = enabled, caller = "UI")
      _dnsDomainFeedback.value =
        if (res.ok) {
          if (enabled) "Global domain rules enabled (${res.uiState.enforcementStatus.state.label})."
          else "Global domain rules disabled."
        } else {
          res.errorMessage ?: "Failed to update global domain blocking"
        }
    }
  }

  fun addDomainRule(
    rawDomain: String,
    matchMode: DomainMatchMode,
    scope: DomainRuleScope,
    clientMac: String?,
  ) {
    viewModelScope.launch {
      val res =
        repository.addDomainRule(
          rawDomain = rawDomain,
          matchMode = matchMode,
          scope = scope,
          clientMac = clientMac,
          enabled = true,
          caller = "UI",
        )
      _dnsDomainFeedback.value =
        if (res.ok) "Rule saved: $rawDomain"
        else res.errorMessage ?: "Failed to add domain rule"
    }
  }

  fun updateDomainRule(
    ruleId: String,
    rawDomain: String?,
    matchMode: DomainMatchMode?,
    enabled: Boolean?,
    scope: DomainRuleScope?,
    clientMac: String?,
  ) {
    viewModelScope.launch {
      val res =
        repository.updateDomainRule(
          ruleId = ruleId,
          rawDomain = rawDomain,
          matchMode = matchMode,
          enabled = enabled,
          scope = scope,
          clientMac = clientMac,
          caller = "UI",
        )
      _dnsDomainFeedback.value =
        if (res.ok) "Rule updated"
        else res.errorMessage ?: "Failed to update domain rule"
    }
  }

  fun deleteDomainRule(ruleId: String) {
    viewModelScope.launch {
      val res = repository.deleteDomainRule(ruleId = ruleId, caller = "UI")
      _dnsDomainFeedback.value =
        if (res.ok) "Rule removed"
        else res.errorMessage ?: "Failed to remove rule"
    }
  }

  fun exportDomainRulesJson(): String = repository.exportDomainRulesJson()

  fun importDomainRulesJson(rawJson: String) {
    viewModelScope.launch {
      val res = repository.importDomainRulesJson(rawJson = rawJson, caller = "UI")
      _dnsDomainFeedback.value =
        if (res.ok) "Imported domain rules (gen #${res.uiState.ruleGenerationId})"
        else res.errorMessage ?: "Failed to import JSON rules"
    }
  }

  fun startDomainEnforcement(mode: DomainEnforcementMode, optInConfirmed: Boolean) {
    viewModelScope.launch {
      val res =
        repository.startDomainEnforcement(
          mode = mode,
          optInConfirmed = optInConfirmed,
          caller = "UI",
        )
      _dnsDomainFeedback.value =
        if (res.ok) res.uiState.enforcementStatus.summary
        else res.errorMessage ?: res.uiState.enforcementStatus.summary
    }
  }

  fun stopDomainEnforcement() {
    viewModelScope.launch {
      val res = repository.stopDomainEnforcement(caller = "UI")
      _dnsDomainFeedback.value =
        if (res.ok) "Domain enforcement stopped safely."
        else res.errorMessage ?: "Failed to stop enforcement"
    }
  }

  fun setDomainEventLoggingOptIn(optIn: Boolean) {
    viewModelScope.launch {
      val res = repository.setDomainEventLoggingOptIn(optIn = optIn)
      _dnsDomainFeedback.value =
        if (res.ok) {
          if (optIn) "Opt-in redacted event logging enabled."
          else "Opt-in event logging disabled."
        } else {
          res.errorMessage
        }
    }
  }

  fun clearDomainEvents() {
    viewModelScope.launch {
      repository.clearDomainEvents()
      _dnsDomainFeedback.value = "Domain event log cleared."
    }
  }

  fun exportDomainEventsJson(): String = repository.exportDomainEventsJson(limit = 200)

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
