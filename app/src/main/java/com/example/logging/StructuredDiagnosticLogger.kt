package com.example.logging

import com.example.BuildConfig
import com.example.model.ApiInventoryRow
import com.example.model.CapabilityName
import com.example.model.CapabilityProbeEntry
import com.example.model.CapabilityStatus
import com.example.model.DeviceEnvironment
import com.example.model.HotspotRuntimeState
import com.example.model.LastPolicyVerificationSummary
import com.example.model.NativePauseInvestigationState
import com.example.model.ObservedAccess
import com.example.model.RestServerUiState
import com.example.model.ShizukuDiagnostics
import com.example.model.StructuredLogEntry
import com.example.model.TestClient
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

class StructuredDiagnosticLogger(private val maxEntries: Int = 350) {

  private val _entries = MutableStateFlow<List<StructuredLogEntry>>(emptyList())
  val entries: StateFlow<List<StructuredLogEntry>> = _entries.asStateFlow()

  private val timeFormat = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)

  fun logEnv(env: DeviceEnvironment) {
    val line =
      "ENV device=${sanitizeField("${env.manufacturer}_${env.model}")} " +
        "androidApi=${env.androidApi} oneUi=${sanitizeField(env.oneUiVersion)} " +
        "shizukuUid=${env.executionUid} execPkg=${sanitizeField(env.executionPackage)}"
    append("ENV", line)
  }

  fun logShizukuDiagnostics(diag: ShizukuDiagnostics) {
    val line =
      "SHIZUKU provider=${diag.providerRegistered} binderAlive=${diag.binderAlive} " +
        "version=${diag.shizukuVersion ?: -1} serverUid=${diag.shizukuServerUid ?: -1} " +
        "permGranted=${diag.permissionGranted} userService=${diag.userServiceState.name} " +
        "serviceUid=${diag.userServiceUid ?: -1} rawPkg=${sanitizeField(diag.rawContextPackage)} " +
        "attrPkg=${sanitizeField(diag.attributionPackage)} attrUid=${diag.attributionUid ?: -1}"
    append("SHIZUKU", line)
  }

  fun logSoftAp(
    state: HotspotRuntimeState,
    clientCount: Int,
    observedAtMs: Long,
    connectedMacs: List<String> = emptyList(),
  ) {
    val macToken = if (connectedMacs.isEmpty()) "none" else connectedMacs.joinToString(",")
    val line =
      "SOFTAP state=${state.name} clients=$clientCount macs=$macToken observedAt=${formatTs(observedAtMs)}"
    append("SOFTAP", line)
  }

  fun logCapability(
    name: CapabilityName,
    status: CapabilityStatus,
    exception: String?,
  ) {
    val cleanErr = redactCredentials(exception ?: "none").replace('\n', ' ')
    val line =
      "CAPABILITY name=${name.wireName} status=${status.wireName} exception=$cleanErr"
    append("CAPABILITY", line)
  }

  fun logPolicyRequest(
    action: String,
    targetMac: String,
    previousConfigHash: String,
  ) {
    val line =
      "POLICY_REQUEST action=${sanitizeField(action)} " +
        "targetMac=${sanitizeField(targetMac)} previousConfigHash=${sanitizeField(previousConfigHash)}"
    append("POLICY_REQUEST", line)
  }

  fun logPolicyApiResult(
    action: String,
    success: Boolean,
    error: String?,
  ) {
    val outcome = if (success) "SUCCESS" else "FAILURE"
    val cleanErr = redactCredentials(error ?: "none").replace('\n', ' ')
    val line =
      "POLICY_API_RESULT action=${sanitizeField(action)} outcome=$outcome error=$cleanErr"
    append("POLICY_API_RESULT", line)
  }

  fun logPolicyObservation(
    action: String,
    targetMac: String,
    stillAssociated: Boolean,
    reconnectAllowed: Boolean?,
  ) {
    val reconnectToken = reconnectAllowed?.toString() ?: "unobserved"
    val line =
      "POLICY_OBSERVATION action=${sanitizeField(action)} " +
        "targetMac=${sanitizeField(targetMac)} " +
        "stillAssociated=$stillAssociated reconnectAllowed=$reconnectToken"
    append("POLICY_OBSERVATION", line)
  }

  fun logPolicyFinal(action: String, state: ObservedAccess) {
    val line =
      "POLICY_FINAL action=${sanitizeField(action)} state=${state.wireName}"
    append("POLICY_FINAL", line)
  }

  fun logInfo(category: String, message: String) {
    append(category, redactCredentials(message))
  }

  fun clear() {
    _entries.value = emptyList()
  }

  fun buildExportReport(
    env: DeviceEnvironment,
    shizukuDiag: ShizukuDiagnostics,
    capabilities: List<CapabilityProbeEntry>,
    inventory: List<ApiInventoryRow>,
    recommendation: String,
    lastPolicySummary: LastPolicyVerificationSummary? = null,
    pauseInvestigation: NativePauseInvestigationState? = null,
    globalQuota: com.example.model.GlobalQuotaState? = null,
    lastNativeLimitProbeDetail: String? = null,
    restServer: RestServerUiState? = null,
    clients: List<TestClient> = emptyList(),
  ): String = buildString {
    appendLine("=== Galaxy Hotspot Manager POC v${BuildConfig.VERSION_NAME} — Focused Diagnostic Export ===")
    appendLine("Device: ${env.manufacturer} ${env.model}")
    appendLine("Android API: ${env.androidApi} (Android ${env.androidRelease})")
    appendLine("Build: ${env.buildDisplay} / ${env.buildIncremental}")
    appendLine("One UI: ${env.oneUiVersion}")
    appendLine("App UID: ${env.appUid} | Shizuku Server UID: ${shizukuDiag.shizukuServerUid ?: "-"}")
    appendLine("UserService UID: ${shizukuDiag.userServiceUid ?: env.executionUid} (pid=${shizukuDiag.userServicePid ?: env.executionPid})")
    appendLine("Package Attribution: raw=${shizukuDiag.rawContextPackage} -> resolved=${env.executionPackage} / attr=${shizukuDiag.attributionPackage}:${shizukuDiag.attributionUid ?: "-"}")
    appendLine("SELinux Context: ${env.selinuxContext}")
    appendLine()
    appendLine("--- Shizuku 4-Layer Diagnostics ---")
    appendLine("1. Provider Registered (${shizukuDiag.providerAuthority}): ${shizukuDiag.providerRegistered}")
    appendLine("2. Binder Alive (pingBinder): ${shizukuDiag.binderAlive} | Version: ${shizukuDiag.shizukuVersion ?: "-"} | Server UID: ${shizukuDiag.shizukuServerUid ?: "-"}")
    appendLine("3. Shizuku Permission Granted: ${shizukuDiag.permissionGranted}")
    appendLine("4. UserService State: ${shizukuDiag.userServiceState.name} | Execution Path: ${shizukuDiag.executionPath}")
    shizukuDiag.userServiceError?.let { appendLine("   UserService Error: ${redactCredentials(it)}") }
    appendLine("Phase Gate: $recommendation")

    restServer?.let { srv ->
      appendLine()
      appendLine("--- Embedded HTTP REST Server v1 ---")
      appendLine("Status: ${srv.status.name} | FGS Active: ${srv.foregroundServiceActive} | Mode: ${srv.bindMode.name} | IPv6 Disabled: ${srv.ipv6Disabled}")
      appendLine("Bound: ${srv.boundInterface ?: "-"} (${srv.boundIp ?: "-"}:${srv.boundPort ?: srv.port}) | Primary URL: ${srv.reachableUrl ?: "disabled"} | Restart Required: ${srv.restartRequired}")
      appendLine("Access URLs: localhost=${srv.localhostAccessUrl ?: "-"} hotspot=${srv.hotspotAccessUrl ?: "-"} tailscale=${srv.tailscaleAccessUrl ?: "-"}")
      appendLine("Active Listeners: ${srv.activeListeners.joinToString("; ").ifBlank { "none" }}")
      appendLine("Hotspot Downstream: ${srv.hotspotInterfaceName ?: "-"} (${srv.hotspotInterfaceIp ?: "none"})")
      appendLine("Tailscale: iface=${srv.tailscaleInterfaceName ?: "-"} ip=${srv.tailscaleIp ?: "none"} userspaceSuspected=${srv.tailscaleActiveWithoutKernelIp} (${srv.tailscaleStatusNote})")
      appendLine("Token Metadata: preview=${srv.tokenMetadata.maskedPreview} sha256Prefix=${srv.tokenMetadata.sha256Prefix} keystoreBacked=${srv.tokenMetadata.keystoreBacked} revoked=${srv.tokenMetadata.revoked}")
      appendLine("Counters: totalReq=${srv.totalRequests} authFailures=${srv.authFailures} rateLimited=${srv.rateLimitedCount}")
      srv.lastError?.let { appendLine("Last Server Error: ${redactCredentials(it)}") }
    }

    if (clients.isNotEmpty()) {
      appendLine()
      appendLine("--- Connected Clients & 6-Stage Enforcement Matrix (${clients.size}) ---")
      clients.forEach { c ->
        val pol = c.policyRecord
        val lat = c.latencyMetrics
        appendLine(
          "* ${c.associationMac} (${c.label}) ip=${c.ipAddress ?: "-"} wifi=${c.isCurrentlyAssociated} " +
            "desired=${c.desiredSharing.name}(v${pol?.policyVersion ?: 1}) " +
            "saved=${c.policySavedStatus.name} api=${c.nativeApiCallStatus.wireName} " +
            "nativeObserved=${c.pauseState.wireName} connectivity=${c.connectivityStatus.wireName} " +
            "verdict=${c.enforcementVerdict.wireName}"
        )
        appendLine(
          "  usage=${pol?.trackedUsageBytes ?: c.totalBytes ?: -1}B rawTotal=${c.totalBytes ?: -1}B " +
            "resets=${pol?.counterResetCount ?: 0} policyQuotaMb=${pol?.policyQuotaMb ?: "-"} " +
            "bonusMb=${pol?.bonusCreditMb ?: 0} effectiveQuotaMb=${pol?.dataQuotaMb ?: "-"}"
        )
        appendLine(
          "  latencyMs: quotaToApi=${lat.quotaToApiDelayMs ?: "-"} apiCall=${lat.apiCallLatencyMs ?: "-"} " +
            "nativePause=${lat.nativePauseDelayMs ?: "-"} trafficStall=${lat.apiToTrafficStallMs ?: "-"}"
        )
      }
    }

    lastPolicySummary?.let { summary ->
      appendLine()
      appendLine("--- Last Verification (${summary.action} · ${summary.targetMac}) ---")
      appendLine("Policy Saved: ${summary.policySaved.label} | Policy Applied: ${summary.policyApplied.label} | Continuity: ${summary.enforcementStatus.wireName} | OpStatus: ${summary.operationStatus.wireName} | Verdict: ${summary.enforcementVerdict.wireName}")
      appendLine("Other Clients Intact: ${summary.unrelatedClientsIntact} | Hotspot Continued Running: ${summary.hotspotContinuedRunning} | LatencyMs: ${summary.latencyMs ?: "-"}")
      appendLine("Detail: ${redactCredentials(summary.detail)}")
    }
    lastNativeLimitProbeDetail?.let { detail ->
      appendLine()
      appendLine("--- Scope B Per-Client Limit Probe ---")
      appendLine(redactCredentials(detail))
    }
    globalQuota?.let { gq ->
      appendLine()
      appendLine("--- Scope C Global Entire-Hotspot Daily Quota ---")
      appendLine("Readable: ${gq.readable} | DailyLimitRaw: ${gq.dailyDataLimitRaw ?: "unread"} | TodaysUsageRaw: ${gq.todaysTotalUsageRaw ?: "unread"} | OriginalBackup: ${gq.originalBackupLimitRaw ?: "none"}")
      appendLine("Setter: ${gq.setMethodSignature} (present=${gq.setMethodPresent})")
      if (gq.detailsSummary.isNotBlank()) appendLine("Summary: ${redactCredentials(gq.detailsSummary)}")
      gq.lastProbeDetail?.let { appendLine("Last Probe: ${redactCredentials(it)}") }
      gq.error?.let { appendLine("Error: ${redactCredentials(it)}") }
    }
    pauseInvestigation?.let { pause ->
      appendLine()
      appendLine("--- Scope A: Samsung Native Pause Sharing ---")
      appendLine("Verdict: ${pause.verdict.name} (${pause.verdict.label}) | Callable=${pause.canInvokePauseResume}")
      appendLine("Preferred Method: ${pause.preferredMethodLabel}")
      appendLine("Traffic Callback: ${pause.trafficCallbackStatus}")
      pause.lastInvokeDetail?.let { appendLine("Last Pause/Resume Invoke: ${redactCredentials(it)}") }
    }
    appendLine()
    appendLine("--- Capability Matrix ---")
    capabilities.forEach { cap ->
      appendLine(
        "${cap.name.wireName}: ${cap.status.wireName} (uid=${cap.executionUid}, api=${cap.apiSurface}) :: ${redactCredentials(cap.detail)}"
      )
      cap.exceptionSummary?.let { appendLine("  exception: ${redactCredentials(it)}") }
    }
    if (inventory.isNotEmpty()) {
      appendLine()
      appendLine("--- API Inventory Summary (${inventory.size} entries) ---")
      inventory.take(25).forEach { row ->
        appendLine(
          "[uid=${row.executionUid}] ${row.apiName} -> ${row.outcome} (${redactCredentials(row.permissionOrException)})"
        )
      }
    }
    appendLine()
    appendLine("--- Structured Event Log (${_entries.value.size}) ---")
    _entries.value.forEach { entry ->
      appendLine("${formatTs(entry.timestampMs)} ${redactCredentials(entry.line)}")
    }
  }

  private fun append(category: String, line: String) {
    val now = System.currentTimeMillis()
    val updated = (_entries.value + StructuredLogEntry(now, category, line)).takeLast(maxEntries)
    _entries.value = updated
  }

  private fun formatTs(ms: Long): String = synchronized(timeFormat) { timeFormat.format(Date(ms)) }

  companion object {
    private val secretPatterns =
      listOf(
        Regex("(?i)(passphrase|preSharedKey|master_password|password|psk|bearer_token|api_token)\\s*[=:]\\s*[^,\\s}\\]]+"),
        Regex("(?i)\"(passphrase|preSharedKey|master_password|password|psk|token|bearer_token)\"\\s*:\\s*\"[^\"]*\""),
        Regex("(?i)Authorization\\s*:\\s*Bearer\\s+[A-Za-z0-9_.-]+"),
        Regex("(?i)Bearer\\s+ghm_[A-Za-z0-9_-]+"),
        Regex("ghm_[A-Za-z0-9_-]{8,}"),
      )

    fun redactCredentials(raw: String): String {
      var out = raw
      for (pattern in secretPatterns) {
        out =
          out.replace(pattern) { match ->
            val v = match.value
            when {
              v.startsWith("Authorization", ignoreCase = true) -> "Authorization: Bearer [REDACTED]"
              v.startsWith("Bearer ", ignoreCase = true) -> "Bearer [REDACTED]"
              v.startsWith("ghm_") -> "ghm_[REDACTED]"
              v.contains(':') -> "${v.substringBefore(':')}: \"[REDACTED]\""
              else -> "${v.substringBefore('=')}=[REDACTED]"
            }
          }
      }
      return out
    }

    fun sanitizeField(raw: String): String =
      raw.trim().replace(Regex("\\s+"), "_")
  }
}
