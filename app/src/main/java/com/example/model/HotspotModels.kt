package com.example.model

import com.example.device.HostDeviceDiagnostics
import com.example.dns.DnsDomainUiState
import com.example.schedule.ClientScheduleSummary
import com.example.schedule.SchedulePrecisionMode
import com.example.schedule.ScheduleTransition
import com.example.schedule.ScheduleWindow

enum class HotspotRuntimeState(val label: String) {
  RUNNING("Running"),
  STOPPED("Stopped"),
  UNKNOWN("Unknown"),
}

enum class UpstreamMode(val label: String) {
  CELLULAR("Cellular"),
  WIFI_SHARING("Wi-Fi Sharing"),
  UNKNOWN("Unknown"),
}

enum class ShizukuStatus(val label: String) {
  NOT_INSTALLED("Not Installed"),
  STOPPED_OR_UNAVAILABLE("Stopped / Unavailable"),
  PERMISSION_REQUIRED("Permission Required"),
  AUTHORIZED_BINDING("Binding UserService..."),
  AUTHORIZED_CONNECTED("Authorized & Bound"),
  ERROR("Error"),
}

enum class CapabilityName(val wireName: String, val displayName: String) {
  CLIENT_DISCOVERY("CLIENT_DISCOVERY", "Client Discovery"),
  READ_SOFTAP_CONFIG("READ_SOFTAP_CONFIG", "Read SoftAP Config"),
  WRITE_CLIENT_POLICY("WRITE_CLIENT_POLICY", "Write Client Policy"),
  FORCE_DISCONNECT("FORCE_DISCONNECT", "Force Disconnect"),
  BLOCKED_ATTEMPT_CALLBACK("BLOCKED_ATTEMPT_CALLBACK", "Blocked Attempt Callback"),
}

enum class CapabilityStatus(val wireName: String, val displayName: String) {
  SUPPORTED_AND_AUTHORIZED("SUPPORTED_AND_AUTHORIZED", "Supported & Authorized"),
  SUPPORTED_BUT_PERMISSION_DENIED("SUPPORTED_BUT_PERMISSION_DENIED", "Permission Denied"),
  UNSUPPORTED("UNSUPPORTED", "Unsupported"),
  UNKNOWN("UNKNOWN", "Unknown"),
}

data class CapabilityProbeEntry(
  val name: CapabilityName,
  val status: CapabilityStatus,
  val executionUid: Int,
  val apiSurface: String,
  val detail: String,
  val exceptionSummary: String? = null,
  val stackTrace: String? = null,
)

data class ApiInventoryRow(
  val apiName: String,
  val executionUid: Int,
  val outcome: String,
  val permissionOrException: String,
  val notes: String,
  val stackTrace: String? = null,
)

enum class DesiredAccess(val label: String) {
  NONE("Default"),
  ALLOW("Allow"),
  BLOCK("Block"),
}

enum class PolicyStageStatus(val label: String) {
  NONE("None"),
  PENDING("Pending"),
  VERIFIED("Verified"),
  FAILED("Failed"),
}

enum class ObservedAccess(val wireName: String, val label: String) {
  ALLOWED("ALLOWED", "Allowed"),
  BLOCKED_VERIFIED("VERIFIED_BLOCKED", "Blocked (verified)"),
  PENDING_VERIFICATION("PENDING_VERIFICATION", "Pending verification"),
  CALL_SUCCEEDED_ENFORCEMENT_UNVERIFIED(
    "CALL_SUCCEEDED_ENFORCEMENT_UNVERIFIED",
    "Command Sent · Pending Telemetry",
  ),
  NOT_ENFORCED("NOT_ENFORCED", "Not enforced"),
  UNKNOWN("UNKNOWN", "Unknown"),
}

enum class PauseCapabilityVerdict(val label: String) {
  UNKNOWN("Not Inspected"),
  DISCOVERED_AND_AUTHORIZED("Usable API Found"),
  DISCOVERED_BUT_PERMISSION_DENIED("Permission Denied (UID 2000)"),
  NO_USABLE_API_FOUND("No Callable API Found"),
}

enum class OperationStatus(val wireName: String, val label: String) {
  NOT_REQUESTED("NOT_REQUESTED", "Not Requested"),
  REQUESTED("REQUESTED", "Requested"),
  APPLIED("APPLIED", "Applied"),
  VERIFIED("VERIFIED", "Verified"),
  FAILED("FAILED", "Failed"),
  UNSUPPORTED("UNSUPPORTED", "Unsupported"),
  UNKNOWN("UNKNOWN", "Unknown"),
}

/**
 * Stage 1: Authoritative desired internet-sharing state for Samsung native Pause Sharing.
 * Strictly orthogonal to Wi-Fi association (`isCurrentlyAssociated`).
 */
enum class SharingAuthState(val label: String) {
  ACTIVE("Sharing Active"),
  PAUSED("Sharing Paused"),
}

/**
 * Stage 3: Result of invoking the underlying Samsung native API via Shizuku.
 */
enum class NativeApiCallStatus(val wireName: String, val label: String) {
  NOT_REQUESTED("NOT_REQUESTED", "Not Called"),
  CALL_SUCCEEDED("CALL_SUCCEEDED", "API Call OK"),
  CALL_FAILED("CALL_FAILED", "API Call Failed"),
  PERMISSION_DENIED("PERMISSION_DENIED", "Permission Denied"),
  UNAVAILABLE("UNAVAILABLE", "API Unavailable"),
}

/**
 * Stage 5: Honest client connectivity & per-client traffic observation.
 * Passive traffic stalls are never treated as proof of kernel/network enforcement by themselves.
 */
enum class ConnectivityVerificationStatus(val wireName: String, val label: String) {
  UNKNOWN("UNKNOWN", "Unobserved"),
  WIFI_ASSOCIATED_TRAFFIC_FLOWING("WIFI_ASSOCIATED_TRAFFIC_FLOWING", "Wi-Fi Connected · Traffic Active"),
  WIFI_ASSOCIATED_TRAFFIC_IDLE("WIFI_ASSOCIATED_TRAFFIC_IDLE", "Wi-Fi Connected · Idle / Stalled"),
  WIFI_ASSOCIATED_COUNTER_UNAVAILABLE("WIFI_ASSOCIATED_COUNTER_UNAVAILABLE", "Wi-Fi Connected · Counter N/A"),
  WIFI_DISCONNECTED("WIFI_DISCONNECTED", "Wi-Fi Disconnected"),
}

/**
 * Stage 6: Honest combined enforcement status separating call return from verified effect.
 */
enum class EnforcementVerdict(val wireName: String, val label: String) {
  NOT_REQUESTED("NOT_REQUESTED", "No Action Requested"),
  VERIFIED_PAUSED("VERIFIED_PAUSED", "Verified Paused"),
  VERIFIED_ACTIVE("VERIFIED_ACTIVE", "Verified Active"),
  APPLIED_UNVERIFIED("APPLIED_UNVERIFIED", "Applying"),
  NOT_ENFORCED("NOT_ENFORCED", "Not Enforced"),
  FAILED("FAILED", "Failed"),
  UNSUPPORTED("UNSUPPORTED", "Unsupported"),
}

enum class AssociationState(val wireName: String, val label: String) {
  ONLINE("ONLINE", "Online"),
  OFFLINE("OFFLINE", "Offline"),
  UNKNOWN("UNKNOWN", "Unknown"),
}

enum class NativeEnforcementState(val wireName: String, val label: String) {
  CONFIRMED_PAUSED("CONFIRMED_PAUSED", "Confirmed Paused"),
  CONFIRMED_ACTIVE("CONFIRMED_ACTIVE", "Confirmed Active"),
  UNVERIFIED("UNVERIFIED", "Unverified"),
  CALL_FAILED("CALL_FAILED", "Call Failed"),
  UNSUPPORTED("UNSUPPORTED", "Unsupported"),
}

enum class ClientOperationalStatus(val wireName: String, val label: String) {
  ACTIVE("ACTIVE", "Active"),
  PAUSE_REQUESTED("PAUSE_REQUESTED", "Pause Requested"),
  PAUSE_APPLIED_VERIFIED("PAUSE_APPLIED_VERIFIED", "Paused"),
  RESUME_REQUESTED("RESUME_REQUESTED", "Resume Requested"),
  RESUME_APPLIED_VERIFIED("RESUME_APPLIED_VERIFIED", "Active"),
  PAUSED("PAUSED", "Paused"),
  APPLYING_PAUSE("APPLYING_PAUSE", "Pause Requested"),
  APPLYING_RESUME("APPLYING_RESUME", "Resume Requested"),
  UNKNOWN("UNKNOWN", "Unknown"),
  FAILED("FAILED", "Unable to verify");

  val isPausedDisplay: Boolean
    get() = this == PAUSED || this == PAUSE_APPLIED_VERIFIED

  val isActiveDisplay: Boolean
    get() = this == ACTIVE || this == RESUME_APPLIED_VERIFIED

  val isInFlightRequest: Boolean
    get() =
      this == PAUSE_REQUESTED ||
        this == RESUME_REQUESTED ||
        this == APPLYING_PAUSE ||
        this == APPLYING_RESUME
}

data class PauseLatencyMetrics(
  val quotaExhaustedAtMs: Long? = null,
  val pauseApiInvokedAtMs: Long? = null,
  val pauseApiReturnedAtMs: Long? = null,
  val nativePausedObservedAtMs: Long? = null,
  val trafficStallObservedAtMs: Long? = null,
  val note: String = "",
) {
  val apiCallLatencyMs: Long?
    get() = if (pauseApiInvokedAtMs != null && pauseApiReturnedAtMs != null) {
      (pauseApiReturnedAtMs - pauseApiInvokedAtMs).coerceAtLeast(0L)
    } else null

  val nativePauseDelayMs: Long?
    get() = if (pauseApiInvokedAtMs != null && nativePausedObservedAtMs != null) {
      (nativePausedObservedAtMs - pauseApiInvokedAtMs).coerceAtLeast(0L)
    } else null

  val quotaToApiDelayMs: Long?
    get() = if (quotaExhaustedAtMs != null && pauseApiInvokedAtMs != null) {
      (pauseApiInvokedAtMs - quotaExhaustedAtMs).coerceAtLeast(0L)
    } else null

  val apiToTrafficStallMs: Long?
    get() = if (pauseApiReturnedAtMs != null && trafficStallObservedAtMs != null) {
      (trafficStallObservedAtMs - pauseApiReturnedAtMs).coerceAtLeast(0L)
    } else null
}

enum class ClientPolicyMode(val label: String) {
  DEFAULT("Default"),
  ALLOW("Allowed"),
  PAUSED("Paused"),
  BLOCKED("Blocked"),
}

enum class PauseReason(val wireName: String, val label: String) {
  MANUAL_PAUSE("MANUAL_PAUSE", "Manual Pause"),
  SCHEDULE("SCHEDULE", "Scheduled Pause"),
  DATA_QUOTA_EXHAUSTED("DATA_QUOTA_EXHAUSTED", "Quota Exhausted"),
  TIME_LIMIT_EXPIRED("TIME_LIMIT_EXPIRED", "Time Expired"),
  ADMIN_HOLD("ADMIN_HOLD", "Admin Hold"),
}

enum class LimitEnforcementMode(
  val wireName: String,
  val label: String,
  val description: String,
) {
  AUTO(
    "AUTO",
    "Auto (Recommended)",
    "Uses verified Samsung native per-client limits on cellular hotspot when supported; otherwise monitors in-app and enforces via Samsung native Pause Sharing.",
  ),
  SAMSUNG_NATIVE(
    "SAMSUNG_NATIVE",
    "Samsung Native",
    "Invokes SemWifiManager per-client mobile-data/time limit APIs when supported; falls back safely to Pause Sharing or reports unverified state if unavailable.",
  ),
  APP_MANAGED(
    "APP_MANAGED",
    "App-Managed (Pause Sharing)",
    "Tracks per-client usage and timers in-app and enforces via Samsung native Pause Sharing (setWifiApClientDataPaused).",
  ),
}

enum class EffectiveEnforcementPath(val wireName: String, val label: String) {
  SAMSUNG_NATIVE_LIMIT("SAMSUNG_NATIVE_LIMIT", "Samsung Native Limit"),
  APP_MANAGED_PAUSE_SHARING("APP_MANAGED_PAUSE_SHARING", "App-Managed (Pause Sharing)"),
  UNVERIFIED_TELEMETRY("UNVERIFIED_TELEMETRY", "Counters Unavailable / Unverified"),
}

data class LimitEnforcementResolution(
  val configuredMode: LimitEnforcementMode = LimitEnforcementMode.AUTO,
  val effectiveDataMode: EffectiveEnforcementPath = EffectiveEnforcementPath.APP_MANAGED_PAUSE_SHARING,
  val effectiveTimeMode: EffectiveEnforcementPath = EffectiveEnforcementPath.APP_MANAGED_PAUSE_SHARING,
  val modeSelectionReason: String =
    "Auto mode selected App-Managed Pause Sharing pending on-device verification of Samsung native limit units.",
  val nativeDataLimitSupported: Boolean = false,
  val nativeTimeLimitSupported: Boolean = false,
  val nativeDataLimitVerified: Boolean = false,
  val nativeTimeLimitVerified: Boolean = false,
)

data class EffectiveAccessDecision(
  val desiredSharing: SharingAuthState,
  val isPaused: Boolean,
  val pauseReasons: Set<PauseReason>,
  val primaryReason: PauseReason?,
)

fun resolveEffectiveAccessDecision(
  record: ClientPolicyRecord,
  explicitPauseReasons: Set<PauseReason>? = null,
): EffectiveAccessDecision {
  val reasons = explicitPauseReasons ?: record.effectivePauseReasons
  val paused = reasons.isNotEmpty()
  val primary =
    when {
      PauseReason.MANUAL_PAUSE in reasons -> PauseReason.MANUAL_PAUSE
      PauseReason.ADMIN_HOLD in reasons -> PauseReason.ADMIN_HOLD
      PauseReason.SCHEDULE in reasons -> PauseReason.SCHEDULE
      PauseReason.DATA_QUOTA_EXHAUSTED in reasons -> PauseReason.DATA_QUOTA_EXHAUSTED
      PauseReason.TIME_LIMIT_EXPIRED in reasons -> PauseReason.TIME_LIMIT_EXPIRED
      else -> null
    }
  return EffectiveAccessDecision(
    desiredSharing = if (paused) SharingAuthState.PAUSED else SharingAuthState.ACTIVE,
    isPaused = paused,
    pauseReasons = reasons,
    primaryReason = primary,
  )
}

/**
 * Durable per-client policy + additive credit record + monotonic counter-reset safe usage tracking.
 *
 * Semantics of Policy Limits vs Credits:
 * - `policyQuotaMb` & `policyTimeMinutes` represent the baseline absolute policy from `PUT /policy` or UI Policy dialog.
 * - `0` or `null` represents UNLIMITED base quota/time. While base quota/time is unlimited, effective access
 *   remains unlimited even if additive `bonusCreditMb`/`bonusCreditMinutes` remain recorded from an earlier finite policy.
 * - `bonusCreditMb` & `bonusCreditMinutes` stack additively when finite base caps are configured.
 * - `pauseReasons` stores independent restriction flags (`MANUAL_PAUSE`, `DATA_QUOTA_EXHAUSTED`,
 *   `TIME_LIMIT_EXPIRED`, `ADMIN_HOLD`) so credits/resets never clear manual pause and Resume never bypasses active limits.
 */
data class ClientPolicyRecord(
  val mac: String,
  val label: String = "",
  val detectedName: String? = null,
  val desiredSharing: SharingAuthState = SharingAuthState.ACTIVE,
  val policyVersion: Long = 1L,
  val desiredReason: String = "default",
  val policyMode: ClientPolicyMode = ClientPolicyMode.DEFAULT,
  val policyTimeMinutes: Int? = null,
  val policyQuotaMb: Long? = null,
  val bonusCreditMinutes: Int = 0,
  val bonusCreditMb: Long = 0L,
  val expiresAtMs: Long? = null,
  val quotaStartBytes: Long? = null,
  val lastKnownTotalBytes: Long? = null,
  val accumulatedBytesBeforeReset: Long = 0L,
  val lastRawCounterBytes: Long? = null,
  val counterResetCount: Int = 0,
  val isExpired: Boolean = false,
  val expiredReason: String? = null,
  val creditRenewalCount: Int = 0,
  val updatedAtMs: Long = 0L,
  val pauseReasons: Set<PauseReason> = emptySet(),
  val lastCounterSource: String? = null,
  val discontinuityCount: Int = 0,
  val offlineResumePending: Boolean = false,
  val lastResumeAttemptMs: Long? = null,
  val activeScheduleIds: List<String> = emptyList(),
  val pendingNativeAction: String? = null,
  val pendingActionVersion: Long = 0L,
  val pendingActionOpId: String? = null,
  val pendingActionAttempts: Int = 0,
  val pendingActionNextRetryAtMs: Long? = null,
  val pendingActionHalted: Boolean = false,
  val pendingActionReason: String? = null,
  val pendingActionDeliveryState: String? = null,
  val lastReleaseOutcome: String? = null,
  val lastReleaseOutcomeAtMs: Long? = null,
  val lastReleaseOpId: String? = null,
  val lastReleasePolicyVersion: Long? = null,
) {
  val effectivePauseReasons: Set<PauseReason>
    get() {
      if (pauseReasons.isNotEmpty()) return pauseReasons
      if (!isExpired && desiredSharing != SharingAuthState.PAUSED) return emptySet()
      val derived = linkedSetOf<PauseReason>()
      if (isExpired) {
        val reasonText = expiredReason.orEmpty()
        val isTime = desiredReason == "time_expired" || reasonText.contains("Time", ignoreCase = true)
        val isData =
          desiredReason == "quota_exhausted" ||
            reasonText.contains("Data", ignoreCase = true) ||
            reasonText.contains("Quota", ignoreCase = true)
        if (isData) derived.add(PauseReason.DATA_QUOTA_EXHAUSTED)
        if (isTime) derived.add(PauseReason.TIME_LIMIT_EXPIRED)
        if (!isData && !isTime) derived.add(PauseReason.DATA_QUOTA_EXHAUSTED)
      }
      if (desiredSharing == SharingAuthState.PAUSED) {
        when {
          desiredReason == "admin_hold" -> derived.add(PauseReason.ADMIN_HOLD)
          desiredReason.contains("schedule", ignoreCase = true) -> derived.add(PauseReason.SCHEDULE)
          !isExpired || desiredReason.contains("manual", ignoreCase = true) || desiredReason.contains("rest_pause", ignoreCase = true) ->
            derived.add(PauseReason.MANUAL_PAUSE)
        }
      }
      return derived
    }

  val timeLimitMinutes: Int?
    get() =
      if (policyTimeMinutes == null || policyTimeMinutes <= 0) null
      else policyTimeMinutes + bonusCreditMinutes.coerceAtLeast(0)

  val dataQuotaMb: Long?
    get() =
      if (policyQuotaMb == null || policyQuotaMb <= 0L) null
      else policyQuotaMb + bonusCreditMb.coerceAtLeast(0L)

  val quotaBytes: Long?
    get() = dataQuotaMb?.takeIf { it > 0L }?.times(1024L * 1024L)

  val trackedUsageBytes: Long?
    get() {
      val rawNow = lastKnownTotalBytes
      if (rawNow == null && accumulatedBytesBeforeReset <= 0L) return null
      val currentSegment =
        if (rawNow != null) (rawNow - (quotaStartBytes ?: 0L)).coerceAtLeast(0L)
        else 0L
      return (accumulatedBytesBeforeReset + currentSegment).coerceAtLeast(0L)
    }

  val remainingQuotaBytes: Long?
    get() {
      val cap = quotaBytes ?: return null
      val used = trackedUsageBytes ?: 0L
      return (cap - used).coerceAtLeast(0L)
    }
}

enum class PauseObservedState(val wireName: String, val label: String) {
  UNKNOWN("UNKNOWN", "Unknown"),
  SHARING_ACTIVE("SHARING_ACTIVE", "Active"),
  PAUSED_VERIFIED("PAUSED_VERIFIED", "Paused"),
  CALL_SUCCEEDED_PAUSE_UNVERIFIED("CALL_SUCCEEDED_PAUSE_UNVERIFIED", "Unconfirmed"),
  UNVERIFIED_DISCONNECTED("UNVERIFIED_DISCONNECTED", "Offline · Unconfirmed"),
  NATIVE_NOT_PAUSED("NATIVE_NOT_PAUSED", "Platform Active"),
  PERMISSION_DENIED("PERMISSION_DENIED", "Permission Denied"),
  FAILED("FAILED", "Failed"),
}

data class TestClient(
  val associationMac: String,
  val label: String,
  val discoverySource: String,
  val apInstance: String? = null,
  val isCurrentlyAssociated: Boolean,
  val associationState: AssociationState = if (isCurrentlyAssociated) AssociationState.ONLINE else AssociationState.OFFLINE,
  val desiredSharing: SharingAuthState = SharingAuthState.ACTIVE,
  val nativeEnforcementState: NativeEnforcementState = NativeEnforcementState.UNVERIFIED,
  val nativeVerificationTimestampMs: Long? = null,
  val nativeVerificationProvenance: String? = null,
  val desiredAccess: DesiredAccess = DesiredAccess.NONE,
  val observedAccess: ObservedAccess = ObservedAccess.UNKNOWN,
  val policySavedStatus: PolicyStageStatus = PolicyStageStatus.NONE,
  val policyAppliedStatus: PolicyStageStatus = PolicyStageStatus.NONE,
  val policyOperationStatus: OperationStatus = OperationStatus.NOT_REQUESTED,
  val pauseState: PauseObservedState = PauseObservedState.UNKNOWN,
  val pauseOperationStatus: OperationStatus = OperationStatus.NOT_REQUESTED,
  val nativeApiCallStatus: NativeApiCallStatus = NativeApiCallStatus.NOT_REQUESTED,
  val connectivityStatus: ConnectivityVerificationStatus = ConnectivityVerificationStatus.UNKNOWN,
  val enforcementVerdict: EnforcementVerdict = EnforcementVerdict.NOT_REQUESTED,
  val latencyMetrics: PauseLatencyMetrics = PauseLatencyMetrics(),
  val pauseNote: String = "",
  val matchedMacFormat: String? = null,
  val ipAddress: String? = null,
  val txBytes: Long? = null,
  val rxBytes: Long? = null,
  val totalBytes: Long? = null,
  val nativeDataLimitRaw: Long? = null,
  val nativeTimeLimitRaw: Long? = null,
  val nativeRemainTimeRaw: Long? = null,
  val telemetrySource: String = "Unavailable",
  val rawDetailsDump: String = "",
  val policyRecord: ClientPolicyRecord? = null,
  val lastSeenAtMs: Long,
  val lastBlockedAttemptAtMs: Long? = null,
  val evidenceNote: String = "",
  val detectedName: String? = null,
  val customName: String? = null,
  val operationalStatus: ClientOperationalStatus = ClientOperationalStatus.UNKNOWN,
  val offlineResumePending: Boolean = false,
  val scheduleSummary: ClientScheduleSummary? = null,
  val nextScheduleTransition: ScheduleTransition? = null,
  val pendingNativeAction: String? = null,
  val pendingActionHalted: Boolean = false,
  val pendingActionAttempts: Int = 0,
  val pendingActionReason: String? = null,
  val pendingActionDeliveryState: String? = null,
  val lastReleaseOutcome: String? = null,
  val lastReleaseOutcomeAtMs: Long? = null,
  val operationInFlight: Boolean = false,
  val accessPresentation: com.example.policy.ClientAccessPresentation? = null,
)

data class SoftApConfigSummary(
  val ssidRedacted: String = "Unavailable",
  val securityTypeLabel: String = "Unknown",
  val bandSummary: String = "Unknown",
  val maxClients: Int? = null,
  val clientControlByUserEnabled: Boolean? = null,
  val allowedMacs: List<String> = emptyList(),
  val blockedMacs: List<String> = emptyList(),
  val configHash: String = "none",
  val hasBackup: Boolean = false,
  val backupTimestampMs: Long? = null,
)

/**
 * Scope C: Independent entire-hotspot global daily quota telemetry & probe state.
 * Never used as per-client consumption accounting.
 */
data class GlobalQuotaState(
  val readable: Boolean = false,
  val dailyDataLimitRaw: Long? = null,
  val todaysTotalUsageRaw: Long? = null,
  val originalBackupLimitRaw: Long? = null,
  val setMethodPresent: Boolean = false,
  val setMethodSignature: String = "Not found",
  val detailsSummary: String = "Not inspected yet",
  val lastProbeDetail: String? = null,
  val error: String? = null,
)

enum class UserServiceState(val label: String) {
  NOT_BOUND("Not Bound"),
  BINDING("Binding..."),
  BOUND("Bound"),
  DISCONNECTED("Disconnected"),
  FAILED("Bind Failed"),
}

data class ShizukuDiagnostics(
  val providerRegistered: Boolean = false,
  val providerAuthority: String = "",
  val shizukuAppInstalled: Boolean = false,
  val binderAlive: Boolean = false,
  val shizukuVersion: Int? = null,
  val shizukuServerUid: Int? = null,
  val permissionGranted: Boolean = false,
  val userServiceState: UserServiceState = UserServiceState.NOT_BOUND,
  val userServiceUid: Int? = null,
  val userServicePid: Int? = null,
  val rawContextPackage: String = "unknown",
  val attributionPackage: String = "unknown",
  val attributionUid: Int? = null,
  val contextResolutionNote: String = "Not initialized",
  val userServiceError: String? = null,
  val executionPath: String = "Not executed",
)

data class DeviceEnvironment(
  val manufacturer: String = android.os.Build.MANUFACTURER,
  val model: String = android.os.Build.MODEL,
  val androidApi: Int = android.os.Build.VERSION.SDK_INT,
  val androidRelease: String = android.os.Build.VERSION.RELEASE,
  val buildIncremental: String = android.os.Build.VERSION.INCREMENTAL,
  val buildDisplay: String = android.os.Build.DISPLAY,
  val oneUiVersion: String = "Unknown",
  val appUid: Int = android.os.Process.myUid(),
  val executionUid: Int = android.os.Process.myUid(),
  val executionPackage: String = "unknown",
  val executionPid: Int = android.os.Process.myPid(),
  val selinuxContext: String = "Unknown",
)

data class StructuredLogEntry(
  val timestampMs: Long,
  val category: String,
  val line: String,
)

sealed interface PendingConfirmation {
  data class PauseClient(val client: TestClient) : PendingConfirmation

  data class ResumeClient(val client: TestClient) : PendingConfirmation

  data class TestNativeClientLimit(
    val client: TestClient,
    val limitType: String,
    val rawValue: Long,
  ) : PendingConfirmation

  data class TestGlobalQuota(val rawLimitValue: Long) : PendingConfirmation

  data class RestoreGlobalQuota(val originalRawValue: Long) : PendingConfirmation

  data object RestoreOriginalConfig : PendingConfirmation
}

data class VerificationProgress(
  val action: String,
  val targetMac: String,
  val secondsRemaining: Int,
  val statusMessage: String,
)

data class LastPolicyVerificationSummary(
  val action: String,
  val targetMac: String,
  val policySaved: PolicyStageStatus,
  val policyApplied: PolicyStageStatus,
  val enforcementStatus: ObservedAccess,
  val operationStatus: OperationStatus = OperationStatus.UNKNOWN,
  val enforcementVerdict: EnforcementVerdict = EnforcementVerdict.NOT_REQUESTED,
  val latencyMs: Long? = null,
  val forceDisconnectDetail: String,
  val unrelatedClientsIntact: Boolean?,
  val hotspotContinuedRunning: Boolean?,
  val detail: String,
)

data class PauseMethodCandidate(
  val owner: String,
  val signature: String,
  val category: String,
  val returnType: String,
  val authStatus: String,
  val detail: String,
  val exceptionSummary: String? = null,
  val stackTrace: String? = null,
) {
  val methodNameOnly: String
    get() = signature.substringAfter('.').substringBefore('(')
}

data class ShellCommandProbe(
  val command: String,
  val exitCode: Int,
  val stdoutExcerpt: String,
  val stderrExcerpt: String,
  val supported: Boolean,
)

data class PauseStateSnapshot(
  val tag: String,
  val capturedAtMs: Long,
  val executionUid: Int,
  val softApConfigHash: String,
  val associatedMacs: Set<String> = emptySet(),
  val semGetters: Map<String, String> = emptyMap(),
  val settingsKeys: Map<String, String> = emptyMap(),
  val dumpsysSemWifiLines: List<String> = emptyList(),
  val dumpsysTetherLines: List<String> = emptyList(),
  val dumpsysNetMgmtLines: List<String> = emptyList(),
  val ipNeighLines: List<String> = emptyList(),
  val ipRuleLines: List<String> = emptyList(),
)

data class PauseStateDiffEntry(
  val section: String,
  val key: String,
  val beforeValue: String,
  val afterValue: String,
)

data class NativePauseInvestigationState(
  val verdict: PauseCapabilityVerdict = PauseCapabilityVerdict.UNKNOWN,
  val summary: String = "Inspect Samsung Pause Sharing inside Shizuku UID 2000.",
  val canInvokePauseResume: Boolean = false,
  val preferredMethodLabel: String = "Not inspected",
  val selectedCandidate: PauseMethodCandidate? = null,
  val binderServices: List<String> = emptyList(),
  val methodCandidates: List<PauseMethodCandidate> = emptyList(),
  val shellProbes: List<ShellCommandProbe> = emptyList(),
  val permissionMatrix: List<ApiInventoryRow> = emptyList(),
  val baselineSnapshot: PauseStateSnapshot? = null,
  val afterPauseSnapshot: PauseStateSnapshot? = null,
  val diffEntries: List<PauseStateDiffEntry> = emptyList(),
  val isCapturingState: Boolean = false,
  val lastInvokeDetail: String? = null,
  val lastInvokeStackTrace: String? = null,
  val trafficCallbackStatus: String = "Not attempted",
)

enum class RestServerStatus(val label: String) {
  STOPPED("Stopped"),
  STARTING("Starting..."),
  RUNNING("Running"),
  STOPPING("Stopping..."),
  ERROR("Error"),
}

enum class RestBindMode(val label: String) {
  HOTSPOT_ONLY("Hotspot Only"),
  LOCALHOST_ONLY("Localhost Only (127.0.0.1)"),
  SELECTED_INTERFACES("Selected Interfaces (Multi-Bind)"),
  ALL_IPV4_INTERFACES("All IPv4 Interfaces (0.0.0.0)"),
  CUSTOM_ADDRESS("Custom IPv4 Address"),
}

data class ListenerBindOutcome(
  val interfaceName: String,
  val ipv4Address: String,
  val port: Int,
  val bound: Boolean,
  val error: String? = null,
)

data class DetectedNetworkInterface(
  val name: String,
  val ipv4Address: String,
  val category: String,
  val isEligible: Boolean,
  val note: String,
)

data class TokenMetadata(
  val hasActiveToken: Boolean = false,
  val maskedPreview: String = "None (revoked)",
  val sha256Prefix: String = "-",
  val createdAtMs: Long = 0L,
  val keystoreBacked: Boolean = false,
  val revoked: Boolean = false,
)

data class HttpRequestAuditEntry(
  val id: String,
  val timestampMs: Long,
  val method: String,
  val path: String,
  val remoteIp: String,
  val statusCode: Int,
  val authenticated: Boolean,
  val durationMs: Long,
  val note: String = "",
)

enum class PairingStatus(val wireName: String) {
  PENDING("PENDING"),
  APPROVED("APPROVED"),
  DENIED("DENIED"),
  EXPIRED("EXPIRED"),
}

data class PendingBrowserPairing(
  val pairId: String,
  val verificationCode: String,
  val browserLabel: String,
  val remoteIp: String,
  val userAgentSummary: String,
  val createdAtMs: Long,
  val expiresAtMs: Long,
)

data class ApprovedBrowserSession(
  val sessionId: String,
  val browserLabel: String,
  val remoteIp: String,
  val userAgentSummary: String,
  val createdAtMs: Long,
  val expiresAtMs: Long,
  val lastSeenAtMs: Long,
)

data class RestServerUiState(
  val status: RestServerStatus = RestServerStatus.STOPPED,
  val port: Int = 5050,
  val bindMode: RestBindMode = RestBindMode.HOTSPOT_ONLY,
  val selectedInterfaceName: String? = null,
  val selectedInterfaceAddresses: List<String> = emptyList(),
  val customBindIp: String? = null,
  val allowedCorsOrigins: List<String> = emptyList(),
  val boundIp: String? = null,
  val boundPort: Int? = null,
  val boundMode: RestBindMode? = null,
  val boundInterface: String? = null,
  val boundCustomIp: String? = null,
  val boundSelectedInterfaceName: String? = null,
  val boundSelectedInterfaceAddresses: List<String> = emptyList(),
  val listenerOutcomes: List<ListenerBindOutcome> = emptyList(),
  val reachableUrl: String? = null,
  val localhostAccessUrl: String? = null,
  val hotspotAccessUrl: String? = null,
  val tailscaleInterfaceName: String? = null,
  val tailscaleIp: String? = null,
  val tailscaleAccessUrl: String? = null,
  val tailscaleActiveWithoutKernelIp: Boolean = false,
  val tailscaleStatusNote: String = "No active Tailscale/VPN interface detected.",
  val activeListeners: List<String> = emptyList(),
  val ipv6Disabled: Boolean = true,
  val hotspotInterfaceIp: String? = null,
  val hotspotInterfaceName: String? = null,
  val availableInterfaces: List<DetectedNetworkInterface> = emptyList(),
  val startedAtMs: Long? = null,
  val startedAtElapsedMs: Long? = null,
  val totalRequests: Long = 0L,
  val authFailures: Long = 0L,
  val rateLimitedCount: Long = 0L,
  val apiDayStats: ApiDayStats = ApiDayStats(),
  val lastError: String? = null,
  val foregroundServiceActive: Boolean = false,
  val notificationPermissionMissing: Boolean = false,
  val tokenMetadata: TokenMetadata = TokenMetadata(),
  val pendingPairings: List<PendingBrowserPairing> = emptyList(),
  val activeBrowserSessions: List<ApprovedBrowserSession> = emptyList(),
  val recentRequests: List<HttpRequestAuditEntry> = emptyList(),
  val masterPasswordConfigured: Boolean = false,
  val masterPasswordLockoutActive: Boolean = false,
  val masterPasswordRetryAfterSeconds: Int = 0,
  val sessionPersistenceMode: String = "Keystore AES-256-GCM",
) {
  val dashboardUrl: String?
    get() = hotspotAccessUrl ?: tailscaleAccessUrl ?: localhostAccessUrl ?: reachableUrl?.let { "$it/" }

  val restartRequired: Boolean
    get() {
      if (status != RestServerStatus.RUNNING) return false
      val activePort = boundPort ?: return false
      val activeMode = boundMode ?: return false
      if (port != activePort || bindMode != activeMode) return true
      return when (bindMode) {
        RestBindMode.CUSTOM_ADDRESS ->
          customBindIp?.trim().orEmpty() != boundCustomIp?.trim().orEmpty() ||
            selectedInterfaceName.orEmpty() != boundSelectedInterfaceName.orEmpty()
        RestBindMode.SELECTED_INTERFACES ->
          selectedInterfaceAddresses.sorted() != boundSelectedInterfaceAddresses.sorted()
        else -> false
      }
    }
}

data class ApiDayStats(
  val dayKey: String = "",
  val timezoneId: String = java.util.TimeZone.getDefault().id,
  val requestsToday: Long = 0L,
  val errors4xxToday: Long = 0L,
  val errors5xxToday: Long = 0L,
  val partialCoverage: Boolean = false,
)

data class LiveTrafficRate(
  val rxBytesPerSec: Long? = null,
  val txBytesPerSec: Long? = null,
  val totalBytesPerSec: Long? = null,
  val directionLabel: String = "Client perspective (RX = download, TX = upload)",
  val status: String = "UNAVAILABLE", // "LIVE" | "TOTAL_ONLY" | "REBASELINED" | "UNAVAILABLE"
  val source: String? = null,
  val sampleWindowMs: Long? = null,
  val note: String = "Waiting for trustworthy directional client deltas.",
)

data class DefaultPolicySettings(
  val defaultQuotaMb: Long? = null,
  val defaultTimeMinutes: Int? = null,
)

data class HotspotUiState(
  val environment: DeviceEnvironment = DeviceEnvironment(),
  val shizukuStatus: ShizukuStatus = ShizukuStatus.STOPPED_OR_UNAVAILABLE,
  val shizukuVersion: Int? = null,
  val shizukuModeLabel: String = "Unavailable",
  val shizukuDiagnostics: ShizukuDiagnostics = ShizukuDiagnostics(),
  val hotspotState: HotspotRuntimeState = HotspotRuntimeState.UNKNOWN,
  val upstreamMode: UpstreamMode = UpstreamMode.UNKNOWN,
  val capabilities: List<CapabilityProbeEntry> = defaultUnknownCapabilities(),
  val apiInventory: List<ApiInventoryRow> = emptyList(),
  val softApConfig: SoftApConfigSummary = SoftApConfigSummary(),
  val globalQuota: GlobalQuotaState = GlobalQuotaState(),
  val clients: List<TestClient> = emptyList(),
  val pauseInvestigation: NativePauseInvestigationState = NativePauseInvestigationState(),
  val restServer: RestServerUiState = RestServerUiState(),
  val defaultSettings: DefaultPolicySettings = DefaultPolicySettings(),
  val limitEnforcement: LimitEnforcementResolution = LimitEnforcementResolution(),
  val verificationProgress: VerificationProgress? = null,
  val lastPolicySummary: LastPolicyVerificationSummary? = null,
  val lastNativeLimitProbeDetail: String? = null,
  val lastOperation: String = "Initial probe pending",
  val lastException: String? = null,
  val lastCallbackAtMs: Long? = null,
  val logs: List<StructuredLogEntry> = emptyList(),
  val pendingConfirmation: PendingConfirmation? = null,
  val isProbing: Boolean = false,
  val phaseGateRecommendation: String = "Phase 0 probe pending",
  val recoveryStatusNote: String? = null,
  val hostDevice: HostDeviceDiagnostics = HostDeviceDiagnostics(),
  val dnsDomain: DnsDomainUiState = DnsDomainUiState(),
  val aboutInfo: AppAboutInfo = AppAboutInfoProvider.snapshot(shizukuStatus, shizukuDiagnostics),
  val schedulesByMac: Map<String, List<ScheduleWindow>> = emptyMap(),
  val schedulePrecisionMode: SchedulePrecisionMode = SchedulePrecisionMode.INEXACT_FALLBACK,
  val exactAlarmPermissionGranted: Boolean = false,
  val hotspotUptimeMs: Long? = null,
  val hotspotUptimeProvenance: String = "UNAVAILABLE", // "EXACT" | "OBSERVED_FOR" | "UNKNOWN" | "UNAVAILABLE"
  val hotspotUptimeStale: Boolean = false,
  val lastSnapshotAtMs: Long? = null,
  val lastUpstreamChangeFrom: String? = null,
  val lastUpstreamChangeTo: String? = null,
  val lastUpstreamChangeAtMs: Long? = null,
  val liveTrafficRate: LiveTrafficRate = LiveTrafficRate(),
  val hostAlerts: List<com.example.device.HostAlert> = emptyList(),
) {
  val canInvokePauseSharing: Boolean
    get() =
      shizukuStatus == ShizukuStatus.AUTHORIZED_CONNECTED &&
        shizukuDiagnostics.userServiceState == UserServiceState.BOUND &&
        (pauseInvestigation.canInvokePauseResume || pauseInvestigation.selectedCandidate != null)
}

fun defaultUnknownCapabilities(): List<CapabilityProbeEntry> =
  CapabilityName.entries.map {
    CapabilityProbeEntry(
      name = it,
      status = CapabilityStatus.UNKNOWN,
      executionUid = android.os.Process.myUid(),
      apiSurface = "Not probed yet",
      detail = "Run probe to evaluate from execution UID.",
    )
  }
