package com.example.policy

import com.example.device.HostDeviceDiagnostics
import com.example.dns.DnsDomainMutationResult
import com.example.dns.DnsDomainUiState
import com.example.dns.DnsPreset
import com.example.dns.DnsTestResult
import com.example.dns.DnsTestTarget
import com.example.dns.DomainCapabilityProbeResult
import com.example.dns.DomainEnforcementMode
import com.example.dns.DomainMatchMode
import com.example.dns.DomainRuleScope
import com.example.model.AppAboutInfo
import com.example.model.ClientPolicyRecord
import com.example.model.ConnectivityVerificationStatus
import com.example.model.EnforcementVerdict
import com.example.model.HotspotUiState
import com.example.model.LimitEnforcementMode
import com.example.model.LimitEnforcementResolution
import com.example.model.NativeApiCallStatus
import com.example.model.PauseLatencyMetrics
import com.example.model.PauseObservedState
import com.example.model.PauseReason
import com.example.model.PolicyStageStatus
import com.example.model.SharingAuthState
import com.example.model.TestClient
import com.example.model.resolveEffectiveAccessDecision
import com.example.reporting.ClientUsageReport
import com.example.reporting.UsageSummaryReport
import com.example.schedule.ClientScheduleSummary
import com.example.schedule.ScheduleWindow
import java.util.LinkedHashMap
import java.util.UUID

data class PolicyMutationResult(
  val ok: Boolean,
  val httpStatus: Int,
  val errorCode: String? = null,
  val errorMessage: String? = null,
  val operationId: String = UUID.randomUUID().toString(),
  val idempotencyReplayed: Boolean = false,
  val clientMac: String,
  val policyVersion: Long = 0L,
  val desiredState: SharingAuthState = SharingAuthState.ACTIVE,
  val pauseReasons: Set<PauseReason> = emptySet(),
  val policySaved: PolicyStageStatus = PolicyStageStatus.NONE,
  val nativeApiCallStatus: NativeApiCallStatus = NativeApiCallStatus.NOT_REQUESTED,
  val nativeMethodInvoked: String? = null,
  val nativeReturnValue: String? = null,
  val nativeError: String? = null,
  val observedNativeState: PauseObservedState = PauseObservedState.UNKNOWN,
  val connectivityVerified: ConnectivityVerificationStatus = ConnectivityVerificationStatus.UNKNOWN,
  val enforcementVerdict: EnforcementVerdict = EnforcementVerdict.NOT_REQUESTED,
  val latencyMetrics: PauseLatencyMetrics = PauseLatencyMetrics(),
  val nextRetryAtMs: Long? = null,
  val reasonNote: String? = null,
  val nativeVerification: String = observedNativeState.wireName,
  val verificationTimestampMs: Long? = null,
  val client: TestClient? = null,
  val policy: ClientPolicyRecord? = null,
)

data class ScheduleMutationResult(
  val ok: Boolean,
  val httpStatus: Int,
  val errorCode: String? = null,
  val errorMessage: String? = null,
  val operationId: String = UUID.randomUUID().toString(),
  val clientMac: String,
  val summary: ClientScheduleSummary,
  val policyResult: PolicyMutationResult? = null,
  val scheduleSaved: Boolean = true,
)

/**
 * Bounded LRU + TTL cache for idempotent write requests (`Idempotency-Key` / `operation_id`).
 * Prevents duplicate credit grants or stale policy overrides on network retries.
 */
class OperationIdempotencyCache(
  private val maxEntries: Int = 128,
  private val ttlMs: Long = 10 * 60_000L,
  private val clock: () -> Long = System::currentTimeMillis,
) {
  private data class CachedEntry(
    val storedAtMs: Long,
    val result: PolicyMutationResult,
  )

  private val cache =
    object : LinkedHashMap<String, CachedEntry>(maxEntries + 1, 0.75f, true) {
      override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, CachedEntry>?): Boolean =
        size > maxEntries
    }

  @Synchronized
  fun get(operationKey: String): PolicyMutationResult? {
    val entry = cache[operationKey] ?: return null
    if (clock() - entry.storedAtMs > ttlMs) {
      cache.remove(operationKey)
      return null
    }
    return entry.result.copy(idempotencyReplayed = true)
  }

  @Synchronized
  fun put(operationKey: String, result: PolicyMutationResult) {
    cache[operationKey] = CachedEntry(clock(), result)
  }

  @Synchronized
  fun clear() {
    cache.clear()
  }
}

data class ReconcileRetryTracker(
  val policyVersion: Long,
  val attempts: Int,
  val lastAttemptMs: Long,
  val halted: Boolean = false,
)

sealed interface ReconcileDecision {
  data object Skip : ReconcileDecision
  data object AlreadyPausedVerified : ReconcileDecision
  data class CircuitBreakerHalted(val attempts: Int) : ReconcileDecision
  data class AttemptAutoPause(val nextTracker: ReconcileRetryTracker) : ReconcileDecision
  data class AttemptAutoResume(val nextTracker: ReconcileRetryTracker) : ReconcileDecision
}

/**
 * Pure deterministic decision engine for background Pause Sharing reconciliation.
 * Evaluates unified `resolveEffectiveAccessDecision(policy)` for both pause enforcement
 * and offline-resume reconciliation while avoiding infinite retry loops.
 */
object PolicyReconcileLogic {
  const val MAX_AUTO_PAUSE_ATTEMPTS_PER_VERSION = 2
  const val RETRY_BACKOFF_1_MS = 4_000L
  const val RETRY_BACKOFF_2_MS = 12_000L

  fun evaluate(
    policy: ClientPolicyRecord,
    liveIsPaused: Boolean?,
    isInFlight: Boolean,
    tracker: ReconcileRetryTracker?,
    nowMs: Long,
    isCurrentlyAssociated: Boolean = true,
  ): ReconcileDecision {
    if (isInFlight) return ReconcileDecision.Skip
    val decision = resolveEffectiveAccessDecision(policy)
    val activeTracker =
      if (tracker != null && tracker.policyVersion == policy.policyVersion) tracker else null
    if (activeTracker?.halted == true || policy.pendingActionHalted) {
      return ReconcileDecision.Skip
    }
    val attemptsSoFar = activeTracker?.attempts ?: 0
    val deliveryState = policy.pendingActionDeliveryState
    val isObservationOnly =
      deliveryState == PendingActionDeliveryState.DISPATCHED_UNVERIFIED ||
        policy.lastReleaseOutcome == ReleaseOutcomeCode.APPLIED_UNVERIFIED
    val isLegacyAmbiguous = deliveryState == PendingActionDeliveryState.LEGACY_AMBIGUOUS
    val pendingResume =
      (policy.offlineResumePending || policy.pendingNativeAction == "RESUME") &&
        !isObservationOnly &&
        !isLegacyAmbiguous

    if (!decision.isPaused) {
      // Only attempt background native resume when client is back online (associated)
      // and there is genuine undelivered app-owned release work (NOT observation-only
      // completed writes, NOT legacy ambiguous flags, and NOT unrelated Samsung pauses).
      val needsResumeCheck = isCurrentlyAssociated && pendingResume && liveIsPaused != false
      if (!needsResumeCheck) {
        return ReconcileDecision.Skip
      }
      if (attemptsSoFar >= MAX_AUTO_PAUSE_ATTEMPTS_PER_VERSION) {
        return ReconcileDecision.CircuitBreakerHalted(attemptsSoFar)
      }
      if (activeTracker != null) {
        val requiredDelay = if (attemptsSoFar == 1) RETRY_BACKOFF_1_MS else RETRY_BACKOFF_2_MS
        if (nowMs - activeTracker.lastAttemptMs < requiredDelay) {
          return ReconcileDecision.Skip
        }
      } else if (policy.pendingActionNextRetryAtMs != null && nowMs < policy.pendingActionNextRetryAtMs) {
        return ReconcileDecision.Skip
      }
      return ReconcileDecision.AttemptAutoResume(
        nextTracker =
          ReconcileRetryTracker(
            policyVersion = policy.policyVersion,
            attempts = attemptsSoFar + 1,
            lastAttemptMs = nowMs,
            halted = false,
          )
      )
    }

    if (liveIsPaused == true) {
      return ReconcileDecision.AlreadyPausedVerified
    }

    // Do not repeatedly auto-pause offline clients without new association evidence.
    if (!isCurrentlyAssociated) {
      return ReconcileDecision.Skip
    }

    if (attemptsSoFar >= MAX_AUTO_PAUSE_ATTEMPTS_PER_VERSION) {
      return ReconcileDecision.CircuitBreakerHalted(attemptsSoFar)
    }

    if (activeTracker != null) {
      val requiredDelay = if (attemptsSoFar == 1) RETRY_BACKOFF_1_MS else RETRY_BACKOFF_2_MS
      if (nowMs - activeTracker.lastAttemptMs < requiredDelay) {
        return ReconcileDecision.Skip
      }
    }

    return ReconcileDecision.AttemptAutoPause(
      nextTracker =
        ReconcileRetryTracker(
          policyVersion = policy.policyVersion,
          attempts = attemptsSoFar + 1,
          lastAttemptMs = nowMs,
          halted = false,
        )
    )
  }
}

/**
 * Single shared policy engine interface consumed identically by Android UI, REST API v1,
 * and automatic quota/time expiration enforcement.
 */
interface HotspotPolicyBackend {
  fun currentSnapshot(): HotspotUiState

  suspend fun findKnownClient(mac: String): TestClient?

  suspend fun getPolicyRecord(mac: String): ClientPolicyRecord?

  suspend fun pauseClientByMac(
    mac: String,
    caller: String,
    reason: String,
    operationId: String? = null,
  ): PolicyMutationResult

  suspend fun resumeClientByMac(
    mac: String,
    caller: String,
    reason: String,
    operationId: String? = null,
  ): PolicyMutationResult

  suspend fun grantClientCreditsByMac(
    mac: String,
    addDataMb: Long?,
    addTimeMinutes: Int?,
    caller: String,
    operationId: String? = null,
  ): PolicyMutationResult

  suspend fun putClientPolicyByMac(
    mac: String,
    quotaMb: Long?,
    timeMinutes: Int?,
    enabled: Boolean,
    caller: String,
    operationId: String? = null,
    enabledExplicitlySet: Boolean = false,
  ): PolicyMutationResult

  suspend fun renameClientByMac(
    mac: String,
    customName: String,
    caller: String,
  ): PolicyMutationResult

  suspend fun resetClientUsageBaselineByMac(
    mac: String,
    caller: String,
    operationId: String? = null,
  ): PolicyMutationResult

  suspend fun resetClientPolicyByMac(
    mac: String,
    caller: String,
    operationId: String? = null,
  ): PolicyMutationResult

  suspend fun allowOfflineReconnect(
    mac: String,
    caller: String,
    operationId: String? = null,
  ): PolicyMutationResult =
    resumeClientByMac(
      mac = mac,
      caller = caller,
      reason = "allow_reconnect",
      operationId = operationId,
    )

  suspend fun getClientScheduleSummary(mac: String): ClientScheduleSummary

  suspend fun getClientSchedules(mac: String): List<ScheduleWindow>

  suspend fun putClientSchedules(
    mac: String,
    windows: List<ScheduleWindow>,
    caller: String,
    operationId: String? = null,
  ): ScheduleMutationResult

  suspend fun deleteClientSchedules(
    mac: String,
    caller: String,
    operationId: String? = null,
  ): ScheduleMutationResult

  suspend fun overrideClientSchedule(
    mac: String,
    overrideMinutes: Int?,
    reason: String? = null,
    caller: String,
    operationId: String? = null,
  ): ScheduleMutationResult

  suspend fun setLimitEnforcementMode(
    mode: LimitEnforcementMode,
    caller: String,
  ): LimitEnforcementResolution

  suspend fun getClientUsageReport(
    mac: String,
    days: Int? = 30,
    fromDate: String? = null,
    toDate: String? = null,
  ): ClientUsageReport?

  suspend fun getUsageSummaryReport(
    days: Int? = 30,
    fromDate: String? = null,
    toDate: String? = null,
  ): UsageSummaryReport

  fun getAboutInfo(): AppAboutInfo

  fun getHostDeviceDiagnostics(forceRefresh: Boolean = false): HostDeviceDiagnostics

  fun getHostDeviceHistoryJson(): org.json.JSONObject = org.json.JSONObject()

  fun getDnsDomainState(): DnsDomainUiState

  suspend fun probeDnsDomainCapabilities(): DomainCapabilityProbeResult

  suspend fun updateDnsConfig(
    preset: DnsPreset,
    customPrimaryIpv4: String = "",
    customSecondaryIpv4: String = "",
    customPrimaryIpv6: String = "",
    customSecondaryIpv6: String = "",
    caller: String = "UI",
  ): DnsDomainMutationResult

  suspend fun restoreSystemDns(caller: String = "UI"): DnsDomainMutationResult

  suspend fun runDnsTest(
    target: DnsTestTarget,
    hostname: String = "example.com",
  ): DnsTestResult

  suspend fun setGlobalDomainBlocking(enabled: Boolean, caller: String = "UI"): DnsDomainMutationResult

  suspend fun addDomainRule(
    rawDomain: String,
    matchMode: DomainMatchMode = DomainMatchMode.INCLUDE_SUBDOMAINS,
    scope: DomainRuleScope = DomainRuleScope.GLOBAL,
    clientMac: String? = null,
    enabled: Boolean = true,
    caller: String = "UI",
  ): DnsDomainMutationResult

  suspend fun updateDomainRule(
    ruleId: String,
    rawDomain: String? = null,
    matchMode: DomainMatchMode? = null,
    enabled: Boolean? = null,
    scope: DomainRuleScope? = null,
    clientMac: String? = null,
    caller: String = "UI",
  ): DnsDomainMutationResult

  suspend fun deleteDomainRule(ruleId: String, caller: String = "UI"): DnsDomainMutationResult

  suspend fun importDomainRulesJson(rawJson: String, caller: String = "UI"): DnsDomainMutationResult

  fun exportDomainRulesJson(): String

  suspend fun startDomainEnforcement(
    mode: DomainEnforcementMode,
    optInConfirmed: Boolean,
    caller: String = "UI",
  ): DnsDomainMutationResult

  suspend fun stopDomainEnforcement(caller: String = "UI"): DnsDomainMutationResult

  suspend fun setDomainEventLoggingOptIn(optIn: Boolean): DnsDomainMutationResult

  suspend fun clearDomainEvents(): DnsDomainMutationResult

  fun exportDomainEventsJson(limit: Int = 200): String
}
