package com.example.policy

import com.example.model.AppAboutInfo
import com.example.model.ClientPolicyRecord
import com.example.model.ConnectivityVerificationStatus
import com.example.model.EnforcementVerdict
import com.example.model.HotspotUiState
import com.example.model.NativeApiCallStatus
import com.example.model.PauseLatencyMetrics
import com.example.model.PauseObservedState
import com.example.model.PolicyStageStatus
import com.example.model.SharingAuthState
import com.example.model.TestClient
import com.example.reporting.ClientUsageReport
import com.example.reporting.UsageSummaryReport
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
  val policySaved: PolicyStageStatus = PolicyStageStatus.NONE,
  val nativeApiCallStatus: NativeApiCallStatus = NativeApiCallStatus.NOT_REQUESTED,
  val nativeMethodInvoked: String? = null,
  val nativeReturnValue: String? = null,
  val nativeError: String? = null,
  val observedNativeState: PauseObservedState = PauseObservedState.UNKNOWN,
  val connectivityVerified: ConnectivityVerificationStatus = ConnectivityVerificationStatus.UNKNOWN,
  val enforcementVerdict: EnforcementVerdict = EnforcementVerdict.NOT_REQUESTED,
  val latencyMetrics: PauseLatencyMetrics = PauseLatencyMetrics(),
  val client: TestClient? = null,
  val policy: ClientPolicyRecord? = null,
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
}

/**
 * Pure deterministic decision engine for background Pause Sharing reconciliation.
 * Prevents stale reconcile overrides and infinite auto-pause retry loops.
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
  ): ReconcileDecision {
    if (isInFlight) return ReconcileDecision.Skip
    if (policy.desiredSharing != SharingAuthState.PAUSED && !policy.isExpired) {
      return ReconcileDecision.Skip
    }
    if (liveIsPaused == true) {
      return ReconcileDecision.AlreadyPausedVerified
    }

    val activeTracker =
      if (tracker != null && tracker.policyVersion == policy.policyVersion) tracker else null
    if (activeTracker?.halted == true) {
      return ReconcileDecision.Skip
    }
    val attemptsSoFar = activeTracker?.attempts ?: 0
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
}
