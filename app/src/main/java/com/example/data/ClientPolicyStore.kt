package com.example.data

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.model.ClientPolicyMode
import com.example.model.ClientPolicyRecord
import com.example.model.PauseReason
import com.example.model.SharingAuthState
import com.example.model.resolveEffectiveAccessDecision
import com.example.policy.PendingActionDeliveryState
import com.example.policy.ReleaseOutcomeCode
import kotlinx.coroutines.flow.first
import org.json.JSONArray
import org.json.JSONObject

private val Context.clientPolicyDataStore: DataStore<Preferences> by preferencesDataStore(
  name = "hotspot_client_policies"
)

/**
 * Durable DataStore persistence for per-client hotspot sharing authorization, independent pause
 * reasons, policy limits, additive credits, discontinuity-safe byte tracking, and `policyVersion`.
 */
class ClientPolicyStore(private val context: Context) {

  private val keyPoliciesJson = stringPreferencesKey("client_policies_json")

  suspend fun getAllPolicies(): Map<String, ClientPolicyRecord> {
    val prefs = context.clientPolicyDataStore.data.first()
    val raw = prefs[keyPoliciesJson] ?: return emptyMap()
    return parsePoliciesJson(raw)
  }

  suspend fun getPolicy(mac: String): ClientPolicyRecord? =
    getAllPolicies()[mac.trim().lowercase()]

  suspend fun upsertPolicy(record: ClientPolicyRecord) {
    val norm = record.mac.trim().lowercase()
    val cleanRecord = syncDerivedFlags(record.copy(mac = norm))
    context.clientPolicyDataStore.edit { prefs ->
      val current = parsePoliciesJson(prefs[keyPoliciesJson] ?: "{}").toMutableMap()
      current[norm] = cleanRecord
      prefs[keyPoliciesJson] = serializePoliciesJson(current)
    }
  }

  suspend fun savePolicies(policies: Map<String, ClientPolicyRecord>) {
    context.clientPolicyDataStore.edit { prefs ->
      val normalized =
        policies.entries.associate { (k, v) ->
          val norm = k.trim().lowercase()
          norm to syncDerivedFlags(v.copy(mac = norm))
        }
      prefs[keyPoliciesJson] = serializePoliciesJson(normalized)
    }
  }

  suspend fun removePolicy(mac: String) {
    val norm = mac.trim().lowercase()
    context.clientPolicyDataStore.edit { prefs ->
      val current = parsePoliciesJson(prefs[keyPoliciesJson] ?: "{}").toMutableMap()
      current.remove(norm)
      prefs[keyPoliciesJson] = serializePoliciesJson(current)
    }
  }

  suspend fun clearAll() {
    context.clientPolicyDataStore.edit { prefs ->
      prefs.remove(keyPoliciesJson)
    }
  }

  companion object {
    internal fun syncDerivedFlags(
      record: ClientPolicyRecord,
      preferredReason: String? = null,
      respectEmptyPauseReasons: Boolean = false,
    ): ClientPolicyRecord {
      val reasons = if (respectEmptyPauseReasons) record.pauseReasons else record.effectivePauseReasons
      val decision = resolveEffectiveAccessDecision(record, explicitPauseReasons = reasons)
      val quotaExhausted = PauseReason.DATA_QUOTA_EXHAUSTED in reasons
      val timeExpired = PauseReason.TIME_LIMIT_EXPIRED in reasons
      val isExpired = quotaExhausted || timeExpired
      val expiredReasonText =
        when {
          quotaExhausted && timeExpired -> {
            val usedMb = (record.trackedUsageBytes ?: 0L) / (1024L * 1024L)
            "Data quota exhausted (${usedMb} MB / ${record.dataQuotaMb} MB) & Time limit expired"
          }
          timeExpired -> "Time credit expired"
          quotaExhausted -> {
            val usedMb = (record.trackedUsageBytes ?: 0L) / (1024L * 1024L)
            "Data quota exhausted (${usedMb} MB / ${record.dataQuotaMb} MB)"
          }
          else -> null
        }
      val desiredReason =
        preferredReason
          ?: when (decision.primaryReason) {
            PauseReason.MANUAL_PAUSE ->
              if (record.desiredReason.contains("manual", ignoreCase = true) ||
                record.desiredReason.contains("rest_pause", ignoreCase = true)
              ) {
                record.desiredReason
              } else {
                "manual_pause"
              }
            PauseReason.ADMIN_HOLD -> "admin_hold"
            PauseReason.SCHEDULE -> "schedule_pause"
            PauseReason.DATA_QUOTA_EXHAUSTED -> "quota_exhausted"
            PauseReason.TIME_LIMIT_EXPIRED -> "time_expired"
            null ->
              if (record.desiredReason in setOf("manual_pause", "rest_pause", "schedule_pause", "quota_exhausted", "time_expired", "admin_hold", "expired")) {
                "active"
              } else {
                record.desiredReason
              }
          }
      val policyMode =
        when {
          decision.isPaused -> ClientPolicyMode.PAUSED
          record.policyQuotaMb != null || record.policyTimeMinutes != null ||
            record.bonusCreditMb > 0L || record.bonusCreditMinutes > 0 -> ClientPolicyMode.ALLOW
          record.policyMode == ClientPolicyMode.DEFAULT -> ClientPolicyMode.DEFAULT
          else -> ClientPolicyMode.ALLOW
        }
      val normalizedPendingAction =
        when {
          decision.isPaused && record.pendingNativeAction == "RESUME" -> null
          !decision.isPaused && record.pendingNativeAction == "PAUSE" -> null
          record.pendingNativeAction == "PAUSE" || record.pendingNativeAction == "RESUME" -> record.pendingNativeAction
          else -> null
        }
      val clearPending = normalizedPendingAction == null
      return record.copy(
        pauseReasons = reasons,
        desiredSharing = decision.desiredSharing,
        policyMode = policyMode,
        isExpired = isExpired,
        expiredReason = expiredReasonText,
        desiredReason = desiredReason,
        offlineResumePending = if (decision.isPaused) false else record.offlineResumePending,
        activeScheduleIds = if (PauseReason.SCHEDULE in reasons) record.activeScheduleIds else emptyList(),
        pendingNativeAction = normalizedPendingAction,
        pendingActionVersion = if (clearPending) record.pendingActionVersion else record.pendingActionVersion,
        pendingActionOpId = if (clearPending) null else record.pendingActionOpId,
        pendingActionAttempts = if (clearPending) 0 else record.pendingActionAttempts,
        pendingActionNextRetryAtMs = if (clearPending) null else record.pendingActionNextRetryAtMs,
        pendingActionHalted = if (clearPending) false else record.pendingActionHalted,
        pendingActionReason = if (clearPending) null else record.pendingActionReason,
        pendingActionDeliveryState =
          when {
            !clearPending -> record.pendingActionDeliveryState
            record.pendingActionDeliveryState == PendingActionDeliveryState.LEGACY_AMBIGUOUS && !decision.isPaused ->
              PendingActionDeliveryState.LEGACY_AMBIGUOUS
            else -> null
          },
      )
    }

    /**
     * Discontinuity-safe per-client raw counter observer.
     * - First observation anchors `quotaStartBytes = observedRawBytes` (0 cycle usage).
     * - Counter-source shifts or ambiguous drops (without `confirmedReset = true`) re-baseline
     *   `lastRawCounterBytes` and transfer completed monotonic delta cleanly via `quotaStartBytes`
     *   without fabricating `0..observedRawBytes` usage.
     * - Confirmed resets (genuine hotspot restart epoch) preserve prior segment and start new segment at `0L`.
     * - Never accepts hotspot-wide totals.
     */
    fun recordRawBytesObservation(
      record: ClientPolicyRecord,
      observedRawBytes: Long?,
      nowMs: Long = System.currentTimeMillis(),
      counterSource: String? = null,
      confirmedReset: Boolean = false,
    ): ClientPolicyRecord {
      if (observedRawBytes == null || observedRawBytes < 0L) return record
      val cleanSource = counterSource?.trim()?.takeIf { it.isNotEmpty() && !it.equals("Unavailable", ignoreCase = true) }
      val prevRaw = record.lastRawCounterBytes
      val sourceChanged =
        cleanSource != null && record.lastCounterSource != null && cleanSource != record.lastCounterSource

      return when {
        record.quotaStartBytes == null && prevRaw == null ->
          record.copy(
            quotaStartBytes = observedRawBytes,
            lastRawCounterBytes = observedRawBytes,
            lastKnownTotalBytes = observedRawBytes,
            lastCounterSource = cleanSource ?: record.lastCounterSource,
            updatedAtMs = if (record.updatedAtMs == 0L) nowMs else record.updatedAtMs,
          )
        sourceChanged -> {
          val baseline = record.quotaStartBytes ?: 0L
          val completedSegment = ((prevRaw ?: baseline) - baseline).coerceAtLeast(0L)
          record.copy(
            accumulatedBytesBeforeReset = record.accumulatedBytesBeforeReset + completedSegment,
            quotaStartBytes = observedRawBytes,
            lastRawCounterBytes = observedRawBytes,
            lastKnownTotalBytes = observedRawBytes,
            lastCounterSource = cleanSource,
            discontinuityCount = record.discontinuityCount + 1,
          )
        }
        prevRaw != null && observedRawBytes < prevRaw -> {
          val baseline = record.quotaStartBytes ?: 0L
          val completedSegment = (prevRaw - baseline).coerceAtLeast(0L)
          if (confirmedReset) {
            record.copy(
              accumulatedBytesBeforeReset = record.accumulatedBytesBeforeReset + completedSegment,
              quotaStartBytes = 0L,
              lastRawCounterBytes = observedRawBytes,
              lastKnownTotalBytes = observedRawBytes,
              lastCounterSource = cleanSource ?: record.lastCounterSource,
              counterResetCount = record.counterResetCount + 1,
            )
          } else {
            // Ambiguous drop without confirmed reset: preserve accumulated segment before drop,
            // re-baseline at observedRawBytes so we add 0 fabricated bytes across the discontinuity.
            record.copy(
              accumulatedBytesBeforeReset = record.accumulatedBytesBeforeReset + completedSegment,
              quotaStartBytes = observedRawBytes,
              lastRawCounterBytes = observedRawBytes,
              lastKnownTotalBytes = observedRawBytes,
              lastCounterSource = cleanSource ?: record.lastCounterSource,
              discontinuityCount = record.discontinuityCount + 1,
            )
          }
        }
        else ->
          record.copy(
            lastRawCounterBytes = observedRawBytes,
            lastKnownTotalBytes = observedRawBytes,
            lastCounterSource = cleanSource ?: record.lastCounterSource,
          )
      }
    }

    /**
     * Unified policy evaluation: updates `DATA_QUOTA_EXHAUSTED` and `TIME_LIMIT_EXPIRED`
     * independently while ALWAYS preserving `MANUAL_PAUSE` and `ADMIN_HOLD`.
     */
    fun evaluateExpiration(
      record: ClientPolicyRecord,
      nowMs: Long = System.currentTimeMillis(),
      bumpVersionOnChange: Boolean = true,
    ): ClientPolicyRecord {
      val currentReasons = record.effectivePauseReasons.toMutableSet()
      val hadQuotaExhausted = PauseReason.DATA_QUOTA_EXHAUSTED in currentReasons
      val hadTimeExpired = PauseReason.TIME_LIMIT_EXPIRED in currentReasons

      val timeCapActive = record.timeLimitMinutes != null && record.expiresAtMs != null
      val isTimeExpiredNow = timeCapActive && nowMs >= record.expiresAtMs!!
      val quotaBytes = record.quotaBytes
      val usedBytes = record.trackedUsageBytes
      val isQuotaExhaustedNow = quotaBytes != null && usedBytes != null && usedBytes >= quotaBytes

      if (isTimeExpiredNow) {
        currentReasons.add(PauseReason.TIME_LIMIT_EXPIRED)
      } else {
        currentReasons.remove(PauseReason.TIME_LIMIT_EXPIRED)
      }

      if (isQuotaExhaustedNow) {
        currentReasons.add(PauseReason.DATA_QUOTA_EXHAUSTED)
      } else {
        currentReasons.remove(PauseReason.DATA_QUOTA_EXHAUSTED)
      }

      val newlyExhausted =
        (!hadQuotaExhausted && isQuotaExhaustedNow) || (!hadTimeExpired && isTimeExpiredNow)
      val reasonsChanged = currentReasons != record.effectivePauseReasons

      val updated =
        record.copy(
          pauseReasons = currentReasons,
          policyVersion =
            if (bumpVersionOnChange && (newlyExhausted || reasonsChanged)) record.policyVersion.coerceAtLeast(0L) + 1L
            else record.policyVersion,
          updatedAtMs = if (newlyExhausted || reasonsChanged) nowMs else record.updatedAtMs,
        )
      return syncDerivedFlags(updated, respectEmptyPauseReasons = true)
    }

    /**
     * Manual Pause / Resume intent:
     * - `pause = true` adds `MANUAL_PAUSE` while preserving any active quota/time reasons.
     * - `pause = false` clears ONLY `MANUAL_PAUSE` (and `ADMIN_HOLD` if cleared by admin);
     *   active `DATA_QUOTA_EXHAUSTED` / `TIME_LIMIT_EXPIRED` CANNOT be bypassed by Resume.
     */
    fun applyManualSharingIntent(
      existing: ClientPolicyRecord?,
      mac: String,
      label: String,
      pause: Boolean,
      reason: String = if (pause) "manual_pause" else "manual_resume",
      nowMs: Long = System.currentTimeMillis(),
      pendingOfflineVerification: Boolean = !pause,
    ): ClientPolicyRecord {
      val base = existing ?: ClientPolicyRecord(mac = mac.lowercase(), label = label, policyVersion = 0L)
      val nextVersion = base.policyVersion.coerceAtLeast(0L) + 1L
      val reasons = base.effectivePauseReasons.toMutableSet()
      if (pause) {
        reasons.add(PauseReason.MANUAL_PAUSE)
      } else {
        reasons.remove(PauseReason.MANUAL_PAUSE)
      }
      val allowRemaining = reasons.isEmpty()
      val tentative =
        base.copy(
          label = label.ifBlank { base.label },
          pauseReasons = reasons,
          policyVersion = nextVersion,
          updatedAtMs = nowMs,
          offlineResumePending = !pause && allowRemaining && pendingOfflineVerification,
          pendingNativeAction =
            when {
              pause -> "PAUSE"
              allowRemaining -> "RESUME"
              else -> null
            },
          pendingActionVersion = nextVersion,
          pendingActionOpId = null,
          pendingActionAttempts = 0,
          pendingActionNextRetryAtMs = null,
          pendingActionHalted = false,
          pendingActionReason =
            when {
              pause -> reason
              allowRemaining -> reason
              else -> null
            },
          pendingActionDeliveryState =
            when {
              pause || allowRemaining -> PendingActionDeliveryState.NOT_DISPATCHED
              else -> null
            },
          lastReleaseOutcome = if (pause) null else base.lastReleaseOutcome,
          lastReleaseOutcomeAtMs = if (pause) null else base.lastReleaseOutcomeAtMs,
          lastReleaseOpId = if (pause) null else base.lastReleaseOpId,
          lastReleasePolicyVersion = if (pause) null else base.lastReleasePolicyVersion,
        )
      return syncDerivedFlags(
        tentative,
        preferredReason =
          if (pause) reason
          else if (allowRemaining) reason
          else null,
        respectEmptyPauseReasons = true,
      )
    }

    /**
     * Applies Access Schedule evaluation atomically without disturbing MANUAL_PAUSE,
     * DATA_QUOTA_EXHAUSTED, TIME_LIMIT_EXPIRED, ADMIN_HOLD, quota counters, or credits.
     *
     * v0.14 fix: Always queues a durable pending native RESUME when a schedule pause ends
     * and no other hold remains (both online and offline), and NEVER records a resume attempt
     * timestamp until the native bridge is actually invoked.
     */
    fun applyScheduleEvaluation(
      existing: ClientPolicyRecord?,
      mac: String,
      label: String,
      scheduleActive: Boolean,
      activeScheduleIds: List<String>,
      isCurrentlyAssociated: Boolean = true,
      nowMs: Long = System.currentTimeMillis(),
    ): ClientPolicyRecord {
      val base = existing ?: ClientPolicyRecord(mac = mac.lowercase(), label = label, policyVersion = 0L)
      val currentReasons = base.effectivePauseReasons.toMutableSet()
      val wasSchedulePaused = PauseReason.SCHEDULE in currentReasons
      val cleanIds = if (scheduleActive) activeScheduleIds.distinct() else emptyList()

      if (scheduleActive) {
        currentReasons.add(PauseReason.SCHEDULE)
      } else {
        currentReasons.remove(PauseReason.SCHEDULE)
      }

      val transitionChanged =
        (wasSchedulePaused != scheduleActive) ||
          (scheduleActive && base.activeScheduleIds != cleanIds)
      val allowNow = currentReasons.isEmpty()
      val scheduleStarted = !wasSchedulePaused && scheduleActive
      val scheduleEndedToAllow = wasSchedulePaused && !scheduleActive && allowNow
      val scheduleEndedHeld = wasSchedulePaused && !scheduleActive && !allowNow
      val nextVersion =
        if (transitionChanged) base.policyVersion.coerceAtLeast(0L) + 1L
        else base.policyVersion

      val nextPendingAction =
        when {
          scheduleStarted -> "PAUSE"
          scheduleEndedToAllow -> "RESUME"
          scheduleEndedHeld -> if (base.pendingNativeAction == "PAUSE") "PAUSE" else null
          else -> base.pendingNativeAction
        }
      val pendingReset = scheduleStarted || scheduleEndedToAllow || scheduleEndedHeld

      val tentative =
        base.copy(
          label = label.ifBlank { base.label },
          pauseReasons = currentReasons,
          activeScheduleIds = cleanIds,
          policyVersion = nextVersion,
          updatedAtMs = if (transitionChanged) nowMs else base.updatedAtMs,
          offlineResumePending =
            when {
              !allowNow -> false
              scheduleEndedToAllow -> !isCurrentlyAssociated
              else -> base.offlineResumePending
            },
          pendingNativeAction = nextPendingAction,
          pendingActionVersion = if (pendingReset) nextVersion else base.pendingActionVersion,
          pendingActionOpId = if (pendingReset) null else base.pendingActionOpId,
          pendingActionAttempts = if (pendingReset) 0 else base.pendingActionAttempts,
          pendingActionNextRetryAtMs = if (pendingReset) null else base.pendingActionNextRetryAtMs,
          pendingActionHalted = if (pendingReset) false else base.pendingActionHalted,
          pendingActionReason =
            when {
              scheduleStarted -> "schedule_started"
              scheduleEndedToAllow -> "schedule_ended"
              scheduleEndedHeld -> null
              else -> base.pendingActionReason
            },
          pendingActionDeliveryState =
            when {
              scheduleStarted || scheduleEndedToAllow -> PendingActionDeliveryState.NOT_DISPATCHED
              scheduleEndedHeld -> if (base.pendingNativeAction == "PAUSE") base.pendingActionDeliveryState else null
              else -> base.pendingActionDeliveryState
            },
          lastReleaseOutcome = if (scheduleStarted) null else base.lastReleaseOutcome,
          lastReleaseOutcomeAtMs = if (scheduleStarted) null else base.lastReleaseOutcomeAtMs,
          lastReleaseOpId = if (scheduleStarted) null else base.lastReleaseOpId,
          lastReleasePolicyVersion = if (scheduleStarted) null else base.lastReleasePolicyVersion,
        )
      return syncDerivedFlags(
        tentative,
        preferredReason =
          when {
            scheduleEndedToAllow -> "schedule_ended"
            scheduleStarted -> "schedule_pause"
            else -> null
          },
        respectEmptyPauseReasons = true,
      )
    }

    fun queuePendingNativeAction(
      record: ClientPolicyRecord,
      action: String,
      reason: String,
      opId: String? = null,
      markOfflineResumePending: Boolean = action == "RESUME",
    ): ClientPolicyRecord {
      val normAction = action.uppercase()
      val nextActionVersion = maxOf(record.pendingActionVersion + 1L, record.policyVersion)
      return syncDerivedFlags(
        record.copy(
          offlineResumePending = if (normAction == "RESUME" && markOfflineResumePending) true else record.offlineResumePending,
          pendingNativeAction = normAction,
          pendingActionVersion = nextActionVersion,
          pendingActionOpId = opId,
          pendingActionAttempts = 0,
          pendingActionNextRetryAtMs = null,
          pendingActionHalted = false,
          pendingActionReason = reason,
          pendingActionDeliveryState = PendingActionDeliveryState.NOT_DISPATCHED,
          lastReleaseOutcome = if (normAction == "PAUSE") null else record.lastReleaseOutcome,
          lastReleaseOutcomeAtMs = if (normAction == "PAUSE") null else record.lastReleaseOutcomeAtMs,
          lastReleaseOpId = if (normAction == "PAUSE") null else record.lastReleaseOpId,
          lastReleasePolicyVersion = if (normAction == "PAUSE") null else record.lastReleasePolicyVersion,
        ),
        respectEmptyPauseReasons = true,
      )
    }

    fun recordPendingActionAttempt(
      record: ClientPolicyRecord,
      attemptMs: Long,
      nextRetryAtMs: Long?,
      halted: Boolean,
      opId: String? = record.pendingActionOpId,
      deliveryState: String =
        if (halted) PendingActionDeliveryState.FAILED else PendingActionDeliveryState.NOT_DISPATCHED,
    ): ClientPolicyRecord =
      syncDerivedFlags(
        record.copy(
          pendingActionOpId = opId,
          pendingActionAttempts = record.pendingActionAttempts + 1,
          pendingActionNextRetryAtMs = if (halted) null else nextRetryAtMs,
          pendingActionHalted = halted,
          pendingActionDeliveryState = deliveryState,
          lastResumeAttemptMs = if (record.pendingNativeAction == "RESUME") attemptMs else record.lastResumeAttemptMs,
        ),
        respectEmptyPauseReasons = true,
      )

    /**
     * Atomically clears pending write intent, offline flag, and retry metadata after an online
     * native resume invocation returned success with unavailable readback after bounded checks.
     * Preserves durable unverified-outcome evidence without marking the policy natively verified.
     */
    fun markOnlineResumeAppliedUnverified(
      record: ClientPolicyRecord,
      attemptMs: Long = System.currentTimeMillis(),
      opId: String? = record.pendingActionOpId,
    ): ClientPolicyRecord {
      if (record.effectivePauseReasons.isNotEmpty()) return record
      return syncDerivedFlags(
        record.copy(
          offlineResumePending = false,
          pendingNativeAction = null,
          pendingActionOpId = null,
          pendingActionAttempts = 0,
          pendingActionNextRetryAtMs = null,
          pendingActionHalted = false,
          pendingActionReason = null,
          pendingActionDeliveryState = null,
          lastResumeAttemptMs = attemptMs,
          lastReleaseOutcome = ReleaseOutcomeCode.APPLIED_UNVERIFIED,
          lastReleaseOutcomeAtMs = attemptMs,
          lastReleaseOpId = opId,
          lastReleasePolicyVersion = record.policyVersion,
        ),
        respectEmptyPauseReasons = true,
      )
    }

    fun clearPendingNativeAction(
      record: ClientPolicyRecord,
      confirmedAction: String? = null,
      attemptMs: Long? = null,
      opId: String? = record.pendingActionOpId,
    ): ClientPolicyRecord {
      val shouldClear =
        confirmedAction == null ||
          record.pendingNativeAction == null ||
          record.pendingNativeAction == confirmedAction ||
          record.pendingActionDeliveryState == PendingActionDeliveryState.LEGACY_AMBIGUOUS
      if (!shouldClear) return record
      val isResumeConfirmed = confirmedAction == "RESUME"
      return syncDerivedFlags(
        record.copy(
          offlineResumePending = if (confirmedAction == "RESUME" || confirmedAction == null) false else record.offlineResumePending,
          pendingNativeAction = null,
          pendingActionOpId = null,
          pendingActionAttempts = 0,
          pendingActionNextRetryAtMs = null,
          pendingActionHalted = false,
          pendingActionReason = null,
          pendingActionDeliveryState = null,
          lastResumeAttemptMs = if (isResumeConfirmed && attemptMs != null) attemptMs else record.lastResumeAttemptMs,
          lastReleaseOutcome = if (isResumeConfirmed) ReleaseOutcomeCode.CONFIRMED_ACTIVE else record.lastReleaseOutcome,
          lastReleaseOutcomeAtMs = if (isResumeConfirmed && attemptMs != null) attemptMs else record.lastReleaseOutcomeAtMs,
          lastReleaseOpId = if (isResumeConfirmed) opId ?: record.lastReleaseOpId else record.lastReleaseOpId,
          lastReleasePolicyVersion = if (isResumeConfirmed) record.policyVersion else record.lastReleasePolicyVersion,
        ),
        respectEmptyPauseReasons = true,
      )
    }

    fun markOfflineResumeOutcome(
      record: ClientPolicyRecord,
      confirmedActive: Boolean,
      attemptMs: Long = System.currentTimeMillis(),
    ): ClientPolicyRecord =
      syncDerivedFlags(
        record.copy(
          offlineResumePending = !confirmedActive && record.effectivePauseReasons.isEmpty(),
          lastResumeAttemptMs = attemptMs,
          pendingNativeAction =
            when {
              confirmedActive && record.pendingNativeAction == "RESUME" -> null
              !confirmedActive && record.effectivePauseReasons.isEmpty() -> "RESUME"
              else -> record.pendingNativeAction
            },
          pendingActionVersion =
            if (!confirmedActive && record.effectivePauseReasons.isEmpty() && record.pendingActionVersion == 0L) {
              record.policyVersion
            } else {
              record.pendingActionVersion
            },
          pendingActionOpId = if (confirmedActive && record.pendingNativeAction == "RESUME") null else record.pendingActionOpId,
          pendingActionAttempts = if (confirmedActive && record.pendingNativeAction == "RESUME") 0 else record.pendingActionAttempts,
          pendingActionNextRetryAtMs = if (confirmedActive && record.pendingNativeAction == "RESUME") null else record.pendingActionNextRetryAtMs,
          pendingActionHalted = if (confirmedActive && record.pendingNativeAction == "RESUME") false else record.pendingActionHalted,
          pendingActionReason =
            when {
              confirmedActive && record.pendingNativeAction == "RESUME" -> null
              !confirmedActive && record.effectivePauseReasons.isEmpty() && record.pendingActionReason.isNullOrBlank() ->
                "resume_unconfirmed"
              else -> record.pendingActionReason
            },
        ),
        respectEmptyPauseReasons = true,
      )

    /**
     * Applies absolute base policy limits (`PUT /api/v1/clients/{mac}/policy` or Policy Dialog).
     * - `quotaMb = 0` or `null` sets base quota to UNLIMITED. `timeMinutes = 0` or `null` sets base time to UNLIMITED.
     * - Preserves `quotaStartBytes` and `accumulatedBytesBeforeReset` so changing limits never wipes consumed usage.
     * - Preserves `bonusCreditMb` / `bonusCreditMinutes`.
     * - Preserves `MANUAL_PAUSE` unless `enabledExplicitlySet == true` explicitly toggles manual hold.
     * - Immediately evaluates exhaustion if reducing a quota below already-consumed usage.
     */
    fun applyPutPolicy(
      existing: ClientPolicyRecord?,
      mac: String,
      label: String,
      quotaMb: Long?,
      timeMinutes: Int?,
      enabled: Boolean = true,
      currentTotalBytes: Long? = null,
      reason: String = "policy_put",
      nowMs: Long = System.currentTimeMillis(),
      enabledExplicitlySet: Boolean = false,
    ): ClientPolicyRecord {
      val cleanMinutes = timeMinutes?.takeIf { it > 0 }
      val cleanQuota = quotaMb?.takeIf { it > 0L }
      val base = existing ?: ClientPolicyRecord(mac = mac.lowercase(), label = label, policyVersion = 0L)
      val timeChanged = cleanMinutes != base.policyTimeMinutes

      // Unlimited base time (cleanMinutes == null) stays unlimited -> expiresAtMs = null.
      val nextExpiresAt =
        when {
          cleanMinutes == null -> null
          !timeChanged && base.expiresAtMs != null && base.expiresAtMs > nowMs -> base.expiresAtMs
          else -> nowMs + (cleanMinutes + base.bonusCreditMinutes.coerceAtLeast(0)) * 60_000L
        }

      val anchorBytes = currentTotalBytes ?: base.lastRawCounterBytes ?: base.lastKnownTotalBytes
      val nextStartBytes = base.quotaStartBytes ?: anchorBytes ?: 0L

      val reasons = base.effectivePauseReasons.toMutableSet()
      if (!enabled) {
        reasons.add(PauseReason.MANUAL_PAUSE)
      } else if (enabledExplicitlySet) {
        reasons.remove(PauseReason.MANUAL_PAUSE)
        reasons.remove(PauseReason.ADMIN_HOLD)
      }

      val tentative =
        base.copy(
          label = label.ifBlank { base.label },
          pauseReasons = reasons,
          policyVersion = base.policyVersion.coerceAtLeast(0L) + 1L,
          policyTimeMinutes = cleanMinutes,
          policyQuotaMb = cleanQuota,
          expiresAtMs = nextExpiresAt,
          quotaStartBytes = nextStartBytes,
          lastRawCounterBytes = currentTotalBytes ?: base.lastRawCounterBytes,
          lastKnownTotalBytes = currentTotalBytes ?: base.lastKnownTotalBytes,
          updatedAtMs = nowMs,
        )

      return evaluateExpiration(tentative, nowMs, bumpVersionOnChange = false).let { evaluated ->
        if (evaluated.pauseReasons.isEmpty()) {
          syncDerivedFlags(evaluated, preferredReason = reason, respectEmptyPauseReasons = true)
        } else {
          evaluated
        }
      }
    }

    fun applyResetUsageBaseline(
      existing: ClientPolicyRecord?,
      mac: String,
      label: String,
      currentTotalBytes: Long?,
      nowMs: Long = System.currentTimeMillis(),
    ): ClientPolicyRecord {
      val base = existing ?: ClientPolicyRecord(mac = mac.lowercase(), label = label, policyVersion = 0L)
      val anchorBytes = currentTotalBytes ?: base.lastRawCounterBytes ?: base.lastKnownTotalBytes ?: 0L
      val reasons = base.effectivePauseReasons.toMutableSet()
      reasons.remove(PauseReason.DATA_QUOTA_EXHAUSTED)

      val clearedTentative =
        base.copy(
          label = label.ifBlank { base.label },
          pauseReasons = reasons,
          policyVersion = base.policyVersion.coerceAtLeast(0L) + 1L,
          quotaStartBytes = anchorBytes,
          lastRawCounterBytes = currentTotalBytes ?: base.lastRawCounterBytes ?: anchorBytes,
          lastKnownTotalBytes = currentTotalBytes ?: base.lastKnownTotalBytes ?: anchorBytes,
          accumulatedBytesBeforeReset = 0L,
          counterResetCount = 0,
          updatedAtMs = nowMs,
        )
      return evaluateExpiration(clearedTentative, nowMs, bumpVersionOnChange = false).let { evaluated ->
        if (evaluated.pauseReasons.isEmpty()) {
          syncDerivedFlags(evaluated, preferredReason = "baseline_reset", respectEmptyPauseReasons = true)
        } else {
          evaluated
        }
      }
    }

    fun applyResetPolicy(
      existing: ClientPolicyRecord?,
      mac: String,
      label: String,
      currentTotalBytes: Long?,
      nowMs: Long = System.currentTimeMillis(),
    ): ClientPolicyRecord {
      val base = existing ?: ClientPolicyRecord(mac = mac.lowercase(), label = label, policyVersion = 0L)
      val reasons = base.effectivePauseReasons.toMutableSet()
      reasons.remove(PauseReason.DATA_QUOTA_EXHAUSTED)
      reasons.remove(PauseReason.TIME_LIMIT_EXPIRED)
      val anchorBytes = currentTotalBytes ?: base.lastRawCounterBytes ?: base.lastKnownTotalBytes
      val reset =
        base.copy(
          label = label.ifBlank { base.label },
          pauseReasons = reasons,
          policyVersion = base.policyVersion.coerceAtLeast(0L) + 1L,
          policyTimeMinutes = null,
          policyQuotaMb = null,
          bonusCreditMinutes = 0,
          bonusCreditMb = 0L,
          expiresAtMs = null,
          quotaStartBytes = base.quotaStartBytes ?: anchorBytes,
          lastRawCounterBytes = currentTotalBytes ?: base.lastRawCounterBytes,
          lastKnownTotalBytes = currentTotalBytes ?: base.lastKnownTotalBytes,
          isExpired = false,
          expiredReason = null,
          updatedAtMs = nowMs,
        )
      return syncDerivedFlags(
        reset,
        preferredReason = if (reasons.isEmpty()) "policy_reset" else null,
        respectEmptyPauseReasons = true,
      )
    }

    fun applyConfiguredLimits(
      existing: ClientPolicyRecord?,
      mac: String,
      label: String,
      timeLimitMinutes: Int?,
      dataQuotaMb: Long?,
      currentTotalBytes: Long?,
      nowMs: Long = System.currentTimeMillis(),
    ): ClientPolicyRecord =
      applyPutPolicy(
        existing = existing,
        mac = mac,
        label = label,
        quotaMb = dataQuotaMb,
        timeMinutes = timeLimitMinutes,
        enabled = true,
        currentTotalBytes = currentTotalBytes,
        reason = "limits_configured",
        nowMs = nowMs,
      )

    /**
     * Grants additive data/time credits (`POST /api/v1/clients/{mac}/credits` or `+ Credits`).
     * - Never overwrites `policyQuotaMb` or `policyTimeMinutes`.
     * - Preserves `MANUAL_PAUSE` and `ADMIN_HOLD`! Only clears `DATA_QUOTA_EXHAUSTED` /
     *   `TIME_LIMIT_EXPIRED` if the updated allowance actually covers current usage / expiration.
     * - When base quota or base time is unlimited (`null`), keeps `bonusCredit*` recorded without
     *   imposing a finite limit on an unlimited base policy.
     */
    fun grantCredits(
      existing: ClientPolicyRecord?,
      mac: String,
      label: String,
      addDataMb: Long?,
      addTimeMinutes: Int?,
      currentTotalBytes: Long?,
      reason: String = "credits_granted",
      nowMs: Long = System.currentTimeMillis(),
    ): ClientPolicyRecord {
      val base = existing ?: ClientPolicyRecord(mac = mac.lowercase(), label = label, policyVersion = 0L)
      val cleanAddMin = addTimeMinutes?.takeIf { it > 0 } ?: 0
      val cleanAddMb = addDataMb?.takeIf { it > 0L } ?: 0L

      val nextBonusMin = base.bonusCreditMinutes.coerceAtLeast(0) + cleanAddMin
      val nextBonusMb = base.bonusCreditMb.coerceAtLeast(0L) + cleanAddMb

      val hasFiniteBaseTime = base.policyTimeMinutes != null && base.policyTimeMinutes > 0
      val nextExpiresAt =
        when {
          !hasFiniteBaseTime -> null // Keep unlimited base time unlimited
          cleanAddMin > 0 -> {
            val anchor =
              if (PauseReason.TIME_LIMIT_EXPIRED !in base.effectivePauseReasons &&
                base.expiresAtMs != null &&
                base.expiresAtMs > nowMs
              ) {
                base.expiresAtMs
              } else {
                nowMs
              }
            anchor + cleanAddMin * 60_000L
          }
          else -> base.expiresAtMs
        }

      val anchorBytes = currentTotalBytes ?: base.lastRawCounterBytes ?: base.lastKnownTotalBytes
      val nextStartBytes = base.quotaStartBytes ?: anchorBytes ?: 0L

      val tentative =
        base.copy(
          label = label.ifBlank { base.label },
          policyVersion = base.policyVersion.coerceAtLeast(0L) + 1L,
          bonusCreditMinutes = nextBonusMin,
          bonusCreditMb = nextBonusMb,
          expiresAtMs = nextExpiresAt,
          quotaStartBytes = nextStartBytes,
          lastRawCounterBytes = currentTotalBytes ?: base.lastRawCounterBytes,
          lastKnownTotalBytes = currentTotalBytes ?: base.lastKnownTotalBytes,
          creditRenewalCount = base.creditRenewalCount + 1,
          updatedAtMs = nowMs,
        )

      return evaluateExpiration(tentative, nowMs, bumpVersionOnChange = false).let { evaluated ->
        if (evaluated.pauseReasons.isEmpty()) {
          syncDerivedFlags(evaluated, preferredReason = reason, respectEmptyPauseReasons = true)
        } else {
          evaluated
        }
      }
    }

    fun renewCredits(
      existing: ClientPolicyRecord?,
      mac: String,
      label: String,
      addMinutes: Int?,
      addQuotaMb: Long?,
      currentTotalBytes: Long?,
      nowMs: Long = System.currentTimeMillis(),
    ): ClientPolicyRecord =
      grantCredits(
        existing = existing,
        mac = mac,
        label = label,
        addDataMb = addQuotaMb,
        addTimeMinutes = addMinutes,
        currentTotalBytes = currentTotalBytes,
        reason = "credits_renewed",
        nowMs = nowMs,
      )

    internal fun parsePoliciesJson(raw: String): Map<String, ClientPolicyRecord> {
      val obj = runCatching { JSONObject(raw) }.getOrNull() ?: return emptyMap()
      val map = LinkedHashMap<String, ClientPolicyRecord>()
      obj.keys().forEach { key ->
        val item = obj.optJSONObject(key) ?: return@forEach
        val norm = key.trim().lowercase()
        val modeName = item.optString("policyMode", ClientPolicyMode.DEFAULT.name)
        val rawMode = ClientPolicyMode.entries.firstOrNull { it.name == modeName } ?: ClientPolicyMode.DEFAULT
        val migratedMode = if (rawMode == ClientPolicyMode.BLOCKED) ClientPolicyMode.DEFAULT else rawMode
        val sharingName = item.optString("desiredSharing", "")
        val sharing =
          SharingAuthState.entries.firstOrNull { it.name == sharingName }
            ?: if (migratedMode == ClientPolicyMode.PAUSED) SharingAuthState.PAUSED else SharingAuthState.ACTIVE
        val version = item.optLong("policyVersion", 1L).coerceAtLeast(1L)
        val reason = item.optString("desiredReason", "default").ifBlank { "default" }

        // Support migrating legacy `timeLimitMinutes` / `dataQuotaMb` keys
        val pTime =
          when {
            !item.isNull("policyTimeMinutes") -> item.optInt("policyTimeMinutes").takeIf { it > 0 }
            !item.isNull("timeLimitMinutes") -> item.optInt("timeLimitMinutes").takeIf { it > 0 }
            else -> null
          }
        val pQuota =
          when {
            !item.isNull("policyQuotaMb") -> item.optLong("policyQuotaMb").takeIf { it > 0L }
            !item.isNull("dataQuotaMb") -> item.optLong("dataQuotaMb").takeIf { it > 0L }
            else -> null
          }

        val parsedPauseReasons = linkedSetOf<PauseReason>()
        val reasonsArr = item.optJSONArray("pauseReasons")
        if (reasonsArr != null) {
          for (i in 0 until reasonsArr.length()) {
            val rName = reasonsArr.optString(i)
            PauseReason.entries.firstOrNull { it.name == rName || it.wireName == rName }?.let {
              parsedPauseReasons.add(it)
            }
          }
        }

        val activeScheduleIds = buildList {
          val schedArr = item.optJSONArray("activeScheduleIds")
          if (schedArr != null) {
            for (i in 0 until schedArr.length()) {
              val id = schedArr.optString(i).trim()
              if (id.isNotEmpty()) add(id)
            }
          }
        }

        val parsedOfflinePending = item.optBoolean("offlineResumePending", false)
        val rawPendingAction =
          item.optString("pendingNativeAction", "").takeIf { it == "PAUSE" || it == "RESUME" }
        val rawDeliveryState =
          item.optString("pendingActionDeliveryState", "")
            .takeIf { it.isNotBlank() && it != "null" }
        val parsedLastReleaseOutcome =
          item.optString("lastReleaseOutcome", "").takeIf { it.isNotBlank() && it != "null" }
        val parsedLastReleaseOutcomeAtMs =
          if (item.isNull("lastReleaseOutcomeAtMs")) null else item.optLong("lastReleaseOutcomeAtMs")
        val parsedLastReleaseOpId =
          item.optString("lastReleaseOpId", "").takeIf { it.isNotBlank() && it != "null" }
        val parsedLastReleasePolicyVersion =
          if (item.isNull("lastReleasePolicyVersion")) null else item.optLong("lastReleasePolicyVersion")

        val allowContext = parsedPauseReasons.isEmpty() && sharing == SharingAuthState.ACTIVE
        val supersededByCompletedRelease =
          allowContext &&
            (parsedLastReleaseOutcome == ReleaseOutcomeCode.APPLIED_UNVERIFIED ||
              parsedLastReleaseOutcome == ReleaseOutcomeCode.CONFIRMED_ACTIVE) &&
            (parsedLastReleasePolicyVersion != null && parsedLastReleasePolicyVersion >= version)

        val migratedOfflinePending =
          if (supersededByCompletedRelease) false else parsedOfflinePending
        val migratedPendingAction =
          when {
            supersededByCompletedRelease && (rawPendingAction == "RESUME" || rawPendingAction == null) -> null
            rawPendingAction != null -> rawPendingAction
            migratedOfflinePending && allowContext -> "RESUME"
            else -> null
          }
        val migratedDeliveryState =
          when {
            supersededByCompletedRelease -> null
            rawDeliveryState != null -> rawDeliveryState
            // Legacy v0.14 records had no delivery state: mark ambiguous rather than inferring success/failure.
            migratedPendingAction == "RESUME" && allowContext -> PendingActionDeliveryState.LEGACY_AMBIGUOUS
            migratedPendingAction == "PAUSE" -> PendingActionDeliveryState.NOT_DISPATCHED
            else -> null
          }
        val rawRecord =
          ClientPolicyRecord(
            mac = norm,
            label = item.optString("label", ""),
            detectedName = item.optString("detectedName", "").takeIf { it.isNotBlank() && it != "null" },
            desiredSharing = sharing,
            policyVersion = version,
            desiredReason = reason,
            policyMode = migratedMode,
            policyTimeMinutes = pTime,
            policyQuotaMb = pQuota,
            bonusCreditMinutes = item.optInt("bonusCreditMinutes", 0).coerceAtLeast(0),
            bonusCreditMb = item.optLong("bonusCreditMb", 0L).coerceAtLeast(0L),
            expiresAtMs = if (item.isNull("expiresAtMs")) null else item.optLong("expiresAtMs"),
            quotaStartBytes = if (item.isNull("quotaStartBytes")) null else item.optLong("quotaStartBytes"),
            lastKnownTotalBytes = if (item.isNull("lastKnownTotalBytes")) null else item.optLong("lastKnownTotalBytes"),
            accumulatedBytesBeforeReset = item.optLong("accumulatedBytesBeforeReset", 0L).coerceAtLeast(0L),
            lastRawCounterBytes = if (item.isNull("lastRawCounterBytes")) null else item.optLong("lastRawCounterBytes"),
            counterResetCount = item.optInt("counterResetCount", 0).coerceAtLeast(0),
            isExpired = item.optBoolean("isExpired", false),
            expiredReason = item.optString("expiredReason", "").takeIf { it.isNotBlank() && it != "null" },
            creditRenewalCount = item.optInt("creditRenewalCount", 0),
            updatedAtMs = item.optLong("updatedAtMs", 0L),
            pauseReasons = parsedPauseReasons,
            lastCounterSource = item.optString("lastCounterSource", "").takeIf { it.isNotBlank() && it != "null" },
            discontinuityCount = item.optInt("discontinuityCount", 0).coerceAtLeast(0),
            offlineResumePending = migratedOfflinePending,
            lastResumeAttemptMs = if (item.isNull("lastResumeAttemptMs")) null else item.optLong("lastResumeAttemptMs"),
            activeScheduleIds = activeScheduleIds,
            pendingNativeAction = migratedPendingAction,
            pendingActionVersion =
              item.optLong("pendingActionVersion", if (migratedPendingAction != null) version else 0L).coerceAtLeast(0L),
            pendingActionOpId = item.optString("pendingActionOpId", "").takeIf { it.isNotBlank() && it != "null" },
            pendingActionAttempts = item.optInt("pendingActionAttempts", 0).coerceAtLeast(0),
            pendingActionNextRetryAtMs =
              if (item.isNull("pendingActionNextRetryAtMs")) null else item.optLong("pendingActionNextRetryAtMs"),
            pendingActionHalted = item.optBoolean("pendingActionHalted", false),
            pendingActionReason =
              item.optString("pendingActionReason", "").takeIf { it.isNotBlank() && it != "null" }
                ?: if (rawPendingAction == null && migratedPendingAction == "RESUME") "legacy_offline_resume_pending" else null,
            pendingActionDeliveryState = migratedDeliveryState,
            lastReleaseOutcome = parsedLastReleaseOutcome,
            lastReleaseOutcomeAtMs = parsedLastReleaseOutcomeAtMs,
            lastReleaseOpId = parsedLastReleaseOpId,
            lastReleasePolicyVersion = parsedLastReleasePolicyVersion,
          )
        map[norm] = syncDerivedFlags(rawRecord, respectEmptyPauseReasons = reasonsArr != null)
      }
      return map
    }

    internal fun serializePoliciesJson(map: Map<String, ClientPolicyRecord>): String {
      val root = JSONObject()
      map.forEach { (mac, rawRec) ->
        val rec = syncDerivedFlags(rawRec)
        root.put(
          mac,
          JSONObject()
            .put("mac", rec.mac)
            .put("label", rec.label)
            .put("detectedName", rec.detectedName ?: JSONObject.NULL)
            .put("desiredSharing", rec.desiredSharing.name)
            .put("policyVersion", rec.policyVersion)
            .put("desiredReason", rec.desiredReason)
            .put("policyMode", rec.policyMode.name)
            .put("policyTimeMinutes", rec.policyTimeMinutes ?: JSONObject.NULL)
            .put("policyQuotaMb", rec.policyQuotaMb ?: JSONObject.NULL)
            .put("bonusCreditMinutes", rec.bonusCreditMinutes)
            .put("bonusCreditMb", rec.bonusCreditMb)
            .put("expiresAtMs", rec.expiresAtMs ?: JSONObject.NULL)
            .put("quotaStartBytes", rec.quotaStartBytes ?: JSONObject.NULL)
            .put("lastKnownTotalBytes", rec.lastKnownTotalBytes ?: JSONObject.NULL)
            .put("accumulatedBytesBeforeReset", rec.accumulatedBytesBeforeReset)
            .put("lastRawCounterBytes", rec.lastRawCounterBytes ?: JSONObject.NULL)
            .put("counterResetCount", rec.counterResetCount)
            .put("isExpired", rec.isExpired)
            .put("expiredReason", rec.expiredReason ?: JSONObject.NULL)
            .put("creditRenewalCount", rec.creditRenewalCount)
            .put("updatedAtMs", rec.updatedAtMs)
            .put("pauseReasons", JSONArray(rec.pauseReasons.map { it.name }))
            .put("lastCounterSource", rec.lastCounterSource ?: JSONObject.NULL)
            .put("discontinuityCount", rec.discontinuityCount)
            .put("offlineResumePending", rec.offlineResumePending)
            .put("lastResumeAttemptMs", rec.lastResumeAttemptMs ?: JSONObject.NULL)
            .put("activeScheduleIds", JSONArray(rec.activeScheduleIds))
            .put("pendingNativeAction", rec.pendingNativeAction ?: JSONObject.NULL)
            .put("pendingActionVersion", rec.pendingActionVersion)
            .put("pendingActionOpId", rec.pendingActionOpId ?: JSONObject.NULL)
            .put("pendingActionAttempts", rec.pendingActionAttempts)
            .put("pendingActionNextRetryAtMs", rec.pendingActionNextRetryAtMs ?: JSONObject.NULL)
            .put("pendingActionHalted", rec.pendingActionHalted)
            .put("pendingActionReason", rec.pendingActionReason ?: JSONObject.NULL)
            .put("pendingActionDeliveryState", rec.pendingActionDeliveryState ?: JSONObject.NULL)
            .put("lastReleaseOutcome", rec.lastReleaseOutcome ?: JSONObject.NULL)
            .put("lastReleaseOutcomeAtMs", rec.lastReleaseOutcomeAtMs ?: JSONObject.NULL)
            .put("lastReleaseOpId", rec.lastReleaseOpId ?: JSONObject.NULL)
            .put("lastReleasePolicyVersion", rec.lastReleasePolicyVersion ?: JSONObject.NULL),
        )
      }
      return root.toString()
    }
  }
}
