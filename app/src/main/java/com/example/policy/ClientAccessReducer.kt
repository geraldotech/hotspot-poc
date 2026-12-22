package com.example.policy

import com.example.model.AssociationState
import com.example.model.ClientOperationalStatus
import com.example.model.EnforcementVerdict
import com.example.model.NativeApiCallStatus
import com.example.model.NativeEnforcementState
import com.example.model.OperationStatus
import com.example.model.PauseObservedState
import com.example.model.PauseReason
import com.example.model.SharingAuthState
import com.example.model.TestClient

/**
 * Durable delivery states for pending native Pause/Resume writes.
 * Kept separate from Wi-Fi association (`offlineResumePending`) and presentation labels.
 */
object PendingActionDeliveryState {
  const val NOT_DISPATCHED = "NOT_DISPATCHED"
  const val DISPATCHED_UNVERIFIED = "DISPATCHED_UNVERIFIED"
  const val CONFIRMED = "CONFIRMED"
  const val FAILED = "FAILED"
  const val LEGACY_AMBIGUOUS = "LEGACY_AMBIGUOUS"
}

/**
 * Durable outcome evidence for the most recent completed release attempt.
 */
object ReleaseOutcomeCode {
  const val APPLIED_UNVERIFIED = "APPLIED_UNVERIFIED"
  const val CONFIRMED_ACTIVE = "CONFIRMED_ACTIVE"
  const val STILL_PAUSED = "STILL_PAUSED"
  const val FAILED = "FAILED"
  const val OFFLINE_QUEUED = "OFFLINE_QUEUED"
  const val LEGACY_AMBIGUOUS = "LEGACY_AMBIGUOUS"
}

/**
 * Single authoritative decision produced by [ClientAccessReducer] and shared across
 * REST API v1, Jetpack Compose UI, and the embedded web dashboard.
 */
data class ClientAccessPresentation(
  val releaseState: String,
  val statusLabel: String,
  val statusTone: String, // "ok" | "warn" | "err" | "pending" | "neutral"
  val detailNote: String,
  val actionLabel: String,
  val actionOp: String, // "pause" | "resume" | "allow_reconnect" | "retry_release" | "none"
  val actionDisabled: Boolean,
  val secondaryRecoveryLabel: String? = null,
  val secondaryRecoveryOp: String? = null,
  val retryReleaseAllowed: Boolean,
  val operationInFlight: Boolean,
  val attentionRequired: Boolean,
  val suppressConflictingActions: Boolean,
  val showReleaseWarningBanner: Boolean,
  val warningBannerText: String? = null,
  val operationalStatus: ClientOperationalStatus,
  val nativeStateNote: String,
)

data class ClientAccessInput(
  val isAssociated: Boolean,
  val desiredSharing: SharingAuthState,
  val pauseReasons: Set<PauseReason>,
  val operationInFlight: Boolean,
  val inFlightDirectionPause: Boolean,
  val apiStatus: NativeApiCallStatus,
  val pauseState: PauseObservedState,
  val enforcementVerdict: EnforcementVerdict,
  val operationStatus: OperationStatus,
  val offlineResumePending: Boolean,
  val pendingNativeAction: String?,
  val pendingActionDeliveryState: String?,
  val pendingActionHalted: Boolean,
  val pendingActionReason: String?,
  val lastReleaseOutcome: String?,
  val canInvokePause: Boolean,
  val customFailureNote: String? = null,
)

/**
 * Pure priority-ordered reducer for client sharing access status, warnings, and actions.
 *
 * Priority order:
 * 1. Operation currently in flight or inside its bounded verification window
 * 2. Effective hold remains (MANUAL_PAUSE, SCHEDULE, ADMIN_HOLD, DATA_QUOTA_EXHAUSTED, TIME_LIMIT_EXPIRED)
 * 3. Offline with genuine undelivered release intent
 * 4. Online, fresh trusted paused=false
 * 5. Online, fresh stable paused=true despite ALLOW
 * 6. Definite invocation failure, bridge unavailable, or permission denied
 * 7. Online, call succeeded, no reliable bit or contradiction after bounded checks (Allowed by policy)
 * 8. Online, default ALLOW, no evidence of a pause (Allowed by policy)
 */
object ClientAccessReducer {

  fun reduce(input: ClientAccessInput): ClientAccessPresentation {
    val hasEffectiveHold =
      input.desiredSharing == SharingAuthState.PAUSED || input.pauseReasons.isNotEmpty()
    val delivery = input.pendingActionDeliveryState
    val isDispatchedUnverified =
      delivery == PendingActionDeliveryState.DISPATCHED_UNVERIFIED ||
        input.lastReleaseOutcome == ReleaseOutcomeCode.APPLIED_UNVERIFIED
    val isLegacyAmbiguous =
      delivery == PendingActionDeliveryState.LEGACY_AMBIGUOUS

    // 1. Current operation is in flight or inside its bounded verification window
    if (input.operationInFlight) {
      val label = if (input.inFlightDirectionPause) "Pausing…" else "Resuming…"
      val opStatus =
        if (input.inFlightDirectionPause) ClientOperationalStatus.PAUSE_REQUESTED
        else ClientOperationalStatus.RESUME_REQUESTED
      return ClientAccessPresentation(
        releaseState = if (input.inFlightDirectionPause) "PAUSING" else "RESUMING",
        statusLabel = label,
        statusTone = "pending",
        detailNote = "Waiting for bounded native confirmation.",
        actionLabel = label,
        actionOp = "none",
        actionDisabled = true,
        retryReleaseAllowed = false,
        operationInFlight = true,
        attentionRequired = false,
        suppressConflictingActions = true,
        showReleaseWarningBanner = false,
        warningBannerText = null,
        operationalStatus = opStatus,
        nativeStateNote = "Command in flight — duplicate and conflicting actions disabled.",
      )
    }

    // 2. Manual, schedule, quota, time, or admin hold remains
    if (hasEffectiveHold) {
      val reasonsText =
        if (input.pauseReasons.isEmpty()) "Paused"
        else input.pauseReasons.joinToString(", ") { it.label }
      val nativeConfirmedPaused = input.pauseState == PauseObservedState.PAUSED_VERIFIED
      val contradictionNotPaused =
        input.isAssociated &&
          (input.pauseState == PauseObservedState.NATIVE_NOT_PAUSED ||
            input.pauseState == PauseObservedState.SHARING_ACTIVE)
      val apiFailed =
        input.apiStatus == NativeApiCallStatus.CALL_FAILED ||
          input.apiStatus == NativeApiCallStatus.PERMISSION_DENIED ||
          input.apiStatus == NativeApiCallStatus.UNAVAILABLE

      val canResumeOnline = input.canInvokePause
      val canResume = if (!input.isAssociated) true else canResumeOnline

      return when {
        contradictionNotPaused ->
          ClientAccessPresentation(
            releaseState = "PAUSE_MISMATCH",
            statusLabel = "Active on Samsung",
            statusTone = "err",
            detailNote = "Policy requires pause ($reasonsText), but platform reports active.",
            actionLabel = if (!input.isAssociated) "Allow Reconnect" else "Resume Sharing",
            actionOp = if (!input.isAssociated) "allow_reconnect" else "resume",
            actionDisabled = !canResume,
            retryReleaseAllowed = false,
            operationInFlight = false,
            attentionRequired = true,
            suppressConflictingActions = false,
            showReleaseWarningBanner = false,
            warningBannerText = null,
            operationalStatus = ClientOperationalStatus.FAILED,
            nativeStateNote = input.customFailureNote
              ?: "Platform telemetry still reports active while desired access is PAUSE ($reasonsText).",
          )
        apiFailed ->
          ClientAccessPresentation(
            releaseState = "PAUSE_FAILED",
            statusLabel =
              when (input.apiStatus) {
                NativeApiCallStatus.PERMISSION_DENIED -> "Permission denied"
                NativeApiCallStatus.UNAVAILABLE -> "Service unavailable"
                else -> "Pause failed"
              },
            statusTone = "err",
            detailNote = input.customFailureNote ?: "Could not apply native pause ($reasonsText).",
            actionLabel = if (!input.isAssociated) "Allow Reconnect" else "Resume Sharing",
            actionOp = if (!input.isAssociated) "allow_reconnect" else "resume",
            actionDisabled = !canResume,
            retryReleaseAllowed = false,
            operationInFlight = false,
            attentionRequired = true,
            suppressConflictingActions = false,
            showReleaseWarningBanner = false,
            warningBannerText = null,
            operationalStatus = ClientOperationalStatus.FAILED,
            nativeStateNote = input.customFailureNote ?: "Native pause call failed ($reasonsText).",
          )
        nativeConfirmedPaused ->
          ClientAccessPresentation(
            releaseState = "PAUSED_CONFIRMED",
            statusLabel = "Paused",
            statusTone = "warn",
            detailNote = reasonsText,
            actionLabel = if (!input.isAssociated) "Allow Reconnect" else "Resume Sharing",
            actionOp = if (!input.isAssociated) "allow_reconnect" else "resume",
            actionDisabled = !canResume,
            retryReleaseAllowed = false,
            operationInFlight = false,
            attentionRequired = false,
            suppressConflictingActions = false,
            showReleaseWarningBanner = false,
            warningBannerText = null,
            operationalStatus = ClientOperationalStatus.PAUSE_APPLIED_VERIFIED,
            nativeStateNote = "Confirmed paused via Samsung Pause Sharing.",
          )
        else ->
          ClientAccessPresentation(
            releaseState = if (input.isAssociated) "PAUSED_UNVERIFIED" else "PAUSED_OFFLINE",
            statusLabel = "Paused",
            statusTone = "warn",
            detailNote =
              if (!input.isAssociated) "$reasonsText · Offline"
              else "$reasonsText · native state unavailable",
            actionLabel = if (!input.isAssociated) "Allow Reconnect" else "Resume Sharing",
            actionOp = if (!input.isAssociated) "allow_reconnect" else "resume",
            actionDisabled = !canResume,
            retryReleaseAllowed = false,
            operationInFlight = false,
            attentionRequired = false,
            suppressConflictingActions = false,
            showReleaseWarningBanner = false,
            warningBannerText = null,
            operationalStatus = ClientOperationalStatus.PAUSED,
            nativeStateNote =
              if (!input.isAssociated) "Pause intent saved while offline; native state unconfirmed until association."
              else "Pause policy active; native pause telemetry unavailable.",
          )
      }
    }

    // All remaining rows assume ALLOW (no effective hold).

    val hasGenuineUndeliveredOfflineRelease =
      !input.isAssociated &&
        !isDispatchedUnverified &&
        !isLegacyAmbiguous &&
        (input.offlineResumePending || input.pendingNativeAction == "RESUME") &&
        (delivery == null || delivery == PendingActionDeliveryState.NOT_DISPATCHED || delivery == PendingActionDeliveryState.FAILED)

    // 3. Offline with genuine undelivered release
    if (hasGenuineUndeliveredOfflineRelease) {
      return ClientAccessPresentation(
        releaseState = "OFFLINE_RELEASE_PENDING",
        statusLabel = "Release pending · Offline",
        statusTone = "warn",
        detailNote = "Saved release intent will reconcile when the client reconnects.",
        actionLabel = "Retry Reconnect Release",
        actionOp = "allow_reconnect",
        actionDisabled = false,
        retryReleaseAllowed = true,
        operationInFlight = false,
        attentionRequired = true,
        suppressConflictingActions = false,
        showReleaseWarningBanner = true,
        warningBannerText = "Release pending · Offline — will reconcile on reconnect.",
        operationalStatus = ClientOperationalStatus.UNKNOWN,
        nativeStateNote = "Offline with undelivered release intent.",
      )
    }

    // 4. Online, fresh trusted paused=false
    if (input.isAssociated && input.pauseState == PauseObservedState.SHARING_ACTIVE) {
      return ClientAccessPresentation(
        releaseState = "CONFIRMED_ACTIVE",
        statusLabel = "Active",
        statusTone = "ok",
        detailNote = "Sharing active",
        actionLabel = "Pause access",
        actionOp = "pause",
        actionDisabled = !input.canInvokePause,
        retryReleaseAllowed = false,
        operationInFlight = false,
        attentionRequired = false,
        suppressConflictingActions = false,
        showReleaseWarningBanner = false,
        warningBannerText = null,
        operationalStatus = ClientOperationalStatus.ACTIVE,
        nativeStateNote = "Confirmed active via Samsung Pause Sharing.",
      )
    }

    // 5. Online, fresh stable paused=true despite ALLOW
    if (input.isAssociated && input.pauseState == PauseObservedState.PAUSED_VERIFIED) {
      return ClientAccessPresentation(
        releaseState = "STILL_PAUSED",
        statusLabel = "Still paused on Samsung",
        statusTone = "err",
        detailNote = "Desired access is Allow, but Samsung telemetry still reports Paused.",
        actionLabel = "Retry release",
        actionOp = "retry_release",
        actionDisabled = !input.canInvokePause,
        retryReleaseAllowed = input.canInvokePause,
        operationInFlight = false,
        attentionRequired = true,
        suppressConflictingActions = false,
        showReleaseWarningBanner = true,
        warningBannerText = "Still paused on Samsung — desired access is Allow.",
        operationalStatus = ClientOperationalStatus.FAILED,
        nativeStateNote = "Desired ALLOW, but Samsung telemetry still reports PAUSED.",
      )
    }

    // 6. Definite invocation failure, bridge unavailable, or permission denied
    val isDefiniteFailure =
      input.apiStatus == NativeApiCallStatus.PERMISSION_DENIED ||
        input.apiStatus == NativeApiCallStatus.CALL_FAILED ||
        input.apiStatus == NativeApiCallStatus.UNAVAILABLE ||
        input.pauseState == PauseObservedState.PERMISSION_DENIED ||
        input.pauseState == PauseObservedState.FAILED

    if (isDefiniteFailure) {
      val (label, note, retryAllowed) =
        when {
          input.apiStatus == NativeApiCallStatus.PERMISSION_DENIED ||
            input.pauseState == PauseObservedState.PERMISSION_DENIED ->
            Triple(
              "Permission denied",
              input.customFailureNote ?: "Shizuku permission denied while updating native Pause Sharing.",
              false,
            )
          input.apiStatus == NativeApiCallStatus.UNAVAILABLE ->
            Triple(
              "Waiting for Shizuku",
              input.customFailureNote ?: "Native Pause Sharing service unavailable.",
              false,
            )
          else ->
            Triple(
              "Release failed",
              input.customFailureNote ?: "Native release call failed.",
              input.canInvokePause,
            )
        }
      return ClientAccessPresentation(
        releaseState =
          when {
            input.apiStatus == NativeApiCallStatus.PERMISSION_DENIED -> "PERMISSION_DENIED"
            input.apiStatus == NativeApiCallStatus.UNAVAILABLE -> "SERVICE_UNAVAILABLE"
            else -> "RELEASE_FAILED"
          },
        statusLabel = label,
        statusTone = "err",
        detailNote = note,
        actionLabel = if (retryAllowed) "Retry release" else "Pause access",
        actionOp = if (retryAllowed) "retry_release" else "pause",
        actionDisabled = if (retryAllowed) !input.canInvokePause else !input.canInvokePause,
        retryReleaseAllowed = retryAllowed,
        operationInFlight = false,
        attentionRequired = true,
        suppressConflictingActions = false,
        showReleaseWarningBanner = retryAllowed,
        warningBannerText = if (retryAllowed) note else null,
        operationalStatus = ClientOperationalStatus.FAILED,
        nativeStateNote = note,
      )
    }

    // 7. Online, call succeeded, no reliable bit or contradiction after bounded checks
    val callSucceededUnverified =
      input.isAssociated &&
        (input.apiStatus == NativeApiCallStatus.CALL_SUCCEEDED ||
          isDispatchedUnverified ||
          input.pauseState == PauseObservedState.CALL_SUCCEEDED_PAUSE_UNVERIFIED ||
          input.enforcementVerdict == EnforcementVerdict.APPLIED_UNVERIFIED)

    if (callSucceededUnverified) {
      return ClientAccessPresentation(
        releaseState = "APPLIED_UNVERIFIED",
        statusLabel = "Allowed by policy",
        statusTone = "ok",
        detailNote = "Native state unavailable",
        actionLabel = "Pause access",
        actionOp = "pause",
        actionDisabled = !input.canInvokePause,
        secondaryRecoveryLabel = if (isLegacyAmbiguous) "Re-check / send release" else null,
        secondaryRecoveryOp = if (isLegacyAmbiguous) "retry_release" else null,
        retryReleaseAllowed = false,
        operationInFlight = false,
        attentionRequired = false,
        suppressConflictingActions = false,
        showReleaseWarningBanner = false,
        warningBannerText = null,
        operationalStatus = ClientOperationalStatus.UNKNOWN,
        nativeStateNote = "Command sent online; native pause bit unavailable after bounded checks.",
      )
    }

    // 7b. Ambiguous legacy flags (missing delivery evidence, not a verified failure or offline pending)
    if (isLegacyAmbiguous && input.isAssociated) {
      return ClientAccessPresentation(
        releaseState = "LEGACY_AMBIGUOUS",
        statusLabel = "Allowed by policy",
        statusTone = "ok",
        detailNote = "Legacy release state · passive checks active",
        actionLabel = "Pause access",
        actionOp = "pause",
        actionDisabled = !input.canInvokePause,
        secondaryRecoveryLabel = if (input.canInvokePause) "Send release" else null,
        secondaryRecoveryOp = if (input.canInvokePause) "retry_release" else null,
        retryReleaseAllowed = false,
        operationInFlight = false,
        attentionRequired = false,
        suppressConflictingActions = false,
        showReleaseWarningBanner = false,
        warningBannerText = null,
        operationalStatus = ClientOperationalStatus.UNKNOWN,
        nativeStateNote = "Previous version left ambiguous release flags; no automatic unpause performed.",
      )
    }

    // 8. Online (or offline with no undelivered release), default ALLOW, no evidence of a pause
    return ClientAccessPresentation(
      releaseState = if (input.isAssociated) "ALLOWED_DEFAULT" else "OFFLINE_ALLOWED",
      statusLabel = if (input.isAssociated) "Allowed by policy" else "Allowed · Offline",
      statusTone = if (input.isAssociated) "ok" else "neutral",
      detailNote = if (input.isAssociated) "No active restriction" else "Offline — no pending release",
      actionLabel = "Pause access",
      actionOp = "pause",
      actionDisabled = !input.canInvokePause && input.isAssociated,
      retryReleaseAllowed = false,
      operationInFlight = false,
      attentionRequired = false,
      suppressConflictingActions = false,
      showReleaseWarningBanner = false,
      warningBannerText = null,
      operationalStatus = ClientOperationalStatus.UNKNOWN,
      nativeStateNote =
        if (input.isAssociated) "Allowed by policy; no pause evidence observed."
        else "Offline with no pending release intent.",
    )
  }

  fun fromClient(
    client: TestClient,
    canInvokePause: Boolean = true,
  ): ClientAccessPresentation {
    client.accessPresentation?.let { existing ->
      return existing
    }
    val pol = client.policyRecord
    val reasons = pol?.effectivePauseReasons ?: emptySet()
    val inFlight = client.operationInFlight || client.operationalStatus.isInFlightRequest
    val inFlightPause =
      client.operationalStatus == ClientOperationalStatus.PAUSE_REQUESTED ||
        client.operationalStatus == ClientOperationalStatus.APPLYING_PAUSE ||
        (inFlight && client.desiredSharing == SharingAuthState.PAUSED)
    return reduce(
      ClientAccessInput(
        isAssociated = client.isCurrentlyAssociated,
        desiredSharing = client.desiredSharing,
        pauseReasons = reasons,
        operationInFlight = inFlight,
        inFlightDirectionPause = inFlightPause,
        apiStatus = client.nativeApiCallStatus,
        pauseState = client.pauseState,
        enforcementVerdict = client.enforcementVerdict,
        operationStatus = client.pauseOperationStatus,
        offlineResumePending = client.offlineResumePending,
        pendingNativeAction = client.pendingNativeAction,
        pendingActionDeliveryState = client.pendingActionDeliveryState ?: pol?.pendingActionDeliveryState,
        pendingActionHalted = client.pendingActionHalted,
        pendingActionReason = client.pendingActionReason,
        lastReleaseOutcome = client.lastReleaseOutcome ?: pol?.lastReleaseOutcome,
        canInvokePause = canInvokePause,
        customFailureNote = client.pauseNote.takeIf { it.isNotBlank() },
      )
    )
  }
}
