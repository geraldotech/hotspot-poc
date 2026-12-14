package com.example.verification

import com.example.model.ConnectivityVerificationStatus
import com.example.model.EnforcementVerdict
import com.example.model.HotspotRuntimeState
import com.example.model.ObservedAccess
import com.example.model.OperationStatus
import com.example.model.PauseObservedState
import kotlinx.coroutines.delay

data class ObservationSnapshot(
  val associatedMacs: Set<String>,
  val blockedAttemptMacsSinceAction: Set<String>,
  val observedAtMs: Long,
  val hotspotState: HotspotRuntimeState = HotspotRuntimeState.RUNNING,
  val platformPausedByMac: Map<String, Boolean?> = emptyMap(),
  val totalBytesByMac: Map<String, Long?> = emptyMap(),
)

data class VerificationOutcome(
  val finalState: ObservedAccess,
  val operationStatus: OperationStatus,
  val stillAssociated: Boolean,
  val reconnectAllowed: Boolean?,
  val unrelatedClientIntact: Boolean,
  val hotspotContinuedRunning: Boolean,
  val summary: String,
)

data class PauseVerificationOutcome(
  val finalState: PauseObservedState,
  val operationStatus: OperationStatus,
  val connectivityStatus: ConnectivityVerificationStatus,
  val enforcementVerdict: EnforcementVerdict,
  val wifiStayedConnected: Boolean,
  val unrelatedClientIntact: Boolean,
  val hotspotContinuedRunning: Boolean,
  val platformConfirmedPaused: Boolean?,
  val observedTrafficBytesDelta: Long?,
  val nativePausedObservedAtMs: Long?,
  val trafficStallObservedAtMs: Long?,
  val summary: String,
)

class VerificationMonitor(
  private val observationWindowMs: Long = 10_000L,
  private val pollIntervalMs: Long = 500L,
) {

  suspend fun verifyBlock(
    targetMac: String,
    otherPreviouslyAssociatedMacs: Set<String>,
    pollSnapshot: suspend () -> ObservationSnapshot,
  ): VerificationOutcome {
    val normalizedTarget = targetMac.lowercase()
    val steps = (observationWindowMs / pollIntervalMs).toInt().coerceAtLeast(1)

    var lastSnapshot = pollSnapshot()
    var hotspotContinuous = lastSnapshot.hotspotState == HotspotRuntimeState.RUNNING
    var everDisassociated = !lastSnapshot.associatedMacs.contains(normalizedTarget)
    var sawRejoinAfterDisassoc = false
    var sawBlockedAttempt =
      lastSnapshot.blockedAttemptMacsSinceAction.contains(normalizedTarget)

    for (step in 1..steps) {
      delay(pollIntervalMs)
      lastSnapshot = pollSnapshot()
      if (lastSnapshot.hotspotState != HotspotRuntimeState.RUNNING) {
        hotspotContinuous = false
      }
      val associatedNow = lastSnapshot.associatedMacs.contains(normalizedTarget)
      if (!associatedNow) {
        everDisassociated = true
      } else if (everDisassociated) {
        sawRejoinAfterDisassoc = true
      }
      if (lastSnapshot.blockedAttemptMacsSinceAction.contains(normalizedTarget)) {
        sawBlockedAttempt = true
      }
      if (everDisassociated && sawBlockedAttempt && !associatedNow && step >= 4) {
        break
      }
    }

    val stillAssociated = lastSnapshot.associatedMacs.contains(normalizedTarget)
    val unrelatedIntact =
      otherPreviouslyAssociatedMacs.isEmpty() ||
        otherPreviouslyAssociatedMacs.all { lastSnapshot.associatedMacs.contains(it.lowercase()) }

    return when {
      stillAssociated ->
        VerificationOutcome(
          finalState = ObservedAccess.NOT_ENFORCED,
          operationStatus = OperationStatus.FAILED,
          stillAssociated = true,
          reconnectAllowed = true,
          unrelatedClientIntact = unrelatedIntact,
          hotspotContinuedRunning = hotspotContinuous,
          summary =
            if (sawRejoinAfterDisassoc) {
              "Client $normalizedTarget disassociated briefly but rejoined. Rule NOT enforced."
            } else {
              "Config persisted in blockedClientList, but $normalizedTarget remained associated after ${observationWindowMs / 1000}s (immediate force-disconnect unsupported or ignored by firmware; test reconnect to verify future-connection blocking)."
            },
        )
      sawBlockedAttempt ->
        VerificationOutcome(
          finalState = ObservedAccess.BLOCKED_VERIFIED,
          operationStatus = OperationStatus.VERIFIED,
          stillAssociated = false,
          reconnectAllowed = false,
          unrelatedClientIntact = unrelatedIntact,
          hotspotContinuedRunning = hotspotContinuous,
          summary =
            "Verified: $normalizedTarget disconnected and reconnection attempt was rejected by SoftAP.",
        )
      else ->
        VerificationOutcome(
          finalState = ObservedAccess.CALL_SUCCEEDED_ENFORCEMENT_UNVERIFIED,
          operationStatus = OperationStatus.APPLIED,
          stillAssociated = false,
          reconnectAllowed = null,
          unrelatedClientIntact = unrelatedIntact,
          hotspotContinuedRunning = hotspotContinuous,
          summary =
            "$normalizedTarget is not associated after ${observationWindowMs / 1000}s; attempt reconnect from test client to confirm blockedClientList refusal.",
        )
    }
  }

  suspend fun verifyAllow(
    targetMac: String,
    otherPreviouslyAssociatedMacs: Set<String>,
    pollSnapshot: suspend () -> ObservationSnapshot,
  ): VerificationOutcome {
    val normalizedTarget = targetMac.lowercase()
    val steps = (observationWindowMs / pollIntervalMs).toInt().coerceAtLeast(1)

    var lastSnapshot = pollSnapshot()
    var hotspotContinuous = lastSnapshot.hotspotState == HotspotRuntimeState.RUNNING
    var associatedObserved = lastSnapshot.associatedMacs.contains(normalizedTarget)
    var sawBlockedAttempt =
      lastSnapshot.blockedAttemptMacsSinceAction.contains(normalizedTarget)

    for (step in 1..steps) {
      if (associatedObserved) break
      delay(pollIntervalMs)
      lastSnapshot = pollSnapshot()
      if (lastSnapshot.hotspotState != HotspotRuntimeState.RUNNING) {
        hotspotContinuous = false
      }
      if (lastSnapshot.associatedMacs.contains(normalizedTarget)) {
        associatedObserved = true
      }
      if (lastSnapshot.blockedAttemptMacsSinceAction.contains(normalizedTarget)) {
        sawBlockedAttempt = true
      }
    }

    val unrelatedIntact =
      otherPreviouslyAssociatedMacs.isEmpty() ||
        otherPreviouslyAssociatedMacs.all { lastSnapshot.associatedMacs.contains(it.lowercase()) }

    return when {
      sawBlockedAttempt ->
        VerificationOutcome(
          finalState = ObservedAccess.NOT_ENFORCED,
          operationStatus = OperationStatus.FAILED,
          stillAssociated = false,
          reconnectAllowed = false,
          unrelatedClientIntact = unrelatedIntact,
          hotspotContinuedRunning = hotspotContinuous,
          summary = "Allow call succeeded, but SoftAP still emitted blocked-client attempt for $normalizedTarget.",
        )
      associatedObserved ->
        VerificationOutcome(
          finalState = ObservedAccess.ALLOWED,
          operationStatus = OperationStatus.VERIFIED,
          stillAssociated = true,
          reconnectAllowed = true,
          unrelatedClientIntact = unrelatedIntact,
          hotspotContinuedRunning = hotspotContinuous,
          summary = "Verified: $normalizedTarget associated while other clients stayed connected.",
        )
      else ->
        VerificationOutcome(
          finalState = ObservedAccess.ALLOWED,
          operationStatus = OperationStatus.APPLIED,
          stillAssociated = false,
          reconnectAllowed = null,
          unrelatedClientIntact = unrelatedIntact,
          hotspotContinuedRunning = hotspotContinuous,
          summary = "Allow policy saved & applied; waiting for client $normalizedTarget to reconnect.",
        )
    }
  }

  /**
   * Observes asynchronous Pause Sharing transitions over bounded polls while capturing
   * `nativePausedObservedAtMs` and passive `trafficStallObservedAtMs` without fabricating enforcement.
   */
  suspend fun verifyPauseSharing(
    targetMac: String,
    pause: Boolean,
    otherPreviouslyAssociatedMacs: Set<String>,
    pollSnapshot: suspend () -> ObservationSnapshot,
  ): PauseVerificationOutcome {
    val normalizedTarget = targetMac.lowercase()
    val steps = (observationWindowMs / pollIntervalMs).toInt().coerceAtLeast(1).coerceAtMost(8)

    var lastSnapshot = pollSnapshot()
    val initialBytes = lastSnapshot.totalBytesByMac[normalizedTarget]
    var prevBytes = initialBytes
    var hotspotContinuous = lastSnapshot.hotspotState == HotspotRuntimeState.RUNNING
    var wifiContinuous = lastSnapshot.associatedMacs.contains(normalizedTarget)
    var nativePausedObservedAtMs: Long? =
      if (pause && lastSnapshot.platformPausedByMac[normalizedTarget] == true) lastSnapshot.observedAtMs else null
    var trafficStallObservedAtMs: Long? = null

    for (step in 1..steps) {
      delay(pollIntervalMs)
      lastSnapshot = pollSnapshot()
      if (lastSnapshot.hotspotState != HotspotRuntimeState.RUNNING) {
        hotspotContinuous = false
      }
      if (!lastSnapshot.associatedMacs.contains(normalizedTarget)) {
        wifiContinuous = false
      }
      val pausedNow = lastSnapshot.platformPausedByMac[normalizedTarget]
      if (pause && pausedNow == true && nativePausedObservedAtMs == null) {
        nativePausedObservedAtMs = lastSnapshot.observedAtMs
      }
      val bytesNow = lastSnapshot.totalBytesByMac[normalizedTarget]
      if (pause && bytesNow != null && prevBytes != null) {
        if (bytesNow == prevBytes && trafficStallObservedAtMs == null) {
          trafficStallObservedAtMs = lastSnapshot.observedAtMs
        } else if (bytesNow > prevBytes) {
          trafficStallObservedAtMs = null // Reset stall timestamp when traffic resumes
        }
      }
      prevBytes = bytesNow
    }

    val finalBytes = lastSnapshot.totalBytesByMac[normalizedTarget]
    val bytesDelta =
      if (initialBytes != null && finalBytes != null) {
        (finalBytes - initialBytes).coerceAtLeast(0L)
      } else {
        null
      }

    val unrelatedIntact =
      otherPreviouslyAssociatedMacs.isEmpty() ||
        otherPreviouslyAssociatedMacs.all { lastSnapshot.associatedMacs.contains(it.lowercase()) }
    val platformPaused = lastSnapshot.platformPausedByMac[normalizedTarget]

    val connectivityStatus =
      when {
        !wifiContinuous -> ConnectivityVerificationStatus.WIFI_DISCONNECTED
        bytesDelta == null -> ConnectivityVerificationStatus.WIFI_ASSOCIATED_COUNTER_UNAVAILABLE
        bytesDelta > 0L -> ConnectivityVerificationStatus.WIFI_ASSOCIATED_TRAFFIC_FLOWING
        else -> ConnectivityVerificationStatus.WIFI_ASSOCIATED_TRAFFIC_IDLE
      }

    return when {
      !wifiContinuous ->
        PauseVerificationOutcome(
          finalState = PauseObservedState.FAILED,
          operationStatus = OperationStatus.FAILED,
          connectivityStatus = connectivityStatus,
          enforcementVerdict = EnforcementVerdict.FAILED,
          wifiStayedConnected = false,
          unrelatedClientIntact = unrelatedIntact,
          hotspotContinuedRunning = hotspotContinuous,
          platformConfirmedPaused = platformPaused,
          observedTrafficBytesDelta = bytesDelta,
          nativePausedObservedAtMs = nativePausedObservedAtMs,
          trafficStallObservedAtMs = trafficStallObservedAtMs,
          summary = "Client $normalizedTarget lost Wi-Fi association during ${if (pause) "PAUSE" else "RESUME"}; Pause Sharing must preserve Wi-Fi.",
        )
      pause && platformPaused == true ->
        PauseVerificationOutcome(
          finalState = PauseObservedState.PAUSED_VERIFIED,
          operationStatus = OperationStatus.VERIFIED,
          connectivityStatus = connectivityStatus,
          enforcementVerdict = EnforcementVerdict.VERIFIED_PAUSED,
          wifiStayedConnected = true,
          unrelatedClientIntact = unrelatedIntact,
          hotspotContinuedRunning = hotspotContinuous,
          platformConfirmedPaused = true,
          observedTrafficBytesDelta = bytesDelta,
          nativePausedObservedAtMs = nativePausedObservedAtMs,
          trafficStallObservedAtMs = trafficStallObservedAtMs,
          summary = "Verified: $normalizedTarget remained Wi-Fi connected and platform reported Sharing Paused while other clients stayed unaffected" +
            (bytesDelta?.let { " (observed byte delta=$it B)." } ?: "."),
        )
      !pause && platformPaused == false ->
        PauseVerificationOutcome(
          finalState = PauseObservedState.SHARING_ACTIVE,
          operationStatus = OperationStatus.VERIFIED,
          connectivityStatus = connectivityStatus,
          enforcementVerdict = EnforcementVerdict.VERIFIED_ACTIVE,
          wifiStayedConnected = true,
          unrelatedClientIntact = unrelatedIntact,
          hotspotContinuedRunning = hotspotContinuous,
          platformConfirmedPaused = false,
          observedTrafficBytesDelta = bytesDelta,
          nativePausedObservedAtMs = nativePausedObservedAtMs,
          trafficStallObservedAtMs = trafficStallObservedAtMs,
          summary = "Verified: $normalizedTarget remained Wi-Fi connected and platform reported Sharing Active without reconnecting.",
        )
      else ->
        PauseVerificationOutcome(
          finalState = PauseObservedState.CALL_SUCCEEDED_PAUSE_UNVERIFIED,
          operationStatus = OperationStatus.APPLIED,
          connectivityStatus = connectivityStatus,
          enforcementVerdict = EnforcementVerdict.APPLIED_UNVERIFIED,
          wifiStayedConnected = true,
          unrelatedClientIntact = unrelatedIntact,
          hotspotContinuedRunning = hotspotContinuous,
          platformConfirmedPaused = platformPaused,
          observedTrafficBytesDelta = bytesDelta,
          nativePausedObservedAtMs = nativePausedObservedAtMs,
          trafficStallObservedAtMs = trafficStallObservedAtMs,
          summary =
            "API call applied and $normalizedTarget stayed Wi-Fi connected (hotspot intact=$hotspotContinuous), " +
              "telemetry paused=$platformPaused (expected=$pause, byteDelta=${bytesDelta ?: "?"} B); verify internet connectivity on client.",
        )
    }
  }
}
