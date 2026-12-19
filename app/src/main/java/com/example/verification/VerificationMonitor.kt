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

data class ReadbackSample(
  val elapsedMs: Long,
  val observedAtMs: Long,
  val associated: Boolean,
  val platformPaused: Boolean?,
  val totalBytes: Long?,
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
  val observedAtMs: Long = System.currentTimeMillis(),
  val summary: String,
  val samples: List<ReadbackSample> = emptyList(),
)

class VerificationMonitor(
  private val observationWindowMs: Long = 5_000L,
  private val pollIntervalMs: Long = 500L,
  private val monotonicClockMs: () -> Long = { System.nanoTime() / 1_000_000L },
  private val delayFn: suspend (Long) -> Unit = { ms -> if (ms > 0L) delay(ms) },
  private val readbackScheduleMs: List<Long> = listOf(0L, 500L, 1_000L, 2_000L, 5_000L),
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
   * Evaluates independent connectivity and native readback evidence for Pause Sharing without
   * treating Wi-Fi disconnection as automatic API failure or as proof of native enforcement.
   */
  suspend fun verifyPauseSharing(
    targetMac: String,
    pause: Boolean,
    otherPreviouslyAssociatedMacs: Set<String>,
    pollSnapshot: suspend () -> ObservationSnapshot,
  ): PauseVerificationOutcome {
    val normalizedTarget = targetMac.lowercase()
    val startMonoMs = monotonicClockMs()
    val deadlineMonoMs = startMonoMs + observationWindowMs.coerceAtLeast(0L)
    val effectiveOffsets =
      readbackScheduleMs
        .filter { it >= 0L && it <= observationWindowMs.coerceAtLeast(0L) }
        .distinct()
        .sorted()
        .ifEmpty { listOf(0L) }

    val samples = mutableListOf<ReadbackSample>()
    var lastSnapshot = pollSnapshot()
    var initialBytes = lastSnapshot.totalBytesByMac[normalizedTarget]
    var prevBytes = initialBytes
    var hotspotContinuous = lastSnapshot.hotspotState == HotspotRuntimeState.RUNNING
    var wifiContinuous = lastSnapshot.associatedMacs.contains(normalizedTarget)
    var nativePausedObservedAtMs: Long? =
      if (pause && lastSnapshot.platformPausedByMac[normalizedTarget] == true) lastSnapshot.observedAtMs else null
    var trafficStallObservedAtMs: Long? = null

    fun recordSample(snap: ObservationSnapshot) {
      val pausedNow = snap.platformPausedByMac[normalizedTarget]
      val assocNow = snap.associatedMacs.contains(normalizedTarget)
      val bytesNow = snap.totalBytesByMac[normalizedTarget]
      samples.add(
        ReadbackSample(
          elapsedMs = (monotonicClockMs() - startMonoMs).coerceAtLeast(0L),
          observedAtMs = snap.observedAtMs,
          associated = assocNow,
          platformPaused = pausedNow,
          totalBytes = bytesNow,
        )
      )
      if (snap.hotspotState != HotspotRuntimeState.RUNNING) hotspotContinuous = false
      if (!assocNow) wifiContinuous = false
      if (pause && pausedNow == true && nativePausedObservedAtMs == null) {
        nativePausedObservedAtMs = snap.observedAtMs
      }
      if (initialBytes == null && bytesNow != null) initialBytes = bytesNow
      val previousBytes = prevBytes
      if (pause && bytesNow != null && previousBytes != null) {
        if (bytesNow == previousBytes && trafficStallObservedAtMs == null) {
          trafficStallObservedAtMs = snap.observedAtMs
        } else if (bytesNow > previousBytes) {
          trafficStallObservedAtMs = null
        }
      }
      prevBytes = bytesNow
    }

    recordSample(lastSnapshot)

    // Stop early once trusted native readback confirms the desired state; otherwise follow
    // the monotonic deadline backoff schedule (0, 0.5, 1, 2, 5s).
    var confirmedNow = lastSnapshot.platformPausedByMac[normalizedTarget] == pause
    for (offsetMs in effectiveOffsets) {
      if (offsetMs == 0L) continue
      if (confirmedNow) break
      val nowMono = monotonicClockMs()
      if (nowMono >= deadlineMonoMs) break
      val targetMono = (startMonoMs + offsetMs).coerceAtMost(deadlineMonoMs)
      val waitMs = (targetMono - nowMono).coerceAtLeast(0L)
      if (waitMs > 0L) delayFn(waitMs)
      lastSnapshot = pollSnapshot()
      recordSample(lastSnapshot)
      confirmedNow = lastSnapshot.platformPausedByMac[normalizedTarget] == pause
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
    val isCurrentlyAssociated = lastSnapshot.associatedMacs.contains(normalizedTarget)

    val connectivityStatus =
      when {
        !isCurrentlyAssociated || !wifiContinuous -> ConnectivityVerificationStatus.WIFI_DISCONNECTED
        bytesDelta == null -> ConnectivityVerificationStatus.WIFI_ASSOCIATED_COUNTER_UNAVAILABLE
        bytesDelta > 0L -> ConnectivityVerificationStatus.WIFI_ASSOCIATED_TRAFFIC_FLOWING
        else -> ConnectivityVerificationStatus.WIFI_ASSOCIATED_TRAFFIC_IDLE
      }

    return when {
      // Case 1: Native readback explicitly confirms PAUSED (works whether online or disconnected).
      pause && platformPaused == true ->
        PauseVerificationOutcome(
          finalState = PauseObservedState.PAUSED_VERIFIED,
          operationStatus = OperationStatus.VERIFIED,
          connectivityStatus = connectivityStatus,
          enforcementVerdict = EnforcementVerdict.VERIFIED_PAUSED,
          wifiStayedConnected = wifiContinuous && isCurrentlyAssociated,
          unrelatedClientIntact = unrelatedIntact,
          hotspotContinuedRunning = hotspotContinuous,
          platformConfirmedPaused = true,
          observedTrafficBytesDelta = bytesDelta,
          nativePausedObservedAtMs = nativePausedObservedAtMs,
          trafficStallObservedAtMs = trafficStallObservedAtMs,
          observedAtMs = lastSnapshot.observedAtMs,
          summary =
            if (wifiContinuous && isCurrentlyAssociated) {
              "Verified: $normalizedTarget remained Wi-Fi connected and platform reported Sharing Paused" +
                (bytesDelta?.let { " (observed byte delta=$it B)." } ?: ".")
            } else {
              "Platform readback confirmed PAUSED for $normalizedTarget while client Wi-Fi association is offline."
            },
          samples = samples,
        )
      // Case 2: Native readback explicitly confirms ACTIVE after resume.
      !pause && platformPaused == false ->
        PauseVerificationOutcome(
          finalState = PauseObservedState.SHARING_ACTIVE,
          operationStatus = OperationStatus.VERIFIED,
          connectivityStatus = connectivityStatus,
          enforcementVerdict = EnforcementVerdict.VERIFIED_ACTIVE,
          wifiStayedConnected = wifiContinuous && isCurrentlyAssociated,
          unrelatedClientIntact = unrelatedIntact,
          hotspotContinuedRunning = hotspotContinuous,
          platformConfirmedPaused = false,
          observedTrafficBytesDelta = bytesDelta,
          nativePausedObservedAtMs = nativePausedObservedAtMs,
          trafficStallObservedAtMs = trafficStallObservedAtMs,
          observedAtMs = lastSnapshot.observedAtMs,
          summary =
            if (wifiContinuous && isCurrentlyAssociated) {
              "Verified: $normalizedTarget stayed Wi-Fi connected and platform reported Sharing Active."
            } else {
              "Platform readback confirmed Sharing Active for $normalizedTarget (client currently offline)."
            },
          samples = samples,
        )
      // Case 3: Client is offline/disconnected and native readback did not confirm the desired state.
      !isCurrentlyAssociated || !wifiContinuous ->
        PauseVerificationOutcome(
          finalState = PauseObservedState.UNVERIFIED_DISCONNECTED,
          operationStatus = OperationStatus.APPLIED,
          connectivityStatus = ConnectivityVerificationStatus.WIFI_DISCONNECTED,
          enforcementVerdict = EnforcementVerdict.APPLIED_UNVERIFIED,
          wifiStayedConnected = false,
          unrelatedClientIntact = unrelatedIntact,
          hotspotContinuedRunning = hotspotContinuous,
          platformConfirmedPaused = platformPaused,
          observedTrafficBytesDelta = bytesDelta,
          nativePausedObservedAtMs = nativePausedObservedAtMs,
          trafficStallObservedAtMs = trafficStallObservedAtMs,
          observedAtMs = lastSnapshot.observedAtMs,
          summary =
            if (pause) {
              "Policy saved and Pause Sharing invoked, but $normalizedTarget is Wi-Fi disconnected (platformPaused=$platformPaused); verification will resume on reconnect."
            } else {
              "Allowed intent persisted and Resume Sharing invoked while $normalizedTarget is offline (platformPaused=$platformPaused); waiting for client reconnect to confirm access."
            },
          samples = samples,
        )
      // Case 4: Client stayed connected on Wi-Fi, yet platform readback explicitly contradicts requested state.
      pause && platformPaused == false ->
        PauseVerificationOutcome(
          finalState = PauseObservedState.NATIVE_NOT_PAUSED,
          operationStatus = OperationStatus.APPLIED,
          connectivityStatus = connectivityStatus,
          enforcementVerdict = EnforcementVerdict.NOT_ENFORCED,
          wifiStayedConnected = true,
          unrelatedClientIntact = unrelatedIntact,
          hotspotContinuedRunning = hotspotContinuous,
          platformConfirmedPaused = false,
          observedTrafficBytesDelta = bytesDelta,
          nativePausedObservedAtMs = nativePausedObservedAtMs,
          trafficStallObservedAtMs = trafficStallObservedAtMs,
          observedAtMs = lastSnapshot.observedAtMs,
          summary =
            "Policy saved and API invoked, but platform readback for connected client $normalizedTarget still reports paused=false (contradiction).",
          samples = samples,
        )
      !pause && platformPaused == true ->
        PauseVerificationOutcome(
          finalState = PauseObservedState.PAUSED_VERIFIED,
          operationStatus = OperationStatus.APPLIED,
          connectivityStatus = connectivityStatus,
          enforcementVerdict = EnforcementVerdict.NOT_ENFORCED,
          wifiStayedConnected = true,
          unrelatedClientIntact = unrelatedIntact,
          hotspotContinuedRunning = hotspotContinuous,
          platformConfirmedPaused = true,
          observedTrafficBytesDelta = bytesDelta,
          nativePausedObservedAtMs = nativePausedObservedAtMs,
          trafficStallObservedAtMs = trafficStallObservedAtMs,
          observedAtMs = lastSnapshot.observedAtMs,
          summary =
            "Desired ALLOW saved and Resume invoked, but platform readback for $normalizedTarget still reports paused=true; check Samsung Hotspot UI.",
          samples = samples,
        )
      // Case 5: Client stayed connected on Wi-Fi and platform getter is unavailable / null.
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
          observedAtMs = lastSnapshot.observedAtMs,
          summary =
            "API call applied and $normalizedTarget stayed Wi-Fi connected (hotspot intact=$hotspotContinuous), " +
              "telemetry paused=$platformPaused (expected=$pause, byteDelta=${bytesDelta ?: "?"} B); verification deferred.",
          samples = samples,
        )
    }
  }
}
