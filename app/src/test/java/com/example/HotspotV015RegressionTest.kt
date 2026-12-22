package com.example

import com.example.data.ClientPolicyStore
import com.example.device.ApiDayAggregator
import com.example.device.HostAlertEvaluator
import com.example.device.HostDeviceDiagnostics
import com.example.device.HostHistoryRingBuffer
import com.example.device.HotspotUptimeTracker
import com.example.device.LiveTrafficRateTracker
import com.example.dns.ConfigOnlyDomainBackend
import com.example.dns.DnsSettings
import com.example.dns.DomainCapabilityProbeResult
import com.example.dns.DomainDropOrSkipReason
import com.example.dns.DomainEnforcementCoordinator
import com.example.dns.DomainEnforcementMode
import com.example.dns.DomainEnforcementStatus
import com.example.dns.DomainFilterEngine
import com.example.dns.DomainMatchMode
import com.example.dns.DomainNormalizer
import com.example.dns.DomainRuleScope
import com.example.dns.LocalDnsFilterServer
import com.example.dns.SamsungNativeDnsBackend
import com.example.dns.TestNetworkPlatformBridge
import com.example.dns.TestTunDomainBackend
import com.example.model.ClientPolicyRecord
import com.example.model.EnforcementVerdict
import com.example.model.HotspotRuntimeState
import com.example.model.NativeApiCallStatus
import com.example.model.OperationStatus
import com.example.model.PauseObservedState
import com.example.model.PauseReason
import com.example.model.SharingAuthState
import com.example.policy.ClientAccessInput
import com.example.policy.ClientAccessReducer
import com.example.policy.PendingActionDeliveryState
import com.example.policy.PolicyReconcileLogic
import com.example.policy.ReconcileDecision
import com.example.policy.ReleaseOutcomeCode
import com.example.server.DnsDomainRestHandler
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.util.TimeZone
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class HotspotV015RegressionTest {

  // =========================================================================
  // Workstream 1: Access / Release Reconciliation & Legacy Migration
  // =========================================================================

  @Test
  fun reducer_onlineReleaseWithNullReadback_showsAllowedByPolicy_noAttention() {
    val presentation =
      ClientAccessReducer.reduce(
        ClientAccessInput(
          isAssociated = true,
          desiredSharing = SharingAuthState.ACTIVE,
          pauseReasons = emptySet(),
          operationInFlight = false,
          inFlightDirectionPause = false,
          apiStatus = NativeApiCallStatus.CALL_SUCCEEDED,
          pauseState = PauseObservedState.CALL_SUCCEEDED_PAUSE_UNVERIFIED,
          enforcementVerdict = EnforcementVerdict.APPLIED_UNVERIFIED,
          operationStatus = OperationStatus.APPLIED,
          offlineResumePending = true,
          pendingNativeAction = "RESUME",
          pendingActionDeliveryState = PendingActionDeliveryState.DISPATCHED_UNVERIFIED,
          pendingActionHalted = true,
          pendingActionReason = null,
          lastReleaseOutcome = ReleaseOutcomeCode.APPLIED_UNVERIFIED,
          canInvokePause = true,
        )
      )
    assertEquals("Allowed by policy", presentation.statusLabel)
    assertEquals("Pause access", presentation.actionLabel)
    assertEquals("pause", presentation.actionOp)
    assertFalse("Must not flag attention for online unverified release", presentation.attentionRequired)
    assertFalse("Must not show Retry release", presentation.retryReleaseAllowed)
    assertEquals("Native state unavailable", presentation.detailNote)
    assertFalse("Must not claim confirmed active without readback", presentation.releaseState == "CONFIRMED_ACTIVE")
  }

  @Test
  fun reducer_contradictoryPausedReadback_requiresAttentionAndRetry() {
    val presentation =
      ClientAccessReducer.reduce(
        ClientAccessInput(
          isAssociated = true,
          desiredSharing = SharingAuthState.ACTIVE,
          pauseReasons = emptySet(),
          operationInFlight = false,
          inFlightDirectionPause = false,
          apiStatus = NativeApiCallStatus.CALL_SUCCEEDED,
          pauseState = PauseObservedState.PAUSED_VERIFIED,
          enforcementVerdict = EnforcementVerdict.NOT_ENFORCED,
          operationStatus = OperationStatus.FAILED,
          offlineResumePending = false,
          pendingNativeAction = "RESUME",
          pendingActionDeliveryState = PendingActionDeliveryState.FAILED,
          pendingActionHalted = false,
          pendingActionReason = null,
          lastReleaseOutcome = ReleaseOutcomeCode.STILL_PAUSED,
          canInvokePause = true,
        )
      )
    assertTrue(presentation.attentionRequired)
    assertTrue(presentation.retryReleaseAllowed)
    assertEquals("Retry release", presentation.actionLabel)
    assertEquals("retry_release", presentation.actionOp)
  }

  @Test
  fun reducer_inFlight_disablesActionAndSuppressesConflicts() {
    val presentation =
      ClientAccessReducer.reduce(
        ClientAccessInput(
          isAssociated = true,
          desiredSharing = SharingAuthState.ACTIVE,
          pauseReasons = emptySet(),
          operationInFlight = true,
          inFlightDirectionPause = false,
          apiStatus = NativeApiCallStatus.NOT_REQUESTED,
          pauseState = PauseObservedState.UNKNOWN,
          enforcementVerdict = EnforcementVerdict.NOT_REQUESTED,
          operationStatus = OperationStatus.REQUESTED,
          offlineResumePending = false,
          pendingNativeAction = null,
          pendingActionDeliveryState = null,
          pendingActionHalted = false,
          pendingActionReason = null,
          lastReleaseOutcome = null,
          canInvokePause = true,
        )
      )
    assertTrue(presentation.actionDisabled)
    assertTrue(presentation.suppressConflictingActions)
    assertEquals("Resuming…", presentation.actionLabel)
  }

  @Test
  fun reducer_confirmedActiveWithStalePendingFlags_showsActive() {
    val presentation =
      ClientAccessReducer.reduce(
        ClientAccessInput(
          isAssociated = true,
          desiredSharing = SharingAuthState.ACTIVE,
          pauseReasons = emptySet(),
          operationInFlight = false,
          inFlightDirectionPause = false,
          apiStatus = NativeApiCallStatus.CALL_SUCCEEDED,
          pauseState = PauseObservedState.SHARING_ACTIVE,
          enforcementVerdict = EnforcementVerdict.VERIFIED_ACTIVE,
          operationStatus = OperationStatus.VERIFIED,
          offlineResumePending = true,
          pendingNativeAction = "RESUME",
          pendingActionDeliveryState = PendingActionDeliveryState.LEGACY_AMBIGUOUS,
          pendingActionHalted = true,
          pendingActionReason = null,
          lastReleaseOutcome = null,
          canInvokePause = true,
        )
      )
    assertEquals("Active", presentation.statusLabel)
    assertEquals("Pause access", presentation.actionLabel)
    assertFalse(presentation.attentionRequired)
    assertEquals("CONFIRMED_ACTIVE", presentation.releaseState)
  }

  @Test
  fun legacyPolicyMigration_isIdempotentAndMarksAmbiguous() {
    val legacyJson = """
      {
        "02:00:00:00:00:01": {
          "desiredSharing": "ACTIVE",
          "offlineResumePending": true,
          "pendingNativeAction": "RESUME",
          "pendingActionHalted": true,
          "pendingActionAttempts": 2
        }
      }
    """.trimIndent()
    val first = ClientPolicyStore.parsePoliciesJson(legacyJson)
    val rec1 = first["02:00:00:00:00:01"]!!
    assertEquals(PendingActionDeliveryState.LEGACY_AMBIGUOUS, rec1.pendingActionDeliveryState)

    val serialized = ClientPolicyStore.serializePoliciesJson(first)
    val second = ClientPolicyStore.parsePoliciesJson(serialized)
    val rec2 = second["02:00:00:00:00:01"]!!
    assertEquals(PendingActionDeliveryState.LEGACY_AMBIGUOUS, rec2.pendingActionDeliveryState)
    assertEquals(rec1.pendingNativeAction, rec2.pendingNativeAction)
    assertEquals(rec1.pendingActionAttempts, rec2.pendingActionAttempts)
  }

  @Test
  fun reconcileLogic_doesNotAutoRetryObservationOnlyOrLegacyAmbiguous() {
    val obsRecord =
      ClientPolicyRecord(
        mac = "02:00:00:00:00:01",
        desiredSharing = SharingAuthState.ACTIVE,
        pauseReasons = emptySet(),
        pendingNativeAction = "RESUME",
        pendingActionDeliveryState = PendingActionDeliveryState.DISPATCHED_UNVERIFIED,
        pendingActionHalted = false,
      )
    assertEquals(
      "Must not auto-retry DISPATCHED_UNVERIFIED",
      ReconcileDecision.Skip,
      PolicyReconcileLogic.evaluate(
        policy = obsRecord,
        liveIsPaused = null,
        isInFlight = false,
        tracker = null,
        nowMs = 60_000L,
        isCurrentlyAssociated = true,
      )
    )

    val legacyRecord =
      obsRecord.copy(pendingActionDeliveryState = PendingActionDeliveryState.LEGACY_AMBIGUOUS)
    assertEquals(
      "Must not auto-retry LEGACY_AMBIGUOUS",
      ReconcileDecision.Skip,
      PolicyReconcileLogic.evaluate(
        policy = legacyRecord,
        liveIsPaused = null,
        isInFlight = false,
        tracker = null,
        nowMs = 60_000L,
        isCurrentlyAssociated = true,
      )
    )
  }

  @Test
  fun reducer_pausedManual_takesPrecedenceOverEverythingExceptInFlight() {
    val presentation =
      ClientAccessReducer.reduce(
        ClientAccessInput(
          isAssociated = true,
          desiredSharing = SharingAuthState.PAUSED,
          pauseReasons = setOf(PauseReason.MANUAL_PAUSE),
          operationInFlight = false,
          inFlightDirectionPause = false,
          apiStatus = NativeApiCallStatus.CALL_SUCCEEDED,
          pauseState = PauseObservedState.PAUSED_VERIFIED,
          enforcementVerdict = EnforcementVerdict.VERIFIED_PAUSED,
          operationStatus = OperationStatus.VERIFIED,
          offlineResumePending = false,
          pendingNativeAction = null,
          pendingActionDeliveryState = null,
          pendingActionHalted = false,
          pendingActionReason = null,
          lastReleaseOutcome = null,
          canInvokePause = true,
        )
      )
    assertEquals("Paused", presentation.statusLabel)
    assertEquals("Resume Sharing", presentation.actionLabel)
    assertEquals("resume", presentation.actionOp)
  }

  // =========================================================================
  // Workstream 2: Independent Timers, Trackers, Ring Buffer, Alerts
  // =========================================================================

  @Test
  fun hotspotUptimeTracker_handlesExactObservedUnknownAndGap() {
    val tracker = HotspotUptimeTracker(maxContinuousGapMs = 60_000L)
    val stoppedFirst = tracker.observe(HotspotRuntimeState.STOPPED, 1_000L)
    assertEquals("UNAVAILABLE", stoppedFirst.provenance)
    assertNull(stoppedFirst.uptimeMs)

    val exactStart = tracker.observe(HotspotRuntimeState.RUNNING, 4_000L)
    assertEquals("EXACT", exactStart.provenance)
    assertEquals(0L, exactStart.uptimeMs)
    val exactLater = tracker.observe(HotspotRuntimeState.RUNNING, 10_000L)
    assertEquals("EXACT", exactLater.provenance)
    assertEquals(6_000L, exactLater.uptimeMs)
    assertFalse(exactLater.stale)

    val trackerObs = HotspotUptimeTracker(maxContinuousGapMs = 60_000L)
    val o1 = trackerObs.observe(HotspotRuntimeState.RUNNING, 100_000L)
    assertEquals("OBSERVED_FOR", o1.provenance)
    assertEquals(0L, o1.uptimeMs)
    val o2 = trackerObs.observe(HotspotRuntimeState.RUNNING, 115_000L)
    assertEquals(15_000L, o2.uptimeMs)
    assertFalse(o2.stale)
    val unknown = trackerObs.observe(HotspotRuntimeState.UNKNOWN, 120_000L)
    assertTrue("UNKNOWN state should mark stale", unknown.stale)
    val afterGap = trackerObs.observe(HotspotRuntimeState.RUNNING, 200_000L)
    assertEquals("OBSERVED_FOR", afterGap.provenance)
    assertEquals(0L, afterGap.uptimeMs)

    val stopped = trackerObs.observe(HotspotRuntimeState.STOPPED, 205_000L)
    assertEquals("UNAVAILABLE", stopped.provenance)
    assertNull(stopped.uptimeMs)
  }

  @Test
  fun liveTrafficRateTracker_directionalResetAndSourceChange() {
    val tracker = LiveTrafficRateTracker(maxSampleGapMs = 60_000L)
    val mac = "aa:bb:cc:dd:ee:01"
    val first =
      tracker.observe(
        listOf(LiveTrafficRateTracker.ClientCounterSample(mac, 1000L, 500L, null, "if:swlan0")),
        1_000L,
      )
    assertEquals("UNAVAILABLE", first.status)

    val second =
      tracker.observe(
        listOf(LiveTrafficRateTracker.ClientCounterSample(mac, 3000L, 1500L, null, "if:swlan0")),
        3_000L,
      )
    assertEquals("LIVE", second.status)
    assertEquals(1000L, second.rxBytesPerSec)
    assertEquals(500L, second.txBytesPerSec)

    // Counter reset rebaselines without spike
    val reset =
      tracker.observe(
        listOf(LiveTrafficRateTracker.ClientCounterSample(mac, 100L, 50L, null, "if:swlan0")),
        5_000L,
      )
    assertEquals("REBASELINED", reset.status)
    assertNull(reset.rxBytesPerSec)

    // Source change rebaselines
    val changed =
      tracker.observe(
        listOf(LiveTrafficRateTracker.ClientCounterSample(mac, 5000L, 5000L, null, "if:wlan2")),
        7_000L,
      )
    assertEquals("REBASELINED", changed.status)

    // Total-only fallback
    val t1 =
      tracker.observe(
        listOf(LiveTrafficRateTracker.ClientCounterSample(mac, null, null, 10_000L, "total:swlan0")),
        9_000L,
      )
    assertEquals("REBASELINED", t1.status)
    val t2 =
      tracker.observe(
        listOf(LiveTrafficRateTracker.ClientCounterSample(mac, null, null, 14_000L, "total:swlan0")),
        11_000L,
      )
    assertEquals("TOTAL_ONLY", t2.status)
    assertEquals(2000L, t2.totalBytesPerSec)
  }

  @Test
  fun apiDayAggregator_counts4xx5xxAndRollsOverAtMidnight() {
    val tz = TimeZone.getTimeZone("UTC")
    val agg = ApiDayAggregator(timeZoneProvider = { tz })
    val s0 = agg.recordCompletedRequest("/app.js", 200, 1_700_000_000_000L)
    assertEquals("Static asset must not count as API request", 0L, s0.requestsToday)
    val s1 = agg.recordCompletedRequest("/api/v1/clients", 200, 1_700_000_001_000L)
    agg.recordCompletedRequest("/api/v1/clients/unknown", 404, 1_700_000_002_000L)
    val s3 = agg.recordCompletedRequest("/api/v1/status", 503, 1_700_000_003_000L)
    assertEquals(3L, s3.requestsToday)
    assertEquals(1L, s3.errors4xxToday)
    assertEquals(1L, s3.errors5xxToday)
    assertTrue(s1.partialCoverage)

    // Next UTC calendar day (+86400s)
    val nextDay = agg.recordCompletedRequest("/api/v1/status", 200, 1_700_000_000_000L + 86_400_000L)
    assertEquals(1L, nextDay.requestsToday)
    assertEquals(0L, nextDay.errors4xxToday)
    assertEquals(0L, nextDay.errors5xxToday)
    assertFalse("New day rollover starts complete coverage", nextDay.partialCoverage)
  }

  @Test
  fun hostHistoryRingBuffer_capsAt288BucketsAndPreservesGaps() {
    val buf = HostHistoryRingBuffer(maxBuckets = 288, bucketSizeMs = 300_000L)
    val base = 1_700_000_000_000L
    for (i in 0 until 300) {
      buf.record(base + i * 300_000L, batteryPercent = 50 + (i % 40), batteryTempCelsius = 30.0)
    }
    assertEquals(288, buf.snapshot().size)

    val gapped = HostHistoryRingBuffer()
    gapped.record(base, 80, 31.0)
    gapped.record(base + 3 * 300_000L, 78, 32.0)
    assertEquals(2, gapped.snapshot().size)
  }

  @Test
  fun hostAlertEvaluator_enforcesHysteresisAndCooldown() {
    val eval = HostAlertEvaluator()
    val lowDiag = HostDeviceDiagnostics(batteryPercent = 14, isCharging = false, thermalStatus = 2, thermalStatusLabel = "Moderate")
    val first = eval.evaluate(lowDiag, nowMs = 1_000L, hotspotSnapshotAgeMs = 70_000L, hotspotRunning = true, shizukuConnected = false)
    val codes = first.map { it.code }.toSet()
    assertTrue(codes.contains("LOW_BATTERY"))
    assertTrue(codes.contains("THERMAL_ELEVATED"))
    assertTrue(codes.contains("MONITORING_STALE"))
    assertTrue(codes.contains("SHIZUKU_DISCONNECTED"))

    // Hysteresis: 18% should keep LOW_BATTERY active (recovers at >=20%)
    val midDiag = lowDiag.copy(batteryPercent = 18)
    val second = eval.evaluate(midDiag, nowMs = 2_000L, hotspotSnapshotAgeMs = 45_000L, hotspotRunning = true, shizukuConnected = false)
    assertTrue(second.any { it.code == "LOW_BATTERY" })
    assertTrue(second.any { it.code == "MONITORING_STALE" })

    // Recover all
    val okDiag = HostDeviceDiagnostics(batteryPercent = 25, isCharging = false, thermalStatus = 0, thermalStatusLabel = "None")
    val third = eval.evaluate(okDiag, nowMs = 3_000L, hotspotSnapshotAgeMs = 10_000L, hotspotRunning = true, shizukuConnected = true)
    assertTrue(third.isEmpty())
  }

  // =========================================================================
  // Workstream 3: DNS Contract, Rollback Safety & Local UDP/TCP Relay
  // =========================================================================

  @Test
  fun dnsContract_emitsActiveAndAppliedAliasesAndBoundaryRules() {
    val statusJson =
      DnsDomainRestHandler.enforcementStatusToJson(
        DomainEnforcementStatus(
          active = false,
          rollbackPending = true,
          appliedGenerationId = 7L,
          backendSessionId = "sess-1",
        )
      )
    assertFalse(statusJson.getBoolean("applied"))
    assertFalse(statusJson.getBoolean("active"))
    assertTrue(statusJson.getBoolean("rollback_pending"))
    assertEquals(7L, statusJson.getLong("applied_generation_id"))
    assertEquals("sess-1", statusJson.getString("backend_session_id"))

    assertTrue(DomainNormalizer.matchesDomain("myip.ms", "myip.ms", DomainMatchMode.INCLUDE_SUBDOMAINS))
    assertTrue(DomainNormalizer.matchesDomain("a.myip.ms", "myip.ms", DomainMatchMode.INCLUDE_SUBDOMAINS))
    assertFalse(DomainNormalizer.matchesDomain("notmyip.ms", "myip.ms", DomainMatchMode.INCLUDE_SUBDOMAINS))
    assertFalse(DomainNormalizer.matchesDomain("myip.ms.example", "myip.ms", DomainMatchMode.INCLUDE_SUBDOMAINS))
  }

  @Test
  fun testNetworkBridge_defaultIsDatapathReadyFailsClosed() = runTest {
    val bridge =
      object : TestNetworkPlatformBridge {
        override suspend fun probeCapabilities() = DomainCapabilityProbeResult()
        override suspend fun setPreferTestNetworks(prefer: Boolean) = Result.success(prefer)
        override suspend fun saveRollbackJournal(pending: Boolean, previousPreferTestNetworks: Boolean?) {}
        override suspend fun startTestTunDatapath(
          dnsConfig: DnsSettings,
          filterEngine: DomainFilterEngine,
          onPacketOutcome: (Boolean, DomainDropOrSkipReason, String, String, String?, String?) -> Unit,
        ) = Result.failure<String>(UnsupportedOperationException("nope"))
        override suspend fun stopTestTunDatapath() = Result.success(Unit)
      }
    assertTrue("Default isDatapathReady() must fail closed", bridge.isDatapathReady().isFailure)
    assertNull("Default readPreferTestNetworks() must return null (unknown)", bridge.readPreferTestNetworks().getOrNull())
  }

  @Test
  fun testTunBackend_refusesUnknownPriorState_andRestoresTruePriorState() = runTest {
    val setHistory = mutableListOf<Boolean>()
    val journalHistory = mutableListOf<Pair<Boolean, Boolean?>>()
    var readValue: Boolean? = null

    val bridge =
      object : TestNetworkPlatformBridge {
        override suspend fun probeCapabilities() =
          DomainCapabilityProbeResult(
            testNetworkSupported = true,
            setPreferTestNetworksSupported = true,
            tailscaleActive = false,
            upstreamMode = "CELLULAR",
          )
        override suspend fun readPreferTestNetworks() = Result.success(readValue)
        override suspend fun setPreferTestNetworks(prefer: Boolean): Result<Boolean> {
          setHistory.add(prefer)
          return Result.success(prefer)
        }
        override suspend fun saveRollbackJournal(pending: Boolean, previousPreferTestNetworks: Boolean?) {
          journalHistory.add(pending to previousPreferTestNetworks)
        }
        override suspend fun isDatapathReady() = Result.success(Unit)
        override suspend fun startTestTunDatapath(
          dnsConfig: DnsSettings,
          filterEngine: DomainFilterEngine,
          onPacketOutcome: (Boolean, DomainDropOrSkipReason, String, String, String?, String?) -> Unit,
        ) = Result.failure<String>(IllegalStateException("simulated start error"))
        override suspend fun stopTestTunDatapath() = Result.success(Unit)
      }

    val engine = DomainFilterEngine()
    val backend = TestTunDomainBackend(bridge, engine) { true }

    val unknownRes = backend.activate(DnsSettings(), emptyList())
    assertFalse(unknownRes.ok)
    assertEquals("PREFER_TEST_NETWORKS_STATE_UNKNOWN", unknownRes.errorCode)
    assertTrue("Must not call setPreferTestNetworks when prior state is unknown", setHistory.isEmpty())

    readValue = true
    val failRes = backend.activate(DnsSettings(), emptyList())
    assertFalse(failRes.ok)
    assertEquals(listOf(true, true), setHistory)
    assertEquals(true to true, journalHistory.first())
    assertEquals(false to null, journalHistory.last())
  }

  @Test
  fun coordinator_refusesNewActivationWhileRollbackPending() = runTest {
    val engine = DomainFilterEngine()
    val probe = suspend { DomainCapabilityProbeResult() }
    val bridge =
      object : TestNetworkPlatformBridge {
        override suspend fun probeCapabilities() = DomainCapabilityProbeResult()
        override suspend fun setPreferTestNetworks(prefer: Boolean) = Result.success(prefer)
        override suspend fun saveRollbackJournal(pending: Boolean, previousPreferTestNetworks: Boolean?) {}
        override suspend fun startTestTunDatapath(
          dnsConfig: DnsSettings,
          filterEngine: DomainFilterEngine,
          onPacketOutcome: (Boolean, DomainDropOrSkipReason, String, String, String?, String?) -> Unit,
        ) = Result.failure<String>(UnsupportedOperationException("nope"))
        override suspend fun stopTestTunDatapath() = Result.success(Unit)
      }
    val coord =
      DomainEnforcementCoordinator(
        configOnlyBackend = ConfigOnlyDomainBackend(probe),
        samsungNativeBackend = SamsungNativeDnsBackend(probe),
        testTunBackend = TestTunDomainBackend(bridge, engine) { true },
      )
    coord.setRollbackPendingStatus("Unresolved rollback")
    val res = coord.startOrApply(DomainEnforcementMode.AUTO, DnsSettings(), emptyList())
    assertFalse(res.ok)
    assertEquals("ROLLBACK_PENDING", res.errorCode)
    assertTrue(res.status.rollbackPending)
  }

  @Test
  fun localDnsFilterServer_udpAndTcp_blocksRefusedAndForwardsAllowed() {
    val upstreamCalls = AtomicInteger(0)
    val upstreamExec = Executors.newCachedThreadPool()
    val mockUdpUpstream = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
    val mockTcpUpstream = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
    val upstreamRunning = AtomicBoolean(true)

    upstreamExec.submit {
      val buf = ByteArray(1024)
      while (upstreamRunning.get()) {
        val pkt = DatagramPacket(buf, buf.size)
        runCatching {
          mockUdpUpstream.receive(pkt)
          upstreamCalls.incrementAndGet()
          val resp = buildMockAResponse(buf.copyOf(pkt.length), byteArrayOf(1, 2, 3, 4))
          mockUdpUpstream.send(DatagramPacket(resp, resp.size, pkt.address, pkt.port))
        }
      }
    }
    upstreamExec.submit {
      while (upstreamRunning.get()) {
        runCatching {
          mockTcpUpstream.accept().use { sock ->
            val inp = DataInputStream(sock.getInputStream())
            val out = DataOutputStream(sock.getOutputStream())
            val len = inp.readUnsignedShort()
            val q = ByteArray(len)
            inp.readFully(q)
            upstreamCalls.incrementAndGet()
            val resp = buildMockAResponse(q, byteArrayOf(5, 6, 7, 8))
            out.writeShort(resp.size)
            out.write(resp)
            out.flush()
          }
        }
      }
    }

    val engine = DomainFilterEngine()
    engine.setGlobalEnabled(true)
    engine.addRule("myip.ms", DomainMatchMode.INCLUDE_SUBDOMAINS, DomainRuleScope.GLOBAL, null, true)
    engine.addRule("clientonly.test", DomainMatchMode.EXACT_HOSTNAME, DomainRuleScope.CLIENT, "aa:aa:aa:aa:aa:01", true)

    val macA = "aa:aa:aa:aa:aa:01"
    var currentClientMac: String? = macA
    val udpRelay =
      LocalDnsFilterServer(
        bindAddress = InetAddress.getByName("127.0.0.1"),
        requestedPort = 0,
        filterEngine = engine,
        upstreamAddress = InetSocketAddress("127.0.0.1", mockUdpUpstream.localPort),
        clientMacResolver = { currentClientMac },
        isHotspotClientClassifier = { true },
      )
    val tcpRelay =
      LocalDnsFilterServer(
        bindAddress = InetAddress.getByName("127.0.0.1"),
        requestedPort = 0,
        filterEngine = engine,
        upstreamAddress = InetSocketAddress("127.0.0.1", mockTcpUpstream.localPort),
        clientMacResolver = { currentClientMac },
        isHotspotClientClassifier = { true },
      )

    try {
      udpRelay.start()
      tcpRelay.start()

      // 1. GLOBAL blocked via UDP (no upstream call)
      val qBlocked = buildDnsQuery("a.myip.ms", qtype = 1, txId = 0x1111)
      val rBlocked = sendUdpQuery(udpRelay.boundUdpPort, qBlocked)
      assertEquals(5, rBlocked[3].toInt() and 0x0F)
      assertEquals(0, upstreamCalls.get())

      // 2. Non-matching boundary allowed via UDP (forwards to upstream)
      val qBoundary = buildDnsQuery("notmyip.ms", qtype = 1, txId = 0x2222)
      val rBoundary = sendUdpQuery(udpRelay.boundUdpPort, qBoundary)
      assertEquals(0, rBoundary[3].toInt() and 0x0F)
      assertEquals(1, upstreamCalls.get())

      // 3. CLIENT rule blocks client A, allows client B
      val qClientRule = buildDnsQuery("clientonly.test", qtype = 1, txId = 0x3333)
      val rClientA = sendUdpQuery(udpRelay.boundUdpPort, qClientRule)
      assertEquals(5, rClientA[3].toInt() and 0x0F)
      assertEquals(1, upstreamCalls.get())

      currentClientMac = "bb:bb:bb:bb:bb:02"
      val rClientB = sendUdpQuery(udpRelay.boundUdpPort, qClientRule)
      assertEquals(0, rClientB[3].toInt() and 0x0F)
      assertEquals(2, upstreamCalls.get())

      // 4. Framed DNS over TCP (RFC 7766): blocked vs allowed (AAAA)
      val rTcpBlocked = sendTcpQuery(tcpRelay.boundTcpPort, buildDnsQuery("myip.ms", qtype = 28, txId = 0x4444))
      assertEquals(5, rTcpBlocked[3].toInt() and 0x0F)
      assertEquals(2, upstreamCalls.get())

      val rTcpAllowed = sendTcpQuery(tcpRelay.boundTcpPort, buildDnsQuery("ok.example.com", qtype = 28, txId = 0x5555))
      assertEquals(0, rTcpAllowed[3].toInt() and 0x0F)
      assertEquals(3, upstreamCalls.get())

      // 5. Disable global blocking -> myip.ms recovers immediately
      engine.setGlobalEnabled(false)
      val rRecovered = sendUdpQuery(udpRelay.boundUdpPort, qBlocked)
      assertEquals(0, rRecovered[3].toInt() and 0x0F)
      assertEquals(4, upstreamCalls.get())
    } finally {
      upstreamRunning.set(false)
      udpRelay.stop()
      tcpRelay.stop()
      runCatching { mockUdpUpstream.close() }
      runCatching { mockTcpUpstream.close() }
      upstreamExec.shutdownNow()
    }
  }

  private fun buildDnsQuery(domain: String, qtype: Int, txId: Int): ByteArray {
    val labels = domain.split('.')
    val qname =
      buildList<Byte> {
        for (l in labels) {
          val bytes = l.toByteArray(Charsets.US_ASCII)
          add(bytes.size.toByte())
          bytes.forEach { add(it) }
        }
        add(0)
      }.toByteArray()
    val buf = ByteBuffer.allocate(12 + qname.size + 4)
    buf.putShort(txId.toShort())
    buf.putShort(0x0100.toShort())
    buf.putShort(1.toShort())
    buf.putShort(0.toShort())
    buf.putShort(0.toShort())
    buf.putShort(0.toShort())
    buf.put(qname)
    buf.putShort(qtype.toShort())
    buf.putShort(1.toShort())
    return buf.array()
  }

  private fun buildMockAResponse(query: ByteArray, ip4: ByteArray): ByteArray {
    val out = ByteBuffer.allocate(query.size + 16)
    out.put(query[0]); out.put(query[1])
    out.put(0x81.toByte()); out.put(0x80.toByte())
    out.putShort(1.toShort()); out.putShort(1.toShort())
    out.putShort(0.toShort()); out.putShort(0.toShort())
    out.put(query, 12, query.size - 12)
    out.putShort(0xC00C.toShort())
    out.putShort(1.toShort()); out.putShort(1.toShort())
    out.putInt(60)
    out.putShort(4.toShort())
    out.put(ip4)
    return out.array()
  }

  private fun sendUdpQuery(port: Int, query: ByteArray): ByteArray =
    DatagramSocket().use { sock ->
      sock.soTimeout = 3000
      sock.send(DatagramPacket(query, query.size, InetAddress.getByName("127.0.0.1"), port))
      val buf = ByteArray(1024)
      val pkt = DatagramPacket(buf, buf.size)
      sock.receive(pkt)
      buf.copyOf(pkt.length)
    }

  private fun sendTcpQuery(port: Int, query: ByteArray): ByteArray =
    Socket("127.0.0.1", port).use { sock ->
      sock.soTimeout = 3000
      val out = DataOutputStream(sock.getOutputStream())
      val inp = DataInputStream(sock.getInputStream())
      out.writeShort(query.size)
      out.write(query)
      out.flush()
      val len = inp.readUnsignedShort()
      val resp = ByteArray(len)
      inp.readFully(resp)
      resp
    }
}
