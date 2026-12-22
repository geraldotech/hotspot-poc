package com.example

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.example.data.ClientPolicyStore
import com.example.data.ConfigBackupStore
import com.example.data.HotspotRepository
import com.example.dns.ConfigOnlyDomainBackend
import com.example.dns.DnsDomainController
import com.example.dns.DnsPreset
import com.example.dns.DnsSettings
import com.example.dns.DnsTestTarget
import com.example.dns.DomainCapabilityProbeResult
import com.example.dns.DomainDropOrSkipReason
import com.example.dns.DomainEnforcementMode
import com.example.dns.DomainEnforcementState
import com.example.dns.DomainFilterEngine
import com.example.dns.DomainRule
import com.example.dns.TestNetworkPlatformBridge
import com.example.dns.TestTunDomainBackend
import com.example.logging.StructuredDiagnosticLogger
import com.example.model.ClientOperationalStatus
import com.example.model.ClientPolicyRecord
import com.example.model.LimitEnforcementMode
import com.example.model.PauseObservedState
import com.example.model.PauseReason
import com.example.model.SharingAuthState
import com.example.reporting.HotspotUsageDatabase
import com.example.reporting.UsageReportRepository
import com.example.schedule.ScheduleEvaluator
import com.example.schedule.ScheduleStore
import com.example.schedule.ScheduleWindow
import com.example.security.BrowserSessionManager
import com.example.security.MasterPasswordManager
import com.example.security.RateLimiter
import com.example.security.ServerTokenManager
import com.example.server.EmbeddedRestServer
import com.example.server.HttpRequestData
import com.example.server.HttpResponseData
import com.example.server.NetworkDiscoverySnapshot
import com.example.server.RestApiRouter
import com.example.server.ServerPreferencesStore
import com.example.shizuku.ISoftApPrivilegedService
import com.example.shizuku.SamsungSemWifiTelemetry
import com.example.model.OperationStatus
import com.example.verification.ObservationSnapshot
import com.example.verification.VerificationMonitor
import java.io.File
import java.util.Calendar
import java.util.GregorianCalendar
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class HotspotV014StabilizationTest {

  @get:Rule val tempFolder = TemporaryFolder()

  private class FakeV014PrivilegedService : ISoftApPrivilegedService.Stub() {
    val associatedMacs = linkedSetOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02")
    val pausedByMac = ConcurrentHashMap<String, Boolean>()
    val totalBytesByMac = ConcurrentHashMap<String, Long>()
    val invokedCalls = CopyOnWriteArrayList<Pair<String, Boolean>>()
    var nativeContradictsResume: Boolean = false
    var nativeReturnOk: Boolean = true
    var nativeErrorMsg: String = ""
    var postCallPausedOverride: ((String, Boolean) -> Boolean?)? = null
    var readbackPausedOverride: ((String) -> Boolean?)? = null

    override fun getExecutionIdentity(): String =
      JSONObject()
        .put("ok", true)
        .put("uid", 2000)
        .put("pid", 6140)
        .put("rawContextPackage", "com.android.shell")
        .put("attributionPackage", "com.android.shell")
        .put("attributionUid", 2000)
        .put("resolutionNote", "fake v014 UID 2000")
        .toString()

    override fun probeEnvironmentAndCapabilities(): String =
      JSONObject()
        .put(
          "env",
          JSONObject()
            .put("executionUid", 2000)
            .put("executionPackage", "com.android.shell")
            .put("executionPid", 6140)
            .put("attributionPackage", "com.android.shell")
            .put("selinuxContext", "u:r:shell:s0"),
        )
        .put("capabilities", JSONArray())
        .put("apiInventory", JSONArray())
        .put("hotspotState", "RUNNING")
        .put("upstreamMode", "CELLULAR")
        .put("softApConfig", JSONObject().put("ssidRedacted", "Gal***"))
        .put("globalQuota", JSONObject().put("readable", true))
        .toString()

    override fun getHotspotSnapshot(): String {
      val arr = JSONArray()
      associatedMacs.toList().forEachIndexed { idx, mac ->
        val bytes = totalBytesByMac[mac] ?: 0L
        val obsPaused = readbackPausedOverride?.invoke(mac) ?: (pausedByMac[mac] ?: false)
        arr.put(
          JSONObject()
            .put("mac", mac)
            .put("detectedName", "Device-${idx + 1}")
            .put("discoverySource", "WifiManager.SoftApCallback")
            .put("ipAddress", "192.168.43.${20 + idx}")
            .put("txBytes", bytes / 4L)
            .put("rxBytes", (bytes * 3L) / 4L)
            .put("totalBytes", bytes)
            .put("isPaused", obsPaused)
            .put("telemetrySource", "SemWifiManager.getWifiApClientDetails")
            .put("lastSeenAtMs", System.currentTimeMillis()),
        )
      }
      return JSONObject()
        .put("hotspotState", "RUNNING")
        .put("upstreamMode", "CELLULAR")
        .put("clients", arr)
        .put("globalQuota", JSONObject().put("readable", true))
        .toString()
    }

    override fun exportRawSoftApConfigBackup(): String = JSONObject().put("ok", false).toString()

    override fun applyClientPolicy(
      mac: String?,
      action: String?,
      configHash: String?,
      clientLabel: String?,
      allowlistExperiment: Boolean,
    ): String = JSONObject().put("ok", false).toString()

    override fun registerSoftApObservers() {}
    override fun unregisterSoftApObservers() {}
    override fun destroy() {}
    override fun restoreSoftApConfig(backupJson: String?): String = JSONObject().put("ok", true).toString()

    override fun inspectNativePauseCapabilities(): String =
      JSONObject()
        .put("verdict", "DISCOVERED_AND_AUTHORIZED")
        .put("canInvokePauseResume", true)
        .put("preferredMethodLabel", "SemWifiManager.setWifiApClientDataPaused(String, boolean)")
        .put("summary", "Callable from UID 2000")
        .toString()

    override fun capturePauseDiagnosticState(tag: String?): String =
      JSONObject().put("ok", true).toString()

    override fun invokeNativePauseSharing(mac: String?, pause: Boolean, candidateOverrideJson: String?): String {
      val cleanMac = mac.orEmpty().lowercase()
      invokedCalls.add(cleanMac to pause)
      if (!nativeReturnOk) {
        return JSONObject()
          .put("ok", false)
          .put("methodInvoked", "SemWifiManager.setWifiApClientDataPaused")
          .put("macPassed", cleanMac)
          .put("error", nativeErrorMsg.ifBlank { "SecurityException: denied" })
          .put("preCallPaused", pausedByMac[cleanMac] ?: false)
          .put("postCallPaused", pausedByMac[cleanMac] ?: false)
          .toString()
      }
      val pre = pausedByMac[cleanMac] ?: false
      val post =
        postCallPausedOverride?.invoke(cleanMac, pause)
          ?: if (!pause && nativeContradictsResume) {
            // Invocation returned true, but native flag stayed paused!
            pausedByMac[cleanMac] = true
            true
          } else {
            pausedByMac[cleanMac] = pause
            pause
          }
      return JSONObject()
        .put("ok", true)
        .put("methodInvoked", "SemWifiManager.setWifiApClientDataPaused")
        .put("macPassed", cleanMac)
        .put("returnValue", "true")
        .put("preCallPaused", pre)
        .put("postCallPaused", post ?: JSONObject.NULL)
        .toString()
    }

    override fun probePerClientNativeLimit(mac: String?, limitType: String?, rawValue: Long): String =
      JSONObject().put("ok", true).toString()

    override fun probeGlobalHotspotQuota(action: String?, rawLimitValue: Long): String =
      JSONObject().put("ok", true).toString()

    override fun probeDomainDnsCapabilities(): String =
      JSONObject()
        .put("ok", true)
        .put("executionUid", 2000)
        .put("samsungNativeDnsSupported", false)
        .put("testNetworkSupported", true)
        .put("setPreferTestNetworksSupported", true)
        .put("tailscaleActive", false)
        .put("upstreamMode", "CELLULAR")
        .toString()

    override fun setTestNetworkTetheringPreference(preferTestNetworks: Boolean): String =
      JSONObject().put("ok", false).put("error", "Not permitted").toString()
  }

  private data class Harness(
    val context: Context,
    val repo: HotspotRepository,
    val router: RestApiRouter,
    val token: String,
    val service: FakeV014PrivilegedService,
    val policyStore: ClientPolicyStore,
    val scheduleStore: ScheduleStore,
    val usageRepo: UsageReportRepository,
  )

  private fun buildHarness(fakeService: FakeV014PrivilegedService = FakeV014PrivilegedService()): Harness = runBlocking {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val policyStore = ClientPolicyStore(context).apply { clearAll() }
    val scheduleStore = ScheduleStore(context).apply { clearAll() }
    val logger = StructuredDiagnosticLogger()
    val tokenManager = ServerTokenManager(context).apply { ensureTokenInitialized() }
    val browserSessionManager = BrowserSessionManager(context).apply { resetForTests() }
    val prefs = ServerPreferencesStore(context).apply { saveLimitEnforcementMode(LimitEnforcementMode.AUTO) }
    val usageDb = HotspotUsageDatabase.createInMemoryForTest(context)
    val usageRepo = UsageReportRepository(usageDb, timeZone = TimeZone.getTimeZone("America/Sao_Paulo"))
    val masterPwd =
      MasterPasswordManager.createForTest(
        File(tempFolder.newFolder(), "master_pwd_v014.preferences_pb"),
        iterations = 2_000,
      )
    val repo =
      HotspotRepository(
        context = context,
        backupStore = ConfigBackupStore(context),
        policyStore = policyStore,
        logger = logger,
        verificationMonitor = VerificationMonitor(),
        tokenManager = tokenManager,
        browserSessionManager = browserSessionManager,
        serverPrefs = prefs,
        testPrivilegedService = fakeService,
        usageReportRepository = usageRepo,
        masterPasswordManager = masterPwd,
        scheduleStore = scheduleStore,
      )
    val router =
      RestApiRouter(
        backend = repo,
        tokenManager = tokenManager,
        rateLimiter = RateLimiter(maxRequestsPerWindow = 500, windowMs = 60_000L),
        logger = logger,
        browserSessionManager = browserSessionManager,
        webAssetProvider = RestApiRouter.assetWebProvider(context),
        dashboardHtmlProvider = RestApiRouter.assetDashboardProvider(context),
        masterPasswordManager = masterPwd,
        usageReportRepository = usageRepo,
      )
    val server = EmbeddedRestServer(router = router, logger = logger, networkSnapshotDiscoverer = { NetworkDiscoverySnapshot(emptyList()) })
    repo.attachRestServer(server)
    repo.runFullProbeAndSnapshot()
    Harness(context, repo, router, tokenManager.getActiveTokenOrNull()!!, fakeService, policyStore, scheduleStore, usageRepo)
  }

  private fun spTimeMs(year: Int, monthZeroBased: Int, day: Int, hour: Int, minute: Int): Long =
    GregorianCalendar(TimeZone.getTimeZone("America/Sao_Paulo")).apply {
      set(Calendar.YEAR, year)
      set(Calendar.MONTH, monthZeroBased)
      set(Calendar.DAY_OF_MONTH, day)
      set(Calendar.HOUR_OF_DAY, hour)
      set(Calendar.MINUTE, minute)
      set(Calendar.SECOND, 0)
      set(Calendar.MILLISECOND, 0)
    }.timeInMillis

  private suspend fun callRouter(
    router: RestApiRouter,
    method: String,
    path: String,
    token: String,
    body: String = "",
  ): HttpResponseData {
    val h = LinkedHashMap<String, String>()
    h["Authorization"] = "Bearer $token"
    if (body.isNotEmpty()) h["Content-Type"] = "application/json"
    return router.handleRequest(HttpRequestData(method = method, rawPath = path, headers = h, body = body, remoteIp = "127.0.0.1"))
  }

  @Test
  fun `1 schedule end queues durable pending resume across poll-first alarm-first and concurrent triggers without touching Client B`() = runBlocking {
    val harness = buildHarness()
    val clientA = "aa:bb:cc:dd:ee:01"
    val clientB = "aa:bb:cc:dd:ee:02"
    val tStart = spTimeMs(2026, Calendar.MAY, 11, 10, 37) // Monday 10:37
    val tInside = spTimeMs(2026, Calendar.MAY, 11, 10, 38)
    val tEnd = spTimeMs(2026, Calendar.MAY, 11, 10, 40)

    // Client B has default ALLOW policy with paused flag manually set on native side — must NOT be auto-released!
    harness.service.pausedByMac[clientB] = true
    harness.scheduleStore.setSchedulesForMac(
      clientA,
      listOf(
        ScheduleWindow(
          id = "win_v014_a",
          mac = clientA,
          enabled = true,
          label = "Short test",
          startTime = "10:37",
          endTime = "10:40",
          fullDay24h = false,
          daysOfWeek = setOf(1),
          timezoneId = "America/Sao_Paulo",
        )
      ),
    )

    // Window starts
    harness.repo.evaluateSchedulesAndCatchUp(trigger = "alarm_start", nowMs = tStart)
    assertEquals(true, harness.service.pausedByMac[clientA])
    val polInside = harness.policyStore.getPolicy(clientA)!!
    assertTrue(PauseReason.SCHEDULE in polInside.effectivePauseReasons)

    // Concurrent poll + alarm triggers at window end must converge cleanly without deadlock or double-resume chaos
    coroutineScope {
      listOf(
        async { harness.repo.evaluateSchedulesAndCatchUp(trigger = "poll_end", nowMs = tEnd) },
        async { harness.repo.evaluateSchedulesAndCatchUp(trigger = "alarm_end", nowMs = tEnd) },
        async { harness.repo.refreshSnapshotOnly() },
      ).awaitAll()
    }

    assertEquals(false, harness.service.pausedByMac[clientA])
    val polAfter = harness.policyStore.getPolicy(clientA)!!
    assertEquals(SharingAuthState.ACTIVE, polAfter.desiredSharing)
    assertNull(polAfter.pendingNativeAction)

    // Untouched Client B was NOT blindly auto-released
    assertEquals(true, harness.service.pausedByMac[clientB])
    assertFalse(harness.service.invokedCalls.any { it.first == clientB })

    // Re-run while holding a manual pause: schedule end must emit RESUME_HELD and keep paused!
    harness.repo.evaluateSchedulesAndCatchUp(trigger = "poll_inside", nowMs = tInside)
    val manualHeld =
      ClientPolicyStore.applyManualSharingIntent(
        existing = harness.policyStore.getPolicy(clientA),
        mac = clientA,
        label = "Device-1",
        pause = true,
        reason = "manual_pause",
        nowMs = tInside,
      )
    harness.policyStore.upsertPolicy(manualHeld)
    harness.repo.evaluateSchedulesAndCatchUp(trigger = "alarm_end_held", nowMs = tEnd)
    assertEquals(true, harness.service.pausedByMac[clientA])
    assertTrue(PauseReason.MANUAL_PAUSE in harness.policyStore.getPolicy(clientA)!!.effectivePauseReasons)
  }

  @Test
  fun `2 legacy offlineResumePending migrates to durable pendingNativeAction RESUME`() {
    val legacyJson =
      JSONObject()
        .put(
          "aa:bb:cc:dd:ee:99",
          JSONObject()
            .put("mac", "aa:bb:cc:dd:ee:99")
            .put("desiredSharing", "ACTIVE")
            .put("pauseReason", "NONE")
            .put("offlineResumePending", true)
        )
        .toString()

    val reloaded = ClientPolicyStore.parsePoliciesJson(legacyJson)["aa:bb:cc:dd:ee:99"]!!
    assertTrue(reloaded.offlineResumePending)
    assertEquals("RESUME", reloaded.pendingNativeAction)
  }

  @Test
  fun `3 VerificationMonitor uses monotonic deadline backoff and stops early on stable readback`() = runBlocking {
    var clockMs = 0L
    val delays = mutableListOf<Long>()
    val samplesQueue = ArrayDeque(listOf(true, true, false)) // Delayed release: flips on 3rd sample
    val monitor =
      VerificationMonitor(
        monotonicClockMs = { clockMs },
        delayFn = { d ->
          delays.add(d)
          clockMs += d
        },
        readbackScheduleMs = listOf(0L, 500L, 1_000L, 2_000L, 5_000L),
      )

    val outcome =
      monitor.verifyPauseSharing(
        targetMac = "aa:bb:cc:dd:ee:01",
        pause = false,
        otherPreviouslyAssociatedMacs = setOf("aa:bb:cc:dd:ee:02"),
        pollSnapshot = {
          val flag = if (samplesQueue.isNotEmpty()) samplesQueue.removeFirst() else false
          ObservationSnapshot(
            associatedMacs = setOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"),
            blockedAttemptMacsSinceAction = emptySet(),
            observedAtMs = clockMs,
            platformPausedByMac = mapOf("aa:bb:cc:dd:ee:01" to flag),
            totalBytesByMac = mapOf("aa:bb:cc:dd:ee:01" to 100L),
          )
        },
      )

    assertEquals(OperationStatus.VERIFIED, outcome.operationStatus)
    assertEquals(false, outcome.platformConfirmedPaused)
    assertEquals(3, outcome.samples.size)
    assertEquals(listOf(500L, 500L), delays)
  }

  @Test
  fun `4 SamsungSemWifiTelemetry rejects mismatched embedded MAC and avoids false substring pause matches`() {
    @Suppress("unused")
    class FakeMismatchedClient {
      val mac = "11:22:33:44:55:66"
      val isPaused = true
      val txBytes = 10L
      val rxBytes = 20L
    }
    @Suppress("unused")
    class FakeFalsePropClient {
      val mac = "aa:bb:cc:dd:ee:01"
      val autoPauseEnabled = true
      val pauseSupported = true
      val txBytes = 100L
      val rxBytes = 200L
    }

    val telemetry = SamsungSemWifiTelemetry()
    val rejected =
      telemetry.parseDynamicClientObject(
        obj = FakeMismatchedClient(),
        knownMac = "aa:bb:cc:dd:ee:01",
        source = "test",
      )
    assertNull("Embedded MAC mismatch must reject cross-client bleed", rejected)

    val parsed =
      telemetry.parseDynamicClientObject(
        obj = FakeFalsePropClient(),
        knownMac = "aa:bb:cc:dd:ee:01",
        source = "test",
      )
    assertNotNull(parsed)
    assertNull("autoPauseEnabled/pauseSupported must NOT be misread as paused state", parsed?.pausedByPlatform)
  }

  @Test
  fun `5 schedule PUT failure propagation and truthful ALLOW-but-still-paused status`() = runBlocking {
    val harness = buildHarness()
    val clientA = "aa:bb:cc:dd:ee:01"
    val nowMs = System.currentTimeMillis()

    // Put client in PAUSED state on native side
    harness.service.pausedByMac[clientA] = true
    // Now make native resume fail with contradiction (returns ok=true, flag stays true!)
    harness.service.nativeContradictsResume = true

    // Manually mark as schedule paused so clearing schedule triggers release attempt
    harness.policyStore.upsertPolicy(
      ClientPolicyRecord(
        mac = clientA,
        desiredSharing = SharingAuthState.PAUSED,
        pauseReasons = setOf(PauseReason.SCHEDULE),
      ),
    )

    val delRes = callRouter(harness.router, "DELETE", "/api/v1/clients/$clientA/schedules", harness.token)
    assertEquals(409, delRes.statusCode)
    val delJson = JSONObject(delRes.jsonBody)
    assertFalse(delJson.getBoolean("ok"))
    assertTrue(delJson.getBoolean("schedule_saved"))
    assertTrue(delJson.getBoolean("policy_action_failed"))

    // Client snapshot must NEVER report false ACTIVE when desired=ALLOW and native=PAUSED_VERIFIED
    val snap = harness.repo.uiState.value.clients.first { it.associationMac == clientA }
    assertEquals(SharingAuthState.ACTIVE, snap.desiredSharing)
    assertEquals(PauseObservedState.PAUSED_VERIFIED, snap.pauseState)
    assertEquals(ClientOperationalStatus.FAILED, snap.operationalStatus)
    assertEquals("RESUME", snap.pendingNativeAction)
  }

  @Test
  fun `6 ScheduleEvaluator fixed 24-hour durations and previews stay consistent across en-US and pt-BR`() {
    val orig = Locale.getDefault()
    try {
      val nowMs = spTimeMs(2026, Calendar.MAY, 11, 9, 0)
      listOf(Locale.US, Locale.forLanguageTag("pt-BR")).forEach { loc ->
        Locale.setDefault(loc)
        assertEquals(3, ScheduleEvaluator.computeDurationMinutes("10:37", "10:40", false))
        assertEquals("3 min", ScheduleEvaluator.formatDurationLabel(3))
        val p1 = ScheduleEvaluator.formatWindowPreview("10:37", "10:40", false, listOf(1), "America/Sao_Paulo", nowMs)
        assertTrue(p1.contains("10:37 → 10:40") && p1.contains("3 min") && !p1.contains("(+1 day)"))

        assertEquals(723, ScheduleEvaluator.computeDurationMinutes("22:37", "10:40", false))
        assertEquals("12 h 03 min", ScheduleEvaluator.formatDurationLabel(723))
        val p2 = ScheduleEvaluator.formatWindowPreview("22:37", "10:40", false, listOf(1), "America/Sao_Paulo", nowMs)
        assertTrue(p2.contains("22:37 → 10:40 (+1 day)") && p2.contains("12 h 03 min"))

        assertEquals(2, ScheduleEvaluator.computeDurationMinutes("23:59", "00:01", false))
        assertEquals("2 min", ScheduleEvaluator.formatDurationLabel(2))
        val p3 = ScheduleEvaluator.formatWindowPreview("23:59", "00:01", false, listOf(1), "America/Sao_Paulo", nowMs)
        assertTrue(p3.contains("23:59 → 00:01 (+1 day)") && p3.contains("2 min"))
      }
    } finally {
      Locale.setDefault(orig)
    }

    val webJs = File("src/main/assets/web/app.js").readText()
    assertFalse("Web UI must not rely on locale-dependent input[type=time]", webJs.contains("type=\"time\""))
    assertFalse("Web UI must not label saved domain rules as 'active of'", webJs.contains("active of"))
    assertFalse(webJs.contains("S23 Ultra"))
    assertFalse(webJs.contains("Not Verified"))
    assertFalse(webJs.contains("Não verificado"))
  }

  @Test
  fun `7 TestTunDomainBackend preflight avoids toggling preferTestNetworks and retains rollback journal on failure`() = runBlocking {
    var setPreferCalls = 0
    val journalEvents = mutableListOf<Pair<Boolean, Boolean?>>()
    val notReadyBridge =
      object : TestNetworkPlatformBridge {
        override suspend fun probeCapabilities() =
          DomainCapabilityProbeResult(
            executionUid = 2000,
            testNetworkSupported = true,
            setPreferTestNetworksSupported = true,
            tailscaleActive = false,
            upstreamMode = "CELLULAR",
          )
        override suspend fun isDatapathReady(): Result<Unit> = Result.failure(UnsupportedOperationException("Not ready"))
        override suspend fun setPreferTestNetworks(prefer: Boolean): Result<Boolean> {
          setPreferCalls++
          return Result.success(prefer)
        }
        override suspend fun saveRollbackJournal(pending: Boolean, previousPreferTestNetworks: Boolean?) {
          journalEvents.add(pending to previousPreferTestNetworks)
        }
        override suspend fun startTestTunDatapath(
          dnsConfig: DnsSettings,
          filterEngine: DomainFilterEngine,
          onPacketOutcome: (Boolean, DomainDropOrSkipReason, String, String, String?, String?) -> Unit,
        ): Result<String> = Result.failure(UnsupportedOperationException("Not ready"))
        override suspend fun stopTestTunDatapath(): Result<Unit> = Result.success(Unit)
      }

    val backend = TestTunDomainBackend(notReadyBridge, DomainFilterEngine(), isOptInConfirmed = { true })
    val res = backend.activate(DnsSettings(preset = DnsPreset.CLOUDFLARE), emptyList())
    assertFalse(res.ok)
    assertEquals(0, setPreferCalls)
    assertEquals(DomainEnforcementMode.CONFIG_ONLY, res.status.effectiveBackend)
    assertTrue(journalEvents.isEmpty())

    // Now test rollback failure keeps journal pending=true
    var lastJournalPending = false
    val failingRestoreBridge =
      object : TestNetworkPlatformBridge {
        override suspend fun probeCapabilities() = notReadyBridge.probeCapabilities()
        override suspend fun readPreferTestNetworks(): Result<Boolean?> = Result.success(false)
        override suspend fun isDatapathReady(): Result<Unit> = Result.success(Unit)
        override suspend fun setPreferTestNetworks(prefer: Boolean): Result<Boolean> =
          if (prefer) Result.success(true) else Result.failure(IllegalStateException("restore failed"))
        override suspend fun saveRollbackJournal(pending: Boolean, previousPreferTestNetworks: Boolean?) {
          lastJournalPending = pending
        }
        override suspend fun startTestTunDatapath(
          dnsConfig: DnsSettings,
          filterEngine: DomainFilterEngine,
          onPacketOutcome: (Boolean, DomainDropOrSkipReason, String, String, String?, String?) -> Unit,
        ): Result<String> = Result.failure(IllegalStateException("tun boom"))
        override suspend fun stopTestTunDatapath(): Result<Unit> = Result.success(Unit)
      }
    val backend2 = TestTunDomainBackend(failingRestoreBridge, DomainFilterEngine(), isOptInConfirmed = { true })
    val res2 = backend2.activate(DnsSettings(preset = DnsPreset.CLOUDFLARE), emptyList())
    assertFalse(res2.ok)
    assertEquals("ROLLBACK_PENDING", res2.errorCode)
    assertTrue("Rollback journal must stay pending=true when restore fails", lastJournalPending)
  }

  @Test
  fun `8 DnsDomainController and REST dns test never mark client verified from presence alone`() = runBlocking {
    val harness = buildHarness()
    val testRes = harness.repo.runDnsTest(DnsTestTarget.HOTSPOT_CLIENT_DNS, "example.com")
    assertFalse(testRes.ok)

    val httpRes =
      callRouter(
        harness.router,
        "POST",
        "/api/v1/dns/test",
        harness.token,
        body = JSONObject().put("target", "HOTSPOT_CLIENT_DNS").put("hostname", "example.com").toString(),
      )
    assertEquals(409, httpRes.statusCode)
    val json = JSONObject(httpRes.jsonBody)
    assertFalse(json.getBoolean("ok"))
    assertEquals("CLIENT_DNS_UNVERIFIED", json.getJSONObject("error").getString("code"))
  }
}
