package com.example

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.test.core.app.ApplicationProvider
import com.example.data.ClientPolicyStore
import com.example.data.ConfigBackupStore
import com.example.data.HotspotRepository
import com.example.logging.StructuredDiagnosticLogger
import com.example.model.AssociationState
import com.example.model.ClientOperationalStatus
import com.example.model.EnforcementVerdict
import com.example.model.HotspotRuntimeState
import com.example.model.HotspotUiState
import com.example.model.LimitEnforcementMode
import com.example.model.NativeApiCallStatus
import com.example.model.NativeEnforcementState
import com.example.model.NativePauseInvestigationState
import com.example.model.OperationStatus
import com.example.model.PauseCapabilityVerdict
import com.example.model.PauseObservedState
import com.example.model.PauseReason
import com.example.model.SharingAuthState
import com.example.model.ShizukuDiagnostics
import com.example.model.ShizukuStatus
import com.example.model.TestClient
import com.example.model.UserServiceState
import com.example.reporting.HotspotUsageDatabase
import com.example.reporting.UsageReportRepository
import com.example.schedule.AccessScheduleManager
import com.example.schedule.ClientScheduleSummary
import com.example.schedule.ScheduleEvaluator
import com.example.schedule.SchedulePrecisionMode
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
import com.example.ui.HotspotScreen
import com.example.ui.theme.HotspotPocTheme
import com.example.verification.ObservationSnapshot
import com.example.verification.VerificationMonitor
import java.io.File
import java.util.Calendar
import java.util.GregorianCalendar
import java.util.TimeZone
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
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
class HotspotV013ScheduleOfflineResumeTest {

  @get:Rule val composeTestRule = createComposeRule()
  @get:Rule val tempFolder = TemporaryFolder()

  private class FakeV013PrivilegedService : ISoftApPrivilegedService.Stub() {
    val associatedMacs = linkedSetOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02")
    val pausedByMac = ConcurrentHashMap<String, Boolean>()
    val totalBytesByMac = ConcurrentHashMap<String, Long>()
    val invokedCalls = CopyOnWriteArrayList<Pair<String, Boolean>>()
    var nativeSupportsOfflineRead: Boolean = false
    var nativeContradictsResume: Boolean = false

    override fun getExecutionIdentity(): String =
      JSONObject()
        .put("ok", true)
        .put("uid", 2000)
        .put("pid", 5150)
        .put("rawContextPackage", "com.android.shell")
        .put("attributionPackage", "com.android.shell")
        .put("attributionUid", 2000)
        .put("resolutionNote", "fake UID 2000")
        .toString()

    override fun probeEnvironmentAndCapabilities(): String =
      JSONObject()
        .put(
          "env",
          JSONObject()
            .put("executionUid", 2000)
            .put("executionPackage", "com.android.shell")
            .put("executionPid", 5150)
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
        arr.put(
          JSONObject()
            .put("mac", mac)
            .put("detectedName", "Device-${idx + 1}")
            .put("discoverySource", "WifiManager.SoftApCallback")
            .put("ipAddress", "192.168.43.${20 + idx}")
            .put("txBytes", bytes / 4L)
            .put("rxBytes", (bytes * 3L) / 4L)
            .put("totalBytes", bytes)
            .put("isPaused", pausedByMac[mac] ?: false)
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
      val isOnline = cleanMac in associatedMacs
      val pre: Any =
        if (!isOnline && !nativeSupportsOfflineRead) JSONObject.NULL
        else (pausedByMac[cleanMac] ?: false)
      val postValue: Boolean? =
        when {
          !isOnline && !nativeSupportsOfflineRead -> null
          !pause && nativeContradictsResume -> true
          else -> {
            pausedByMac[cleanMac] = pause
            pause
          }
        }
      return JSONObject()
        .put("ok", true)
        .put("methodInvoked", "SemWifiManager.setWifiApClientDataPaused")
        .put("macPassed", cleanMac)
        .put("returnValue", "true")
        .put("preCallPaused", pre)
        .put("postCallPaused", postValue ?: JSONObject.NULL)
        .toString()
    }

    override fun probePerClientNativeLimit(mac: String?, limitType: String?, rawValue: Long): String =
      JSONObject().put("ok", true).toString()

    override fun probeGlobalHotspotQuota(action: String?, rawLimitValue: Long): String =
      JSONObject().put("ok", true).toString()

    override fun probeDomainDnsCapabilities(): String =
      JSONObject().put("ok", true).put("samsungNativeDnsSupported", false).toString()

    override fun setTestNetworkTetheringPreference(preferTestNetworks: Boolean): String =
      JSONObject().put("ok", false).toString()
  }

  private data class Harness(
    val context: Context,
    val repo: HotspotRepository,
    val router: RestApiRouter,
    val token: String,
    val service: FakeV013PrivilegedService,
    val policyStore: ClientPolicyStore,
    val scheduleStore: ScheduleStore,
    val sessionManager: BrowserSessionManager,
  )

  private fun buildHarness(
    fakeService: FakeV013PrivilegedService = FakeV013PrivilegedService(),
    clearStores: Boolean = true,
  ): Harness = runBlocking {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val policyStore = ClientPolicyStore(context)
    val backupStore = ConfigBackupStore(context)
    val scheduleStore = ScheduleStore(context)
    if (clearStores) {
      policyStore.clearAll()
      scheduleStore.clearAll()
    }
    val logger = StructuredDiagnosticLogger()
    val tokenManager = ServerTokenManager(context)
    tokenManager.ensureTokenInitialized()
    val browserSessionManager = BrowserSessionManager(context)
    browserSessionManager.resetForTests()
    val prefs = ServerPreferencesStore(context)
    prefs.saveLimitEnforcementMode(LimitEnforcementMode.AUTO)
    val usageDb = HotspotUsageDatabase.createInMemoryForTest(context)
    val usageRepo = UsageReportRepository(usageDb, timeZone = TimeZone.getTimeZone("UTC"))
    val masterPwd =
      MasterPasswordManager.createForTest(
        File(tempFolder.newFolder(), "master_pwd_v013.preferences_pb"),
        iterations = 2_000,
      )
    val accessScheduleManager = AccessScheduleManager(context)
    val repo =
      HotspotRepository(
        context = context,
        backupStore = backupStore,
        policyStore = policyStore,
        logger = logger,
        verificationMonitor = VerificationMonitor(observationWindowMs = 60L, pollIntervalMs = 15L),
        tokenManager = tokenManager,
        browserSessionManager = browserSessionManager,
        serverPrefs = prefs,
        testPrivilegedService = fakeService,
        usageReportRepository = usageRepo,
        masterPasswordManager = masterPwd,
        scheduleStore = scheduleStore,
        accessScheduleManager = accessScheduleManager,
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
    val server =
      EmbeddedRestServer(
        router = router,
        logger = logger,
        networkSnapshotDiscoverer = { NetworkDiscoverySnapshot(emptyList()) },
      )
    repo.attachRestServer(server)
    repo.runFullProbeAndSnapshot()
    Harness(
      context = context,
      repo = repo,
      router = router,
      token = tokenManager.getActiveTokenOrNull()!!,
      service = fakeService,
      policyStore = policyStore,
      scheduleStore = scheduleStore,
      sessionManager = browserSessionManager,
    )
  }

  private suspend fun dispatch(
    router: RestApiRouter,
    method: String,
    path: String,
    token: String? = null,
    body: String? = null,
    headers: Map<String, String> = emptyMap(),
  ): HttpResponseData {
    val hdrs = LinkedHashMap<String, String>(headers)
    if (token != null) hdrs["Authorization"] = "Bearer $token"
    if (body != null && !hdrs.containsKey("Content-Type")) hdrs["Content-Type"] = "application/json"
    return router.handleRequest(
      HttpRequestData(
        method = method,
        rawPath = path,
        headers = hdrs,
        body = body ?: "",
        remoteIp = "192.168.43.50",
      )
    )
  }

  @Test
  fun `verification monitor distinguishes offline unverified vs contradiction vs confirmed states`() =
    runTest {
      val monitor = VerificationMonitor(observationWindowMs = 60L, pollIntervalMs = 20L)

      val offlinePause =
        monitor.verifyPauseSharing(
          targetMac = "aa:bb:cc:dd:ee:02",
          pause = true,
          otherPreviouslyAssociatedMacs = setOf("aa:bb:cc:dd:ee:01"),
        ) {
          ObservationSnapshot(
            associatedMacs = setOf("aa:bb:cc:dd:ee:01"),
            blockedAttemptMacsSinceAction = emptySet(),
            observedAtMs = 1000L,
            platformPausedByMac = emptyMap(),
          )
        }
      assertEquals(PauseObservedState.UNVERIFIED_DISCONNECTED, offlinePause.finalState)
      assertEquals(OperationStatus.APPLIED, offlinePause.operationStatus)
      assertEquals(EnforcementVerdict.APPLIED_UNVERIFIED, offlinePause.enforcementVerdict)
      assertFalse(offlinePause.wifiStayedConnected)

      val onlineContradiction =
        monitor.verifyPauseSharing(
          targetMac = "aa:bb:cc:dd:ee:02",
          pause = true,
          otherPreviouslyAssociatedMacs = setOf("aa:bb:cc:dd:ee:01"),
        ) {
          ObservationSnapshot(
            associatedMacs = setOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"),
            blockedAttemptMacsSinceAction = emptySet(),
            observedAtMs = 1000L,
            platformPausedByMac = mapOf("aa:bb:cc:dd:ee:02" to false),
          )
        }
      assertEquals(PauseObservedState.NATIVE_NOT_PAUSED, onlineContradiction.finalState)
      assertEquals(OperationStatus.APPLIED, onlineContradiction.operationStatus)
      assertEquals(EnforcementVerdict.NOT_ENFORCED, onlineContradiction.enforcementVerdict)

      val offlineResume =
        monitor.verifyPauseSharing(
          targetMac = "aa:bb:cc:dd:ee:02",
          pause = false,
          otherPreviouslyAssociatedMacs = setOf("aa:bb:cc:dd:ee:01"),
        ) {
          ObservationSnapshot(
            associatedMacs = setOf("aa:bb:cc:dd:ee:01"),
            blockedAttemptMacsSinceAction = emptySet(),
            observedAtMs = 1000L,
            platformPausedByMac = emptyMap(),
          )
        }
      assertEquals(PauseObservedState.UNVERIFIED_DISCONNECTED, offlineResume.finalState)
      assertEquals(OperationStatus.APPLIED, offlineResume.operationStatus)
      assertEquals(EnforcementVerdict.APPLIED_UNVERIFIED, offlineResume.enforcementVerdict)

      val onlineResumeConfirmed =
        monitor.verifyPauseSharing(
          targetMac = "aa:bb:cc:dd:ee:02",
          pause = false,
          otherPreviouslyAssociatedMacs = setOf("aa:bb:cc:dd:ee:01"),
        ) {
          ObservationSnapshot(
            associatedMacs = setOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"),
            blockedAttemptMacsSinceAction = emptySet(),
            observedAtMs = 1000L,
            platformPausedByMac = mapOf("aa:bb:cc:dd:ee:02" to false),
          )
        }
      assertEquals(PauseObservedState.SHARING_ACTIVE, onlineResumeConfirmed.finalState)
      assertEquals(OperationStatus.VERIFIED, onlineResumeConfirmed.operationStatus)
      assertEquals(EnforcementVerdict.VERIFIED_ACTIVE, onlineResumeConfirmed.enforcementVerdict)
    }

  @Test
  fun `offline pause resume persistence idempotency 202 response and reconnect reconciliation survive restart`() =
    runBlocking {
      val h = buildHarness()
      val target = "aa:bb:cc:dd:ee:02"

      // 1. Pause client while online
      val p1 = dispatch(h.router, "POST", "/api/v1/clients/$target/pause", token = h.token)
      assertEquals(200, p1.statusCode)
      val p1Json = JSONObject(p1.jsonBody)
      assertEquals("PAUSE", p1Json.getString("desired_access"))
      assertTrue(p1Json.getBoolean("policy_saved_bool"))

      // 2. Client goes offline
      h.service.associatedMacs.remove(target)
      h.repo.refreshSnapshotOnly()
      val offlineClient = h.repo.uiState.value.clients.first { it.associationMac == target }
      assertEquals(AssociationState.OFFLINE, offlineClient.associationState)
      assertEquals(SharingAuthState.PAUSED, offlineClient.desiredSharing)

      // 3. Repeat pause while offline must be idempotent (never 409)
      val repeatPause = dispatch(h.router, "POST", "/api/v1/clients/$target/pause", token = h.token)
      assertTrue(repeatPause.statusCode in listOf(200, 202))
      assertTrue(JSONObject(repeatPause.jsonBody).getBoolean("ok"))

      // 4. Resume / allow-reconnect while offline -> 202 Accepted with policy_saved=true & offlineResumePending persisted
      val allowResp = dispatch(h.router, "POST", "/api/v1/clients/$target/allow-reconnect", token = h.token)
      assertEquals(202, allowResp.statusCode)
      val allowJson = JSONObject(allowResp.jsonBody)
      assertEquals("ALLOW", allowJson.getString("desired_access"))
      assertTrue(allowJson.getBoolean("policy_saved_bool"))
      assertEquals("VERIFIED", allowJson.getString("policy_saved"))
      assertTrue(allowJson.has("native_verification"))
      assertTrue(allowJson.has("verification_timestamp"))

      val persistedBeforeRestart = h.policyStore.getPolicy(target)!!
      assertEquals(SharingAuthState.ACTIVE, persistedBeforeRestart.desiredSharing)
      assertTrue(persistedBeforeRestart.offlineResumePending)

      // 5. Simulate app restart by rebuilding repository over same persisted stores without clearing
      val h2 = buildHarness(fakeService = h.service, clearStores = false)
      val persistedAfterRestart = h2.policyStore.getPolicy(target)!!
      assertEquals(SharingAuthState.ACTIVE, persistedAfterRestart.desiredSharing)
      assertTrue(persistedAfterRestart.offlineResumePending)

      // 6. Client reconnects -> reconciles native resume once, clears offlineResumePending, and never re-pauses
      h2.service.invokedCalls.clear()
      h2.service.associatedMacs.add(target)
      h2.repo.refreshSnapshotOnly()

      assertTrue(h2.service.invokedCalls.any { it.first == target && !it.second })
      assertFalse(h2.service.invokedCalls.any { it.first == target && it.second })
      assertFalse(h2.policyStore.getPolicy(target)!!.offlineResumePending)
      val reconnectedClient = h2.repo.uiState.value.clients.first { it.associationMac == target }
      assertEquals(AssociationState.ONLINE, reconnectedClient.associationState)
      assertEquals(SharingAuthState.ACTIVE, reconnectedClient.desiredSharing)
      assertEquals(NativeEnforcementState.CONFIRMED_ACTIVE, reconnectedClient.nativeEnforcementState)
    }

  @Test
  fun `independent pause reasons use OR semantics and credits preserve manual pause`() = runBlocking {
    val h = buildHarness()
    val target = "aa:bb:cc:dd:ee:02"

    // Apply quota of 10MB and exhaust it -> DATA_QUOTA_EXHAUSTED
    h.repo.putClientPolicyByMac(mac = target, quotaMb = 10L, timeMinutes = null, enabled = true, caller = "TEST")
    h.service.totalBytesByMac[target] = 11L * 1024L * 1024L
    h.repo.refreshSnapshotOnly()

    // Also add manual pause
    val manualPause = h.repo.pauseClientByMac(mac = target, caller = "TEST", reason = "manual_pause")
    assertTrue(manualPause.ok)
    assertTrue(PauseReason.DATA_QUOTA_EXHAUSTED in h.policyStore.getPolicy(target)!!.effectivePauseReasons)
    assertTrue(PauseReason.MANUAL_PAUSE in h.policyStore.getPolicy(target)!!.effectivePauseReasons)

    // Add credits (+50MB) -> DATA_QUOTA_EXHAUSTED clears, MANUAL_PAUSE stays!
    val creditRes = h.repo.grantClientCreditsByMac(mac = target, addDataMb = 50L, addTimeMinutes = null, caller = "TEST")
    assertTrue(creditRes.ok)
    val afterCreditReasons = h.policyStore.getPolicy(target)!!.effectivePauseReasons
    assertFalse(PauseReason.DATA_QUOTA_EXHAUSTED in afterCreditReasons)
    assertTrue(PauseReason.MANUAL_PAUSE in afterCreditReasons)
    assertEquals(SharingAuthState.PAUSED, h.policyStore.getPolicy(target)!!.desiredSharing)

    // Now explicit manual resume restores access because no other reason remains
    val resumeRes = h.repo.resumeClientByMac(mac = target, caller = "TEST", reason = "manual_resume")
    assertTrue(resumeRes.ok)
    assertTrue(h.policyStore.getPolicy(target)!!.effectivePauseReasons.isEmpty())
    assertEquals(SharingAuthState.ACTIVE, h.policyStore.getPolicy(target)!!.desiredSharing)
  }

  @Test
  fun `schedule evaluator handles exact boundaries cross-midnight start-day overlaps override DST and validation`() {
    val utc = TimeZone.getTimeZone("UTC")
    fun utcMs(year: Int, month: Int, day: Int, hour: Int, min: Int): Long {
      return GregorianCalendar(utc).apply {
        set(year, month, day, hour, min, 0)
        set(Calendar.MILLISECOND, 0)
      }.timeInMillis
    }

    // Dec 19 2026 is a Saturday (ISO weekday 6); Dec 20 is Sunday (ISO weekday 7)
    val satCrossMidnight =
      ScheduleWindow(
        id = "sat_night",
        mac = "aa:bb:cc:dd:ee:02",
        label = "Weekend Night",
        startTime = "23:00",
        endTime = "08:00",
        daysOfWeek = setOf(6), // Start-day attribution: Saturday night ONLY
        timezoneId = "UTC",
      )

    assertFalse(ScheduleEvaluator.isWindowActiveAt(satCrossMidnight, utcMs(2026, Calendar.DECEMBER, 19, 22, 59)))
    assertTrue(ScheduleEvaluator.isWindowActiveAt(satCrossMidnight, utcMs(2026, Calendar.DECEMBER, 19, 23, 0)))
    assertTrue(ScheduleEvaluator.isWindowActiveAt(satCrossMidnight, utcMs(2026, Calendar.DECEMBER, 20, 7, 59)))
    assertFalse(ScheduleEvaluator.isWindowActiveAt(satCrossMidnight, utcMs(2026, Calendar.DECEMBER, 20, 8, 0)))
    // Sunday night at 23:30 should NOT trigger because only Saturday was checked
    assertFalse(ScheduleEvaluator.isWindowActiveAt(satCrossMidnight, utcMs(2026, Calendar.DECEMBER, 20, 23, 30)))

    // Overlapping OR windows: 18:00-21:00 and 20:00-23:00
    val winA =
      ScheduleWindow(
        id = "wA",
        mac = "aa:bb:cc:dd:ee:02",
        label = "Evening Study",
        startTime = "18:00",
        endTime = "21:00",
        daysOfWeek = setOf(1, 2, 3, 4, 5, 6, 7),
        timezoneId = "UTC",
      )
    val winB =
      ScheduleWindow(
        id = "wB",
        mac = "aa:bb:cc:dd:ee:02",
        label = "Night Bedtime",
        startTime = "20:00",
        endTime = "23:00",
        daysOfWeek = setOf(1, 2, 3, 4, 5, 6, 7),
        timezoneId = "UTC",
      )
    val evalOverlap = ScheduleEvaluator.evaluate(listOf(winA, winB), utcMs(2026, Calendar.DECEMBER, 19, 21, 30))
    assertTrue(evalOverlap.isSchedulePaused)
    assertTrue(evalOverlap.overlapWarnings.isNotEmpty())
    assertEquals("RESUME", evalOverlap.nextTransition?.action)
    assertEquals(utcMs(2026, Calendar.DECEMBER, 19, 23, 0), evalOverlap.nextTransition?.atMs)

    // Temporary override suspends pause until overrideUntilMs
    val ovEnd = utcMs(2026, Calendar.DECEMBER, 19, 22, 15)
    val overridden = listOf(winA.copy(overrideUntilMs = ovEnd), winB.copy(overrideUntilMs = ovEnd))
    assertFalse(ScheduleEvaluator.evaluate(overridden, utcMs(2026, Calendar.DECEMBER, 19, 21, 30)).isSchedulePaused)
    assertTrue(ScheduleEvaluator.evaluate(overridden, utcMs(2026, Calendar.DECEMBER, 19, 22, 15)).isSchedulePaused)

    // DST Spring Forward in America/New_York (2026-03-08 02:00 jumps to 03:00)
    val nyTz = TimeZone.getTimeZone("America/New_York")
    val nyBefore = GregorianCalendar(nyTz).apply { set(2026, Calendar.MARCH, 8, 1, 59, 0); set(Calendar.MILLISECOND, 0) }.timeInMillis
    val dstWin =
      ScheduleWindow(
        id = "dst",
        mac = "aa:bb:cc:dd:ee:02",
        label = "Morning",
        startTime = "03:30",
        endTime = "04:30",
        daysOfWeek = setOf(7),
        timezoneId = "America/New_York",
      )
    val nextDst = ScheduleEvaluator.computeNextTransition(listOf(dstWin), nyBefore)
    assertNotNull(nextDst)
    assertEquals("PAUSE", nextDst!!.action)

    // Validation rejects equal start/end when fullDay24h == false & invalid timezone
    assertEquals(
      "EQUAL_START_END",
      ScheduleEvaluator.validateWindow(
        ScheduleWindow(id = "bad1", mac = "aa:bb:cc:dd:ee:02", startTime = "10:00", endTime = "10:00", fullDay24h = false)
      )?.code,
    )
    assertNull(
      ScheduleEvaluator.validateWindow(
        ScheduleWindow(id = "ok24", mac = "aa:bb:cc:dd:ee:02", startTime = "10:00", endTime = "10:00", fullDay24h = true)
      )
    )
    assertEquals(
      "INVALID_TIMEZONE",
      ScheduleEvaluator.validateWindow(
        ScheduleWindow(id = "badtz", mac = "aa:bb:cc:dd:ee:02", timezoneId = "Mars/Olympus")
      )?.code,
    )
  }

  @Test
  fun `rest schedule CRUD override and precision endpoints enforce auth and validate inputs`() =
    runBlocking {
      val h = buildHarness()
      val mac = "aa:bb:cc:dd:ee:02"

      // Unauthenticated rejected
      val unauth = dispatch(h.router, "GET", "/api/v1/clients/$mac/schedules")
      assertEquals(401, unauth.statusCode)

      // PUT schedules succeeds with Bearer
      val putBody =
        JSONObject()
          .put(
            "schedules",
            JSONArray().put(
              JSONObject()
                .put("id", "bed1")
                .put("label", "Bedtime")
                .put("enabled", true)
                .put("start_time", "00:00")
                .put("end_time", "23:59")
                .put("days_of_week", JSONArray(listOf(1, 2, 3, 4, 5, 6, 7)))
                .put("timezone", "UTC"),
            ),
          )
          .toString()
      val putRes = dispatch(h.router, "PUT", "/api/v1/clients/$mac/schedules", token = h.token, body = putBody)
      assertEquals(200, putRes.statusCode)
      val putJson = JSONObject(putRes.jsonBody)
      assertTrue(putJson.getBoolean("ok"))
      assertEquals(1, putJson.getJSONArray("schedules").length())

      // Client status reflects SCHEDULE pause reason and status field reports precision mode
      val getRes = dispatch(h.router, "GET", "/api/v1/clients/$mac/schedules", token = h.token)
      assertEquals(200, getRes.statusCode)
      val statusRes = dispatch(h.router, "GET", "/api/v1/status", token = h.token)
      assertEquals(200, statusRes.statusCode)
      val statusJson = JSONObject(statusRes.jsonBody)
      assertTrue(statusJson.has("schedule_precision"))
      assertTrue(
        statusJson.getString("schedule_precision") == SchedulePrecisionMode.EXACT.wireName ||
          statusJson.getString("schedule_precision") == SchedulePrecisionMode.INEXACT_FALLBACK.wireName,
      )

      // Invalid timezone -> 422
      val badPutBody =
        JSONObject()
          .put(
            "windows",
            JSONArray().put(
              JSONObject()
                .put("id", "bad")
                .put("start_time", "22:00")
                .put("end_time", "07:00")
                .put("timezone", "Invalid/Zone"),
            ),
          )
          .toString()
      val badPut = dispatch(h.router, "PUT", "/api/v1/clients/$mac/schedules", token = h.token, body = badPutBody)
      assertEquals(422, badPut.statusCode)

      // Temporary override 30 min -> clears active schedule pause
      val overrideRes =
        dispatch(
          h.router,
          "POST",
          "/api/v1/clients/$mac/schedules/override",
          token = h.token,
          body = """{"override_minutes":30,"reason":"Test homework"}""",
        )
      assertEquals(200, overrideRes.statusCode)
      assertFalse(PauseReason.SCHEDULE in h.policyStore.getPolicy(mac)!!.effectivePauseReasons)

      // DELETE schedules -> 200
      val delRes = dispatch(h.router, "DELETE", "/api/v1/clients/$mac/schedules", token = h.token)
      assertEquals(200, delRes.statusCode)
      assertEquals(0, JSONObject(delRes.jsonBody).getJSONArray("schedules").length())
    }

  @Test
  fun `compose ui renders offline reconnect schedule button and settings exact alarm card cleanly`() {
    val offlinePausedClient =
      TestClient(
        associationMac = "aa:bb:cc:dd:ee:02",
        label = "Kid Tablet",
        discoverySource = "PolicyStore",
        isCurrentlyAssociated = false,
        associationState = AssociationState.OFFLINE,
        desiredSharing = SharingAuthState.PAUSED,
        nativeEnforcementState = NativeEnforcementState.UNVERIFIED,
        operationalStatus = ClientOperationalStatus.PAUSED,
        pauseState = PauseObservedState.UNVERIFIED_DISCONNECTED,
        enforcementVerdict = EnforcementVerdict.APPLIED_UNVERIFIED,
        offlineResumePending = false,
        scheduleSummary =
          ClientScheduleSummary(
            mac = "aa:bb:cc:dd:ee:02",
            totalCount = 1,
            enabledCount = 1,
            currentlyPausedBySchedule = true,
            activeLabels = listOf("Bedtime"),
          ),
        lastSeenAtMs = 1000L,
      )
    val uiState =
      HotspotUiState(
        shizukuStatus = ShizukuStatus.AUTHORIZED_CONNECTED,
        shizukuDiagnostics =
          ShizukuDiagnostics(
            providerRegistered = true,
            binderAlive = true,
            permissionGranted = true,
            userServiceState = UserServiceState.BOUND,
          ),
        hotspotState = HotspotRuntimeState.RUNNING,
        clients = listOf(offlinePausedClient),
        pauseInvestigation =
          NativePauseInvestigationState(
            verdict = PauseCapabilityVerdict.DISCOVERED_AND_AUTHORIZED,
            canInvokePauseResume = true,
          ),
        schedulePrecisionMode = SchedulePrecisionMode.INEXACT_FALLBACK,
        exactAlarmPermissionGranted = false,
      )

    composeTestRule.setContent {
      HotspotPocTheme {
        HotspotScreen(
          state = uiState,
          wifiPermissionGranted = true,
          onRequestWifiPermission = {},
          onRefreshProbe = {},
          onRequestShizukuPermission = {},
          onRestoreOriginalConfig = {},
          onUpdateClientLabel = { _, _ -> },
          onCopyReport = { "" },
          onConfirmPending = {},
          onDismissPending = {},
        )
      }
    }
    composeTestRule.waitForIdle()

    composeTestRule.onNodeWithTag("nav_clients").performClick()
    composeTestRule.waitForIdle()
    composeTestRule
      .onNodeWithTag("clients_tab_list")
      .performScrollToNode(hasTestTag("resume_client_aa:bb:cc:dd:ee:02"))
    composeTestRule.onNodeWithTag("resume_client_aa:bb:cc:dd:ee:02").performScrollTo().assertIsDisplayed()
    composeTestRule.onNodeWithTag("schedule_client_aa:bb:cc:dd:ee:02").performScrollTo().assertIsDisplayed()
    composeTestRule.onNodeWithTag("client_schedule_summary_aa:bb:cc:dd:ee:02").performScrollTo().assertIsDisplayed()

    composeTestRule.onNodeWithTag("nav_settings").performClick()
    composeTestRule.waitForIdle()
    composeTestRule
      .onNodeWithTag("settings_tab_list")
      .performScrollToNode(hasTestTag("schedule_precision_card"))
    composeTestRule.onNodeWithTag("schedule_precision_pill").performScrollTo().assertIsDisplayed()
    composeTestRule.onNodeWithTag("request_exact_alarm_button").performScrollTo().assertIsDisplayed()
  }

  @Test
  fun `redesigned embedded web assets include v013 schedule offline console and omit forbidden strings`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val html = context.assets.open("web/index.html").bufferedReader().use { it.readText() }
    val css = context.assets.open("web/styles.css").bufferedReader().use { it.readText() }
    val js = context.assets.open("web/app.js").bufferedReader().use { it.readText() }

    listOf(html, css, js).forEach { content ->
      assertFalse(content.contains("S23 Ultra"))
      assertFalse(content.contains("Não verificado"))
      assertFalse(content.contains("Not Verified"))
    }
    assertTrue(html.contains("data-client-filter=\"attention\"") && html.contains("Needs attention"))
    assertTrue(html.contains("data-jump=\"#dns\"") && html.contains("id=\"dns\""))
    assertTrue(css.contains("--bg: #0b0e14"))
    assertTrue(js.contains("/schedules"))
    assertTrue(js.contains("/allow-reconnect"))
    assertTrue(js.contains("Allow reconnect"))
    assertTrue(js.contains("Wi-Fi Sharing: no measurement available"))
    assertTrue(js.contains("Available: Unlimited"))
  }
}
