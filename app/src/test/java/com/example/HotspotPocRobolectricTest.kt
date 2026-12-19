package com.example

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.test.core.app.ApplicationProvider
import com.example.data.ClientPolicyStore
import com.example.data.ConfigBackupStore
import com.example.policy.PolicyReconcileLogic
import com.example.policy.ReconcileDecision
import com.example.policy.ReconcileRetryTracker
import com.example.logging.StructuredDiagnosticLogger
import com.example.model.CapabilityName
import com.example.model.CapabilityProbeEntry
import com.example.model.CapabilityStatus
import com.example.model.ClientPolicyMode
import com.example.model.ClientPolicyRecord
import com.example.model.DesiredAccess
import com.example.model.EnforcementVerdict
import com.example.model.GlobalQuotaState
import com.example.model.HotspotRuntimeState
import com.example.model.HotspotUiState
import com.example.model.LastPolicyVerificationSummary
import com.example.model.NativePauseInvestigationState
import com.example.model.ObservedAccess
import com.example.model.OperationStatus
import com.example.model.PauseCapabilityVerdict
import com.example.model.PauseObservedState
import com.example.model.PauseStateDiffEntry
import com.example.model.PauseStateSnapshot
import com.example.model.PendingConfirmation
import com.example.model.PolicyStageStatus
import com.example.model.SharingAuthState
import com.example.model.ShizukuDiagnostics
import com.example.model.ShizukuStatus
import com.example.model.TestClient
import com.example.model.UserServiceState
import com.example.shizuku.SamsungSemWifiTelemetry
import com.example.shizuku.ShellContextResolver
import com.example.shizuku.SoftApPrivilegedService
import com.example.ui.HotspotScreen
import com.example.ui.theme.HotspotPocTheme
import com.example.verification.ObservationSnapshot
import com.example.verification.PauseStateDiffEngine
import com.example.verification.VerificationMonitor
import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class HotspotPocRobolectricTest {

  @get:Rule val composeTestRule = createComposeRule()

  @Test
  fun `logger redacts passphrases and formats structured entries`() {
    val logger = StructuredDiagnosticLogger()
    logger.logPolicyRequest("PAUSE_SHARING", "aa:bb:cc:dd:ee:ff", "a1b2c3")
    logger.logPolicyApiResult("PAUSE_SHARING", false, "SecurityException passphrase=SuperSecret123")
    val entries = logger.entries.value
    assertEquals(2, entries.size)
    assertTrue(entries[0].line.contains("POLICY_REQUEST action=PAUSE_SHARING targetMac=aa:bb:cc:dd:ee:ff"))
    assertFalse(entries[1].line.contains("SuperSecret123"))
    assertTrue(entries[1].line.contains("[REDACTED]"))
  }

  @Test
  fun `verification monitor marks NOT_ENFORCED when client remains associated`() = runTest {
    val monitor = VerificationMonitor(observationWindowMs = 100L, pollIntervalMs = 25L)
    val outcome =
      monitor.verifyBlock(
        targetMac = "aa:bb:cc:dd:ee:01",
        otherPreviouslyAssociatedMacs = setOf("aa:bb:cc:dd:ee:02"),
      ) {
        ObservationSnapshot(
          associatedMacs = setOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"),
          blockedAttemptMacsSinceAction = emptySet(),
          observedAtMs = 1000L,
        )
      }
    assertEquals(ObservedAccess.NOT_ENFORCED, outcome.finalState)
    assertTrue(outcome.stillAssociated)
    assertTrue(outcome.unrelatedClientIntact)
  }

  @Test
  fun `verification monitor marks BLOCKED_VERIFIED only when disassociated and rejoin blocked`() =
    runTest {
      val monitor = VerificationMonitor(observationWindowMs = 120L, pollIntervalMs = 25L)
      var callCount = 0
      val outcome =
        monitor.verifyBlock(
          targetMac = "aa:bb:cc:dd:ee:01",
          otherPreviouslyAssociatedMacs = setOf("aa:bb:cc:dd:ee:02"),
        ) {
          callCount++
          ObservationSnapshot(
            associatedMacs = setOf("aa:bb:cc:dd:ee:02"),
            blockedAttemptMacsSinceAction =
              if (callCount >= 2) setOf("aa:bb:cc:dd:ee:01") else emptySet(),
            observedAtMs = 1000L + callCount,
          )
        }
      assertEquals(ObservedAccess.BLOCKED_VERIFIED, outcome.finalState)
      assertFalse(outcome.stillAssociated)
      assertEquals(false, outcome.reconnectAllowed)
      assertTrue(outcome.unrelatedClientIntact)
    }

  @Test
  fun `config backup store preserves initial softap and global quota backups until cleared`() = runTest {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val store = ConfigBackupStore(context)
    store.clearBackup()
    store.clearGlobalQuotaBackup()

    val first = store.saveBackupIfAbsent("{\"ssid\":\"Original\"}", "hash1")
    val second = store.saveBackupIfAbsent("{\"ssid\":\"Mutated\"}", "hash2")
    assertEquals("hash1", first.configHash)
    assertEquals("hash1", second.configHash)

    val q1 = store.saveOriginalGlobalQuotaIfAbsent(100_000L)
    val q2 = store.saveOriginalGlobalQuotaIfAbsent(250_000L)
    assertEquals(100_000L, q1)
    assertEquals(100_000L, q2)
    assertEquals(100_000L, store.getOriginalGlobalQuotaRaw())

    store.saveClientLabel("AA:BB:CC:DD:EE:01", "Test Phone A")
    assertEquals("Test Phone A", store.getClientLabels()["aa:bb:cc:dd:ee:01"])
  }

  @Test
  fun `ui omits MAC block allow controls and disables Pause Resume when uncallable`() {
    val testClient =
      TestClient(
        associationMac = "aa:bb:cc:dd:ee:01",
        label = "Test Phone A",
        discoverySource = "WifiManager.SoftApCallback",
        isCurrentlyAssociated = true,
        desiredSharing = SharingAuthState.ACTIVE,
        pauseState = PauseObservedState.SHARING_ACTIVE,
        lastSeenAtMs = 1000L,
      )
    val state =
      HotspotUiState(
        shizukuStatus = ShizukuStatus.AUTHORIZED_CONNECTED,
        hotspotState = HotspotRuntimeState.RUNNING,
        pauseInvestigation =
          NativePauseInvestigationState(
            verdict = PauseCapabilityVerdict.NO_USABLE_API_FOUND,
            canInvokePauseResume = false,
          ),
        clients = listOf(testClient),
      )

    composeTestRule.setContent {
      HotspotPocTheme {
        HotspotScreen(
          state = state,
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

    composeTestRule.onNodeWithTag("hotspot_state_badge").assertIsDisplayed()
    composeTestRule.onNodeWithTag("nav_clients").performClick()
    composeTestRule.waitForIdle()
    composeTestRule
      .onNodeWithTag("clients_tab_list")
      .performScrollToNode(hasTestTag("pause_client_aa:bb:cc:dd:ee:01"))
    composeTestRule.onNodeWithTag("pause_client_aa:bb:cc:dd:ee:01").assertIsNotEnabled()
    composeTestRule.onNodeWithTag("resume_client_aa:bb:cc:dd:ee:01").assertDoesNotExist()

    // Ensure legacy MAC-ACL primary actions & Allowlist experiment remain absent
    composeTestRule.onNodeWithTag("block_client_aa:bb:cc:dd:ee:01").assertDoesNotExist()
    composeTestRule.onNodeWithTag("allow_client_aa:bb:cc:dd:ee:01").assertDoesNotExist()
    composeTestRule.onNodeWithTag("allowlist_experiment_switch").assertDoesNotExist()
  }

  @Test
  fun `ui displays PauseClient confirmation dialog and triggers callback`() {
    val testClient =
      TestClient(
        associationMac = "aa:bb:cc:dd:ee:01",
        label = "Test Phone A",
        discoverySource = "WifiManager.SoftApCallback",
        isCurrentlyAssociated = true,
        desiredSharing = SharingAuthState.ACTIVE,
        pauseState = PauseObservedState.SHARING_ACTIVE,
        lastSeenAtMs = 1000L,
      )
    val state =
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
        pauseInvestigation =
          NativePauseInvestigationState(
            verdict = PauseCapabilityVerdict.DISCOVERED_AND_AUTHORIZED,
            canInvokePauseResume = true,
          ),
        clients = listOf(testClient),
        pendingConfirmation = PendingConfirmation.PauseClient(testClient),
      )
    var confirmed = false

    composeTestRule.setContent {
      HotspotPocTheme {
        HotspotScreen(
          state = state,
          wifiPermissionGranted = true,
          onRequestWifiPermission = {},
          onRefreshProbe = {},
          onRequestShizukuPermission = {},
          onRestoreOriginalConfig = {},
          onUpdateClientLabel = { _, _ -> },
          onCopyReport = { "" },
          onConfirmPending = { confirmed = true },
          onDismissPending = {},
        )
      }
    }
    composeTestRule.waitForIdle()

    composeTestRule.onNodeWithTag("confirm_policy_dialog_button").assertIsDisplayed().performClick()
    assertTrue(confirmed)
  }

  @Test
  fun `ui enables Pause and Resume buttons when native Pause Sharing is authorized`() {
    val testClient =
      TestClient(
        associationMac = "aa:bb:cc:dd:ee:01",
        label = "Test Phone A",
        discoverySource = "WifiManager.SoftApCallback",
        isCurrentlyAssociated = true,
        desiredSharing = SharingAuthState.ACTIVE,
        pauseState = PauseObservedState.SHARING_ACTIVE,
        lastSeenAtMs = 1000L,
      )
    val state =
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
        pauseInvestigation =
          NativePauseInvestigationState(
            verdict = PauseCapabilityVerdict.DISCOVERED_AND_AUTHORIZED,
            canInvokePauseResume = true,
          ),
        clients = listOf(testClient),
      )

    composeTestRule.setContent {
      HotspotPocTheme {
        HotspotScreen(
          state = state,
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
      .performScrollToNode(hasTestTag("pause_client_aa:bb:cc:dd:ee:01"))
    composeTestRule.onNodeWithTag("pause_client_aa:bb:cc:dd:ee:01").assertIsEnabled()
    composeTestRule.onNodeWithTag("resume_client_aa:bb:cc:dd:ee:01").assertDoesNotExist()
  }

  @Test
  fun `manifest registers ShizukuProvider for Shizuku binder delivery`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val authority = "${context.packageName}.shizuku"
    val providerInfo = context.packageManager.resolveContentProvider(authority, 0)
    assertTrue("Expected ShizukuProvider at $authority", providerInfo != null)
    assertEquals("rikka.shizuku.ShizukuProvider", providerInfo?.name)
    assertTrue("ShizukuProvider must be exported", providerInfo?.exported == true)
  }

  @Test
  fun `privileged service reports execution identity and isolates probe exceptions`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val service = SoftApPrivilegedService(context)
    val identityJson = JSONObject(service.getExecutionIdentity())
    assertTrue(identityJson.getBoolean("ok"))
    assertTrue(identityJson.getInt("uid") >= 0)
    assertTrue(identityJson.has("attributionPackage"))
    assertTrue(identityJson.has("wifiManagerOpPackage"))
    assertTrue(identityJson.has("connectivityManagerOpPackage"))

    val probeJson = JSONObject(service.probeEnvironmentAndCapabilities())
    assertFalse(probeJson.has("ok") && !probeJson.getBoolean("ok"))
    assertTrue(probeJson.has("env"))
    assertTrue(probeJson.has("capabilities"))
    assertTrue(probeJson.has("apiInventory"))
    assertEquals(
      identityJson.getString("attributionPackage"),
      probeJson.getJSONObject("env").getString("attributionPackage"),
    )
  }

  @Test
  fun `shell context resolver handles null raw context without crashing`() {
    val resolved = ShellContextResolver.resolve(null)
    assertEquals("null", resolved.rawContextPackage)
    assertTrue(resolved.uid >= 0)
    assertTrue(resolved.pid >= 0)
    assertTrue(resolved.resolutionNote.isNotBlank())
  }

  @Test
  fun `ui displays UID attribution and expands capability stack trace`() {
    val sampleTrace =
      "java.lang.SecurityException: WifiService requires NETWORK_SETTINGS\n\tat android.net.wifi.WifiManager.registerSoftApCallback(WifiManager.java:1234)"
    val state =
      HotspotUiState(
        shizukuStatus = ShizukuStatus.AUTHORIZED_CONNECTED,
        shizukuDiagnostics =
          ShizukuDiagnostics(
            providerRegistered = true,
            binderAlive = true,
            shizukuVersion = 13,
            shizukuServerUid = 2000,
            permissionGranted = true,
            userServiceState = UserServiceState.BOUND,
            userServiceUid = 2000,
            userServicePid = 9876,
            rawContextPackage = "com.aistudio.hotspotpoc.kxmpzq",
            attributionPackage = "com.android.shell",
            attributionUid = 2000,
            contextResolutionNote = "createPackageContext(com.android.shell)->op=com.android.shell",
          ),
        capabilities =
          listOf(
            CapabilityProbeEntry(
              name = CapabilityName.CLIENT_DISCOVERY,
              status = CapabilityStatus.SUPPORTED_BUT_PERMISSION_DENIED,
              executionUid = 2000,
              apiSurface = "WifiManager.registerSoftApCallback",
              detail = "Registration failed from uid=2000 (opPkg=com.android.shell).",
              exceptionSummary = "SecurityException: WifiService requires NETWORK_SETTINGS",
              stackTrace = sampleTrace,
            )
          ),
      )

    composeTestRule.setContent {
      HotspotPocTheme {
        HotspotScreen(
          state = state,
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

    composeTestRule.onNodeWithTag("nav_server").performClick()
    composeTestRule.waitForIdle()
    composeTestRule
      .onNodeWithTag("server_tab_list")
      .performScrollToNode(hasTestTag("open_advanced_diagnostics_button"))
    composeTestRule.onNodeWithTag("open_advanced_diagnostics_button").performClick()
    composeTestRule.waitForIdle()

    composeTestRule
      .onNodeWithTag("advanced_diagnostics_list")
      .performScrollToNode(hasTestTag("uid_attribution_row"))
    composeTestRule.onNodeWithTag("uid_attribution_row").assertIsDisplayed()
    composeTestRule.onNodeWithTag("package_attribution_row").assertIsDisplayed()

    composeTestRule
      .onNodeWithTag("advanced_diagnostics_list")
      .performScrollToNode(hasTestTag("toggle_stacktrace_CLIENT_DISCOVERY"))
    composeTestRule.onNodeWithTag("toggle_stacktrace_CLIENT_DISCOVERY").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("stacktrace_text_CLIENT_DISCOVERY").assertIsDisplayed()
  }

  @Test
  fun `verification monitor detects hotspot interruption and reports firmware disconnect limitation`() =
    runTest {
      val monitor = VerificationMonitor(observationWindowMs = 80L, pollIntervalMs = 20L)
      var step = 0
      val outcome =
        monitor.verifyBlock(
          targetMac = "aa:bb:cc:dd:ee:01",
          otherPreviouslyAssociatedMacs = setOf("aa:bb:cc:dd:ee:02"),
        ) {
          step++
          ObservationSnapshot(
            associatedMacs = setOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"),
            blockedAttemptMacsSinceAction = emptySet(),
            observedAtMs = 2000L + step,
            hotspotState =
              if (step == 2) HotspotRuntimeState.STOPPED else HotspotRuntimeState.RUNNING,
          )
        }
      assertEquals(ObservedAccess.NOT_ENFORCED, outcome.finalState)
      assertFalse(outcome.hotspotContinuedRunning)
      assertTrue(outcome.summary.contains("immediate force-disconnect unsupported"))
    }

  @Test
  fun `ui displays LastPolicySummaryCard and separated WiFi Sharing Desired pills`() {
    val testClient =
      TestClient(
        associationMac = "aa:bb:cc:dd:ee:01",
        label = "Test Phone A",
        discoverySource = "WifiManager.SoftApCallback",
        isCurrentlyAssociated = true,
        desiredSharing = SharingAuthState.PAUSED,
        pauseState = PauseObservedState.CALL_SUCCEEDED_PAUSE_UNVERIFIED,
        pauseOperationStatus = OperationStatus.APPLIED,
        lastSeenAtMs = 1000L,
      )
    val state =
      HotspotUiState(
        shizukuStatus = ShizukuStatus.AUTHORIZED_CONNECTED,
        hotspotState = HotspotRuntimeState.RUNNING,
        clients = listOf(testClient),
        lastPolicySummary =
          LastPolicyVerificationSummary(
            action = "PAUSE_SHARING",
            targetMac = "aa:bb:cc:dd:ee:01",
            policySaved = PolicyStageStatus.VERIFIED,
            policyApplied = PolicyStageStatus.VERIFIED,
            enforcementStatus = ObservedAccess.ALLOWED,
            operationStatus = OperationStatus.APPLIED,
            forceDisconnectDetail = "N/A (Pause Sharing preserves Wi-Fi association)",
            unrelatedClientsIntact = true,
            hotspotContinuedRunning = true,
            detail = "Called setWifiApClientDataPaused(aa:bb:cc:dd:ee:01, true).",
          ),
      )

    composeTestRule.setContent {
      HotspotPocTheme {
        HotspotScreen(
          state = state,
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
      .performScrollToNode(hasTestTag("last_policy_summary_card"))
    composeTestRule.onNodeWithTag("last_policy_summary_card").performScrollTo().assertIsDisplayed()

    composeTestRule
      .onNodeWithTag("client_wifi_status_aa:bb:cc:dd:ee:01")
      .performScrollTo()
      .assertIsDisplayed()
    composeTestRule
      .onNodeWithTag("client_pause_status_aa:bb:cc:dd:ee:01")
      .performScrollTo()
      .assertIsDisplayed()
    composeTestRule
      .onNodeWithTag("client_enforcement_verdict_aa:bb:cc:dd:ee:01")
      .performScrollTo()
      .assertIsDisplayed()
    composeTestRule
      .onNodeWithTag("client_desired_sharing_aa:bb:cc:dd:ee:01")
      .performScrollTo()
      .assertIsDisplayed()
  }

  @Test
  fun `logger records connected macs and includes Scope A B C sections in export`() {
    val logger = StructuredDiagnosticLogger()
    logger.logSoftAp(
      state = HotspotRuntimeState.RUNNING,
      clientCount = 2,
      observedAtMs = 5000L,
      connectedMacs = listOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"),
    )
    assertTrue(logger.entries.value.single().line.contains("macs=aa:bb:cc:dd:ee:01,aa:bb:cc:dd:ee:02"))

    val report =
      logger.buildExportReport(
        env = com.example.model.DeviceEnvironment(),
        shizukuDiag = ShizukuDiagnostics(),
        capabilities = emptyList(),
        inventory = emptyList(),
        recommendation = "PROCEED",
        lastPolicySummary =
          LastPolicyVerificationSummary(
            action = "PAUSE_SHARING",
            targetMac = "aa:bb:cc:dd:ee:01",
            policySaved = PolicyStageStatus.VERIFIED,
            policyApplied = PolicyStageStatus.VERIFIED,
            enforcementStatus = ObservedAccess.ALLOWED,
            operationStatus = OperationStatus.VERIFIED,
            forceDisconnectDetail = "N/A",
            unrelatedClientsIntact = true,
            hotspotContinuedRunning = true,
            detail = "Verified paused with Wi-Fi connected",
          ),
        globalQuota =
          GlobalQuotaState(
            readable = true,
            dailyDataLimitRaw = 500_000_000L,
            todaysTotalUsageRaw = 12_000_000L,
            originalBackupLimitRaw = 0L,
            setMethodPresent = true,
            setMethodSignature = "SemWifiManager.setWifiApDailyDataLimit(long)",
          ),
        lastNativeLimitProbeDetail = "Scope B setWifiApClientMobileDataLimit(aa:bb:cc:dd:ee:01, 10485760)",
      )
    assertTrue(report.contains("Galaxy Hotspot Manager POC v${BuildConfig.VERSION_NAME}"))
    assertTrue(report.contains("Last Verification (PAUSE_SHARING · aa:bb:cc:dd:ee:01)"))
    assertTrue(report.contains("OpStatus: VERIFIED"))
    assertTrue(report.contains("Scope B Per-Client Limit Probe"))
    assertTrue(report.contains("Scope C Global Entire-Hotspot Daily Quota"))
    assertTrue(report.contains("DailyLimitRaw: 500000000"))
  }

  @Test
  fun `pause inspector and Scope B C probes execute safely inside privileged service`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val service = SoftApPrivilegedService(context)

    val pauseJson = JSONObject(service.inspectNativePauseCapabilities())
    assertEquals("NO_USABLE_API_FOUND", pauseJson.getString("verdict"))
    assertFalse(pauseJson.getBoolean("canInvokePauseResume"))
    assertTrue(pauseJson.has("binderServices"))
    assertTrue(pauseJson.has("methodCandidates"))
    assertTrue(pauseJson.has("shellProbes"))

    val snapJson = JSONObject(service.capturePauseDiagnosticState("BASELINE_BEFORE_PAUSE"))
    assertTrue(snapJson.getBoolean("ok"))
    assertTrue(snapJson.has("semGetters"))
    assertTrue(snapJson.has("settingsKeys"))

    val invokeJson =
      JSONObject(service.invokeNativePauseSharing("aa:bb:cc:dd:ee:01", true, ""))
    assertFalse(invokeJson.getBoolean("ok"))
    assertTrue(invokeJson.getString("error").isNotBlank())

    val scopeBDataJson =
      JSONObject(service.probePerClientNativeLimit("aa:bb:cc:dd:ee:01", "MOBILE_DATA", 10_485_760L))
    assertFalse(scopeBDataJson.getBoolean("ok"))
    assertTrue(scopeBDataJson.getString("error").isNotBlank())

    val scopeBTimeJson =
      JSONObject(service.probePerClientNativeLimit("aa:bb:cc:dd:ee:01", "TIME", 5L))
    assertFalse(scopeBTimeJson.getBoolean("ok"))
    assertTrue(scopeBTimeJson.getString("error").isNotBlank())

    val scopeCReadJson = JSONObject(service.probeGlobalHotspotQuota("READ", 0L))
    assertEquals("READ", scopeCReadJson.getString("action"))
    assertTrue(scopeCReadJson.has("readable"))
    assertTrue(scopeCReadJson.has("setMethodPresent"))
    assertTrue(JSONObject(service.getHotspotSnapshot()).has("globalQuota"))

    val scopeCSetJson = JSONObject(service.probeGlobalHotspotQuota("SET", 1_000_000L))
    assertFalse(scopeCSetJson.getBoolean("ok"))
    assertTrue(scopeCSetJson.getString("error").isNotBlank())
  }

  @Test
  fun `pause state diff engine detects getter settings and dumpsys changes`() {
    val before =
      PauseStateSnapshot(
        tag = "BASELINE",
        capturedAtMs = 1000L,
        executionUid = 2000,
        softApConfigHash = "hash1",
        associatedMacs = setOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"),
        semGetters = mapOf("SemWifiManager.getWifiApClientCount()" to "2"),
        settingsKeys = mapOf("global.wifi_ap_paused_clients" to ""),
        dumpsysSemWifiLines = listOf("client=aa:bb:cc:dd:ee:02 paused=false"),
        ipRuleLines = listOf("0: from all lookup local"),
      )
    val after =
      PauseStateSnapshot(
        tag = "AFTER",
        capturedAtMs = 2000L,
        executionUid = 2000,
        softApConfigHash = "hash1",
        associatedMacs = setOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"),
        semGetters = mapOf("SemWifiManager.getWifiApClientCount()" to "2"),
        settingsKeys = mapOf("global.wifi_ap_paused_clients" to "aa:bb:cc:dd:ee:02"),
        dumpsysSemWifiLines = listOf("client=aa:bb:cc:dd:ee:02 paused=true"),
        ipRuleLines = listOf("0: from all lookup local", "12000: from 192.168.43.55 blackhole"),
      )

    val diffs = PauseStateDiffEngine.computeDiff(before, after)
    assertTrue(diffs.any { it.section == "Settings" && it.key == "global.wifi_ap_paused_clients" })
    assertTrue(diffs.any { it.section == "dumpsys_sem_wifi" && it.afterValue.contains("paused=true") })
    assertTrue(diffs.any { it.section == "ip_rule" && it.afterValue.contains("blackhole") })
  }

  @Test
  fun `verification monitor verifyPauseSharing checks wifi continuity and unrelated clients`() =
    runTest {
      val monitor = VerificationMonitor(observationWindowMs = 60L, pollIntervalMs = 20L)

      val verifiedPause =
        monitor.verifyPauseSharing(
          targetMac = "aa:bb:cc:dd:ee:02",
          pause = true,
          otherPreviouslyAssociatedMacs = setOf("aa:bb:cc:dd:ee:01"),
        ) {
          ObservationSnapshot(
            associatedMacs = setOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"),
            blockedAttemptMacsSinceAction = emptySet(),
            observedAtMs = 1000L,
            platformPausedByMac = mapOf("aa:bb:cc:dd:ee:02" to true),
          )
        }
      assertEquals(PauseObservedState.PAUSED_VERIFIED, verifiedPause.finalState)
      assertTrue(verifiedPause.wifiStayedConnected)
      assertTrue(verifiedPause.unrelatedClientIntact)

      val droppedWifi =
        monitor.verifyPauseSharing(
          targetMac = "aa:bb:cc:dd:ee:02",
          pause = true,
          otherPreviouslyAssociatedMacs = setOf("aa:bb:cc:dd:ee:01"),
        ) {
          ObservationSnapshot(
            associatedMacs = setOf("aa:bb:cc:dd:ee:01"),
            blockedAttemptMacsSinceAction = emptySet(),
            observedAtMs = 1000L,
          )
        }
      assertEquals(PauseObservedState.UNVERIFIED_DISCONNECTED, droppedWifi.finalState)
      assertEquals(OperationStatus.APPLIED, droppedWifi.operationStatus)
      assertEquals(EnforcementVerdict.APPLIED_UNVERIFIED, droppedWifi.enforcementVerdict)
      assertFalse(droppedWifi.wifiStayedConnected)
    }

  @Test
  fun `ui displays PauseInvestigationCard and disables or enables Pause Resume buttons accurately`() {
    val testClient =
      TestClient(
        associationMac = "aa:bb:cc:dd:ee:02",
        label = "Device B",
        discoverySource = "WifiManager.SoftApCallback",
        isCurrentlyAssociated = true,
        desiredSharing = SharingAuthState.ACTIVE,
        pauseState = PauseObservedState.SHARING_ACTIVE,
        lastSeenAtMs = 1000L,
      )
    val stateDisabledPause =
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
        clients = listOf(testClient),
        pauseInvestigation =
          NativePauseInvestigationState(
            verdict = PauseCapabilityVerdict.DISCOVERED_BUT_PERMISSION_DENIED,
            canInvokePauseResume = false,
            summary = "UID 2000 lacks Samsung WIFI_AP_SETTINGS.",
            diffEntries =
              listOf(
                PauseStateDiffEntry("Settings", "wifi_ap_paused_clients", "", "aa:bb:cc:dd:ee:02")
              ),
          ),
      )

    composeTestRule.setContent {
      HotspotPocTheme {
        HotspotScreen(
          state = stateDisabledPause,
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

    composeTestRule.onNodeWithTag("nav_server").performClick()
    composeTestRule.waitForIdle()
    composeTestRule
      .onNodeWithTag("server_tab_list")
      .performScrollToNode(hasTestTag("open_advanced_diagnostics_button"))
    composeTestRule.onNodeWithTag("open_advanced_diagnostics_button").performClick()
    composeTestRule.waitForIdle()

    composeTestRule
      .onNodeWithTag("advanced_diagnostics_list")
      .performScrollToNode(hasTestTag("pause_investigation_card"))
    composeTestRule.onNodeWithTag("pause_investigation_card").assertIsDisplayed()
    composeTestRule.onNodeWithTag("capture_pause_baseline_button").performScrollTo().assertIsEnabled()

    composeTestRule.onNodeWithTag("advanced_diagnostics_back_button").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("nav_clients").performClick()
    composeTestRule.waitForIdle()

    composeTestRule
      .onNodeWithTag("clients_tab_list")
      .performScrollToNode(hasTestTag("pause_client_aa:bb:cc:dd:ee:02"))
    composeTestRule.onNodeWithTag("pause_client_aa:bb:cc:dd:ee:02").performScrollTo().assertIsNotEnabled()
    composeTestRule.onNodeWithTag("resume_client_aa:bb:cc:dd:ee:02").assertDoesNotExist()
    composeTestRule.onNodeWithTag("client_pause_status_aa:bb:cc:dd:ee:02").performScrollTo().assertIsDisplayed()
  }

  @Test
  fun `verification monitor distinguishes APPLIED vs VERIFIED OperationStatus when platform getter is absent`() =
    runTest {
      val monitor = VerificationMonitor(observationWindowMs = 60L, pollIntervalMs = 20L)

      val appliedOnly =
        monitor.verifyPauseSharing(
          targetMac = "aa:bb:cc:dd:ee:02",
          pause = true,
          otherPreviouslyAssociatedMacs = setOf("aa:bb:cc:dd:ee:01"),
        ) {
          ObservationSnapshot(
            associatedMacs = setOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"),
            blockedAttemptMacsSinceAction = emptySet(),
            observedAtMs = 1000L,
            platformPausedByMac = mapOf("aa:bb:cc:dd:ee:02" to null),
            totalBytesByMac = mapOf("aa:bb:cc:dd:ee:02" to 2048L),
          )
        }
      assertEquals(PauseObservedState.CALL_SUCCEEDED_PAUSE_UNVERIFIED, appliedOnly.finalState)
      assertEquals(OperationStatus.APPLIED, appliedOnly.operationStatus)
      assertEquals(0L, appliedOnly.observedTrafficBytesDelta)

      val verified =
        monitor.verifyPauseSharing(
          targetMac = "aa:bb:cc:dd:ee:02",
          pause = true,
          otherPreviouslyAssociatedMacs = setOf("aa:bb:cc:dd:ee:01"),
        ) {
          ObservationSnapshot(
            associatedMacs = setOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"),
            blockedAttemptMacsSinceAction = emptySet(),
            observedAtMs = 1000L,
            platformPausedByMac = mapOf("aa:bb:cc:dd:ee:02" to true),
          )
        }
      assertEquals(OperationStatus.VERIFIED, verified.operationStatus)
    }

  @Test
  fun `client policy store persists limits evaluates time and quota expiration and renews credits`() =
    runTest {
      val context = ApplicationProvider.getApplicationContext<Context>()
      val store = ClientPolicyStore(context)
      store.clearAll()

      val baseTime = 1_000_000L
      val configured =
        ClientPolicyStore.applyConfiguredLimits(
          existing = null,
          mac = "AA:BB:CC:DD:EE:09",
          label = "Guest Phone",
          timeLimitMinutes = 10,
          dataQuotaMb = 50L,
          currentTotalBytes = 10_000L,
          nowMs = baseTime,
        )
      store.upsertPolicy(configured)
      val loaded = store.getPolicy("aa:bb:cc:dd:ee:09")!!
      assertEquals(SharingAuthState.ACTIVE, loaded.desiredSharing)
      assertEquals(1L, loaded.policyVersion)
      assertFalse(loaded.isExpired)

      // Time expiration keeps desiredSharing=PAUSED & expired and bumps policyVersion
      val timeExpired = ClientPolicyStore.evaluateExpiration(loaded, nowMs = baseTime + 11 * 60_000L)
      assertTrue(timeExpired.isExpired)
      assertEquals(SharingAuthState.PAUSED, timeExpired.desiredSharing)
      assertEquals(2L, timeExpired.policyVersion)
      store.upsertPolicy(timeExpired)

      // Quota expiration check (55 MB consumed since start)
      val quotaCheck =
        ClientPolicyStore.evaluateExpiration(
          loaded.copy(lastKnownTotalBytes = 10_000L + 55L * 1024L * 1024L),
          nowMs = baseTime + 1_000L,
        )
      assertTrue(quotaCheck.isExpired)
      assertEquals(SharingAuthState.PAUSED, quotaCheck.desiredSharing)

      // Credit renewal clears expiration & extends deadline & bumps policyVersion
      val renewed =
        ClientPolicyStore.renewCredits(
          existing = store.getPolicy("aa:bb:cc:dd:ee:09"),
          mac = "aa:bb:cc:dd:ee:09",
          label = "Guest Phone",
          addMinutes = 15,
          addQuotaMb = null,
          currentTotalBytes = 20_000L,
          nowMs = baseTime + 12 * 60_000L,
        )
      assertFalse(renewed.isExpired)
      assertEquals(SharingAuthState.ACTIVE, renewed.desiredSharing)
      assertEquals(3L, renewed.policyVersion)
      assertEquals(1, renewed.creditRenewalCount)
    }

  @Test
  fun `client policy store migrates legacy BLOCKED mode to ACTIVE and bumps version on manual intents`() =
    runTest {
      val context = ApplicationProvider.getApplicationContext<Context>()
      val store = ClientPolicyStore(context)
      store.clearAll()

      val legacyJson =
        JSONObject()
          .put(
            "aa:bb:cc:dd:ee:55",
            JSONObject()
              .put("mac", "aa:bb:cc:dd:ee:55")
              .put("label", "Legacy Blocked")
              .put("policyMode", "BLOCKED"),
          )
          .toString()
      val migrated = ClientPolicyStore.parsePoliciesJson(legacyJson)["aa:bb:cc:dd:ee:55"]!!
      assertEquals(SharingAuthState.ACTIVE, migrated.desiredSharing)
      assertEquals(ClientPolicyMode.DEFAULT, migrated.policyMode)

      val paused =
        ClientPolicyStore.applyManualSharingIntent(
          existing = migrated,
          mac = "aa:bb:cc:dd:ee:55",
          label = "Legacy Blocked",
          pause = true,
          nowMs = 5_000L,
        )
      assertEquals(SharingAuthState.PAUSED, paused.desiredSharing)
      assertEquals(2L, paused.policyVersion)
      store.upsertPolicy(paused)

      val resumed =
        ClientPolicyStore.applyManualSharingIntent(
          existing = store.getPolicy("aa:bb:cc:dd:ee:55"),
          mac = "aa:bb:cc:dd:ee:55",
          label = "Legacy Blocked",
          pause = false,
          nowMs = 6_000L,
        )
      assertEquals(SharingAuthState.ACTIVE, resumed.desiredSharing)
      assertEquals(3L, resumed.policyVersion)
      store.upsertPolicy(resumed)

      assertEquals(SharingAuthState.ACTIVE, store.getPolicy("aa:bb:cc:dd:ee:55")?.desiredSharing)
    }

  @Test
  fun `policy reconcile logic prevents stale resume override and infinite auto-pause retry loops`() {
    val pausedV1 =
      ClientPolicyRecord(
        mac = "aa:bb:cc:dd:ee:99",
        desiredSharing = SharingAuthState.PAUSED,
        policyVersion = 1L,
        desiredReason = "manual_pause",
      )

    // (a) Skips when per-MAC manual operation is already in flight
    assertEquals(
      ReconcileDecision.Skip,
      PolicyReconcileLogic.evaluate(
        policy = pausedV1,
        liveIsPaused = false,
        isInFlight = true,
        tracker = null,
        nowMs = 10_000L,
      ),
    )

    // (b) Immediately skips after manual Resume flips desiredSharing to ACTIVE & increments version
    val resumedV2 =
      ClientPolicyStore.applyManualSharingIntent(
        existing = pausedV1,
        mac = pausedV1.mac,
        label = "Client",
        pause = false,
        nowMs = 10_100L,
      )
    assertEquals(
      ReconcileDecision.Skip,
      PolicyReconcileLogic.evaluate(
        policy = resumedV2,
        liveIsPaused = false,
        isInFlight = false,
        tracker = null,
        nowMs = 10_200L,
      ),
    )

    // (c) Idempotent when live telemetry already reports paused
    assertEquals(
      ReconcileDecision.AlreadyPausedVerified,
      PolicyReconcileLogic.evaluate(
        policy = pausedV1,
        liveIsPaused = true,
        isInFlight = false,
        tracker = null,
        nowMs = 10_200L,
      ),
    )

    // (d) Retry 1 runs immediately; retry 2 honors 4s backoff; attempt 3 halts circuit breaker
    val d1 =
      PolicyReconcileLogic.evaluate(
        policy = pausedV1,
        liveIsPaused = false,
        isInFlight = false,
        tracker = null,
        nowMs = 20_000L,
      ) as ReconcileDecision.AttemptAutoPause
    assertEquals(1, d1.nextTracker.attempts)

    assertEquals(
      ReconcileDecision.Skip,
      PolicyReconcileLogic.evaluate(
        policy = pausedV1,
        liveIsPaused = false,
        isInFlight = false,
        tracker = d1.nextTracker,
        nowMs = 22_000L, // < 4_000ms backoff
      ),
    )

    val d2 =
      PolicyReconcileLogic.evaluate(
        policy = pausedV1,
        liveIsPaused = false,
        isInFlight = false,
        tracker = d1.nextTracker,
        nowMs = 24_500L, // >= 4_000ms backoff
      ) as ReconcileDecision.AttemptAutoPause
    assertEquals(2, d2.nextTracker.attempts)

    val d3 =
      PolicyReconcileLogic.evaluate(
        policy = pausedV1,
        liveIsPaused = false,
        isInFlight = false,
        tracker = d2.nextTracker,
        nowMs = 50_000L,
      )
    assertEquals(ReconcileDecision.CircuitBreakerHalted(2), d3)

    // Once halted, subsequent polls keep skipping without looping
    assertEquals(
      ReconcileDecision.Skip,
      PolicyReconcileLogic.evaluate(
        policy = pausedV1,
        liveIsPaused = false,
        isInFlight = false,
        tracker = ReconcileRetryTracker(policyVersion = 1L, attempts = 2, lastAttemptMs = 50_000L, halted = true),
        nowMs = 90_000L,
      ),
    )
  }

  @Test
  fun `samsung telemetry parser handles uppercase macs hungarian flags bottom-up dumpsys and global quota`() {
    val telemetry = SamsungSemWifiTelemetry()

    class FakeSemClientDetailsUpper {
      @Suppress("unused") fun getMacAddress(): String = "AA:BB:CC:DD:EE:77"
      @Suppress("unused") fun getIpAddress(): String = "192.168.43.77"
      @Suppress("unused") val mIsDataPaused: Boolean = true
      @Suppress("unused") fun getTxBytes(): Long = 1024L
      @Suppress("unused") fun getRxBytes(): Long = 4096L
      @Suppress("unused") fun getDataLimit(): Long = 10_485_760L
      @Suppress("unused") fun getTimeLimit(): Long = 30L
      @Suppress("unused") fun getRemainTime(): Long = 20L
    }

    class FakeSemWifiUpper {
      // Only matches UPPERCASE MAC to simulate case-sensitive Samsung HashMap lookup
      @Suppress("unused")
      fun getWifiApClientDetails(mac: String): Any? =
        if (mac == "AA:BB:CC:DD:EE:77") FakeSemClientDetailsUpper() else null

      @Suppress("unused")
      fun getMHSClientTrafficDetails(): Any =
        throw SecurityException("UID 2000 denied traffic details")

      @Suppress("unused")
      fun setWifiApClientDataPaused(mac: String, paused: Boolean): Boolean = true

      @Suppress("unused")
      fun setWifiApClientMobileDataLimit(mac: String, limit: Long) {}

      @Suppress("unused")
      fun getWifiApDailyDataLimit(): Long = 524_288_000L

      @Suppress("unused")
      fun getWifiApTodaysTotalDataUsage(): Long = 12_345_678L

      @Suppress("unused")
      fun setWifiApDailyDataLimit(limit: Long) {}
    }

    val sem = FakeSemWifiUpper()
    val meta = telemetry.inspectTrackedMethodMetadata(sem, null)
    assertTrue(meta.any { it.getString("method") == "setWifiApClientDataPaused" && it.getBoolean("present") })
    assertTrue(meta.any { it.getString("method") == "setWifiApClientMobileDataLimit" && it.getString("note").contains("probe explicitly") })
    assertTrue(meta.any { it.getString("method") == "getWifiApDailyDataLimit" && it.getBoolean("present") })

    val globalQuota = telemetry.readGlobalQuotaSnapshot(sem)
    assertTrue(globalQuota.readable)
    assertEquals(524_288_000L, globalQuota.dailyDataLimitRaw)
    assertEquals(12_345_678L, globalQuota.todaysTotalUsageRaw)
    assertTrue(globalQuota.setMethodPresent)

    // Historical line at top has paused=false, while bottom active multi-line block has isDataPaused=true
    val dumpsysLines =
      listOf(
        "EventLog: mac=aa:bb:cc:dd:ee:88 paused=false",
        "Client[1] aa:bb:cc:dd:ee:88 ip=192.168.43.88",
        "  isDataPaused=true",
        "  autoPause=false",
      )

    val map =
      telemetry.readAllClientTelemetry(
        semWifi = sem,
        macs = listOf("aa:bb:cc:dd:ee:77", "aa:bb:cc:dd:ee:88"),
        dumpsysFallbackLines = dumpsysLines,
      )

    val rec77 = map["aa:bb:cc:dd:ee:77"]!!
    assertEquals("AA:BB:CC:DD:EE:77", rec77.matchedMacFormat)
    assertEquals("192.168.43.77", rec77.ipAddress)
    assertEquals(true, rec77.pausedByPlatform)
    assertEquals(5120L, rec77.totalBytes)
    assertEquals(10_485_760L, rec77.dataLimitRaw)
    assertEquals(30L, rec77.timeLimitRaw)
    assertEquals(20L, rec77.remainingTimeRaw)
    assertTrue(rec77.rawDetailsDump.contains("mIsDataPaused=true"))

    val rec88 = map["aa:bb:cc:dd:ee:88"]!!
    assertEquals(true, rec88.pausedByPlatform)
  }

  @Test
  fun `ui displays Scope C GlobalQuotaCard and Scope B native limit probe controls`() {
    var renewedMac: String? = null
    var renewedMin: Int? = null
    var probedLimitType: String? = null
    var probedLimitRaw: Long? = null
    var testedGlobalQuota: Long? = null

    val client =
      TestClient(
        associationMac = "aa:bb:cc:dd:ee:02",
        label = "Device B",
        discoverySource = "WifiManager.SoftApCallback",
        isCurrentlyAssociated = true,
        desiredSharing = SharingAuthState.PAUSED,
        pauseState = PauseObservedState.CALL_SUCCEEDED_PAUSE_UNVERIFIED,
        pauseOperationStatus = OperationStatus.APPLIED,
        ipAddress = "192.168.43.22",
        txBytes = 2048L,
        rxBytes = 8192L,
        totalBytes = 10240L,
        nativeDataLimitRaw = 10_485_760L,
        telemetrySource = "SemWifiManager.getWifiApClientDetails",
        rawDetailsDump = "SemWifiApClient{isDataPaused=false, dataLimit=10485760}",
        policyRecord =
          ClientPolicyRecord(
            mac = "aa:bb:cc:dd:ee:02",
            label = "Device B",
            desiredSharing = SharingAuthState.PAUSED,
            policyVersion = 2L,
            policyMode = ClientPolicyMode.PAUSED,
            isExpired = true,
            expiredReason = "Time credit expired",
          ),
        lastSeenAtMs = 1000L,
      )
    val state =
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
        globalQuota =
          GlobalQuotaState(
            readable = true,
            dailyDataLimitRaw = 0L,
            todaysTotalUsageRaw = 4096L,
            originalBackupLimitRaw = 0L,
            setMethodPresent = true,
            setMethodSignature = "SemWifiManager.setWifiApDailyDataLimit(long)",
          ),
        clients = listOf(client),
        recoveryStatusNote = "1 expired client guarded.",
      )

    composeTestRule.setContent {
      HotspotPocTheme {
        HotspotScreen(
          state = state,
          wifiPermissionGranted = true,
          onRequestWifiPermission = {},
          onRefreshProbe = {},
          onRequestShizukuPermission = {},
          onRestoreOriginalConfig = {},
          onUpdateClientLabel = { _, _ -> },
          onCopyReport = { "" },
          onConfirmPending = {},
          onDismissPending = {},
          onTestNativeClientLimit = { _, limitType, rawVal ->
            probedLimitType = limitType
            probedLimitRaw = rawVal
          },
          onTestGlobalQuota = { v -> testedGlobalQuota = v },
          onRenewClientCredits = { mac, min, _ ->
            renewedMac = mac
            renewedMin = min
          },
        )
      }
    }
    composeTestRule.waitForIdle()

    // Verify Scope C GlobalQuotaCard renders inside Advanced Diagnostics & fires callback
    composeTestRule.onNodeWithTag("nav_server").performClick()
    composeTestRule.waitForIdle()
    composeTestRule
      .onNodeWithTag("server_tab_list")
      .performScrollToNode(hasTestTag("open_advanced_diagnostics_button"))
    composeTestRule.onNodeWithTag("open_advanced_diagnostics_button").performClick()
    composeTestRule.waitForIdle()

    composeTestRule
      .onNodeWithTag("advanced_diagnostics_list")
      .performScrollToNode(hasTestTag("global_quota_card"))
    composeTestRule.onNodeWithTag("global_quota_values_text").performScrollTo().assertIsDisplayed()
    composeTestRule.onNodeWithTag("global_quota_input").performScrollTo().performTextInput("5000000")
    composeTestRule.onNodeWithTag("test_global_quota_button").performScrollTo().performClick()
    assertEquals(5_000_000L, testedGlobalQuota)

    // Return to Clients tab to inspect client details, raw dump & Policy/Credits dialogs
    composeTestRule.onNodeWithTag("advanced_diagnostics_back_button").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("nav_clients").performClick()
    composeTestRule.waitForIdle()

    composeTestRule
      .onNodeWithTag("clients_tab_list")
      .performScrollToNode(hasTestTag("client_policy_summary_aa:bb:cc:dd:ee:02"))
    composeTestRule.onNodeWithTag("client_policy_summary_aa:bb:cc:dd:ee:02").performScrollTo().assertIsDisplayed()
    composeTestRule.onNodeWithTag("toggle_client_details_aa:bb:cc:dd:ee:02").performScrollTo().performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("toggle_raw_dump_aa:bb:cc:dd:ee:02").performScrollTo().performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("raw_dump_text_aa:bb:cc:dd:ee:02").performScrollTo().assertIsDisplayed()

    // Open Policy & Credits dialog and test both Scope B raw probe & +15m credit renewal
    composeTestRule.onNodeWithTag("policy_client_aa:bb:cc:dd:ee:02").performScrollTo().performClick()
    composeTestRule.waitForIdle()

    composeTestRule.onNodeWithTag("scope_b_raw_input").performScrollTo().performTextInput("10485760")
    composeTestRule.onNodeWithTag("probe_native_data_limit_button").performScrollTo().performClick()
    assertEquals("MOBILE_DATA", probedLimitType)
    assertEquals(10_485_760L, probedLimitRaw)

    // Reopen dialog to click +15m credit renewal
    composeTestRule.onNodeWithTag("policy_client_aa:bb:cc:dd:ee:02").performScrollTo().performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("renew_15m_button").performScrollTo().assertIsDisplayed().performClick()
    assertEquals("aa:bb:cc:dd:ee:02", renewedMac)
    assertEquals(15, renewedMin)
  }
}
