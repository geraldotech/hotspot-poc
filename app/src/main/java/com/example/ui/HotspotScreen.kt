package com.example.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Api
import androidx.compose.material.icons.filled.Assessment
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.dns.DnsPreset
import com.example.dns.DnsTestTarget
import com.example.dns.DomainEnforcementMode
import com.example.dns.DomainMatchMode
import com.example.dns.DomainRuleScope
import com.example.model.HotspotUiState
import com.example.model.LimitEnforcementMode
import com.example.model.PauseMethodCandidate
import com.example.model.RestBindMode
import com.example.model.TestClient
import com.example.model.UserServiceState
import com.example.reporting.ClientUsageReport
import com.example.reporting.UsageReportRepository
import com.example.reporting.UsageSummaryReport
import com.example.schedule.ScheduleWindow

enum class HotspotNavTab(val testTag: String, val labelRes: Int) {
  HOME("nav_home", R.string.nav_home),
  CLIENTS("nav_clients", R.string.nav_clients),
  REPORTS("nav_reports", R.string.nav_reports),
  SERVER("nav_server", R.string.nav_server),
  SETTINGS("nav_settings", R.string.nav_settings),
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HotspotScreen(
  state: HotspotUiState,
  wifiPermissionGranted: Boolean,
  onRequestWifiPermission: () -> Unit,
  onRefreshProbe: () -> Unit,
  onRequestShizukuPermission: () -> Unit,
  onRestoreOriginalConfig: () -> Unit,
  onUpdateClientLabel: (String, String) -> Unit,
  onCopyReport: () -> String,
  onConfirmPending: () -> Unit,
  onDismissPending: () -> Unit,
  onPauseClient: (TestClient) -> Unit = {},
  onResumeClient: (TestClient) -> Unit = {},
  onAllowReconnect: (TestClient) -> Unit = {},
  onSaveClientSchedules: (String, List<ScheduleWindow>) -> Unit = { _, _ -> },
  onDeleteClientSchedules: (String) -> Unit = {},
  onOverrideClientSchedule: (String, Int?, String?) -> Unit = { _, _, _ -> },
  onTestNativeClientLimit: (TestClient, String, Long) -> Unit = { _, _, _ -> },
  onRefreshGlobalQuota: () -> Unit = {},
  onTestGlobalQuota: (Long) -> Unit = {},
  onRestoreGlobalQuota: () -> Unit = {},
  onInspectPause: () -> Unit = {},
  onCapturePauseBaseline: () -> Unit = {},
  onCapturePauseAfterAndDiff: () -> Unit = {},
  onSelectPauseCandidate: (PauseMethodCandidate?) -> Unit = {},
  onConfigureClientPolicy: (String, Int?, Long?) -> Unit = { _, _, _ -> },
  onRenewClientCredits: (String, Int?, Long?) -> Unit = { _, _, _ -> },
  onResetClientUsageBaseline: (String) -> Unit = {},
  onClearClientPolicyLimits: (String) -> Unit = {},
  onStartServer: () -> Unit = {},
  onStopServer: () -> Unit = {},
  onRestartServer: () -> Unit = {},
  onUpdateServerConfig: (Int, RestBindMode, String?, List<String>?, String?, List<String>?) -> Unit = { _, _, _, _, _, _ -> },
  onRotateBearerToken: () -> Unit = {},
  onRevokeBearerToken: () -> Unit = {},
  onFetchActiveTokenForCopy: suspend () -> String? = { null },
  onApproveBrowserPairing: (String) -> Unit = {},
  onDenyBrowserPairing: (String) -> Unit = {},
  onRevokeBrowserSession: (String) -> Unit = {},
  onRevokeAllBrowserSessions: () -> Unit = {},
  onSetMasterPassword: (String) -> Result<Unit> = { Result.success(Unit) },
  onClearMasterPassword: () -> Unit = {},
  onSaveDefaultSettings: (Long?, Int?) -> Unit = { _, _ -> },
  onUpdateLimitEnforcementMode: (LimitEnforcementMode) -> Unit = {},
  usageSummaryReport: UsageSummaryReport? = null,
  selectedClientReport: ClientUsageReport? = null,
  reportsLoading: Boolean = false,
  onLoadUsageReports: (Int?, String?, String?, String?) -> Unit = { _, _, _, _ -> },
  onExportClientCsv: (ClientUsageReport) -> String = { UsageReportRepository.exportClientReportCsv(it) },
  onExportClientJson: (ClientUsageReport) -> String = { UsageReportRepository.exportClientReportJson(it) },
  dnsDomainFeedback: String? = null,
  onClearDnsDomainFeedback: () -> Unit = {},
  onRefreshHostDevice: () -> Unit = {},
  onProbeDnsDomainCapabilities: () -> Unit = {},
  onSaveDnsConfig: (DnsPreset, String, String, String, String) -> Unit = { _, _, _, _, _ -> },
  onRestoreSystemDns: () -> Unit = {},
  onRunDnsTest: (DnsTestTarget, String) -> Unit = { _, _ -> },
  onSetGlobalDomainBlocking: (Boolean) -> Unit = {},
  onAddDomainRule: (String, DomainMatchMode, DomainRuleScope, String?) -> Unit = { _, _, _, _ -> },
  onUpdateDomainRule: (String, String?, DomainMatchMode?, Boolean?, DomainRuleScope?, String?) -> Unit = { _, _, _, _, _, _ -> },
  onDeleteDomainRule: (String) -> Unit = {},
  onExportDomainRulesJson: () -> String = { "{}" },
  onImportDomainRulesJson: (String) -> Unit = {},
  onStartDomainEnforcement: (DomainEnforcementMode, Boolean) -> Unit = { _, _ -> },
  onStopDomainEnforcement: () -> Unit = {},
  onSetDomainEventLoggingOptIn: (Boolean) -> Unit = {},
  onClearDomainEvents: () -> Unit = {},
  onExportDomainEventsJson: () -> String = { "[]" },
) {
  val context = LocalContext.current
  var activeTab by rememberSaveable { mutableStateOf(HotspotNavTab.HOME) }
  var showAdvancedDiagnostics by rememberSaveable { mutableStateOf(false) }
  var showDnsDomainScreen by rememberSaveable { mutableStateOf(false) }

  LaunchedEffect(activeTab) {
    if (activeTab == HotspotNavTab.REPORTS) {
      onLoadUsageReports(30, null, null, null)
    }
  }

  var editingClient by remember { mutableStateOf<TestClient?>(null) }
  var editingPolicyClient by remember { mutableStateOf<TestClient?>(null) }
  var editingScheduleClient by remember { mutableStateOf<TestClient?>(null) }
  var quickCreditsClient by remember { mutableStateOf<TestClient?>(null) }

  val shizukuBound =
    state.shizukuStatus == com.example.model.ShizukuStatus.AUTHORIZED_CONNECTED &&
      state.shizukuDiagnostics.userServiceState == UserServiceState.BOUND

  state.pendingConfirmation?.let { pending ->
    PolicyConfirmationDialog(
      confirmation = pending,
      configHash = state.softApConfig.configHash,
      onConfirm = onConfirmPending,
      onDismiss = onDismissPending,
    )
  }

  editingClient?.let { client ->
    EditClientLabelDialog(
      client = client,
      onSave = { newLabel ->
        onUpdateClientLabel(client.associationMac, newLabel)
        editingClient = null
      },
      onDismiss = { editingClient = null },
    )
  }

  quickCreditsClient?.let { client ->
    val freshClient =
      state.clients.firstOrNull { it.associationMac == client.associationMac } ?: client
    QuickCreditsDialog(
      client = freshClient,
      onGrantCredits = { addMin, addMb ->
        onRenewClientCredits(freshClient.associationMac, addMin, addMb)
        quickCreditsClient = null
      },
      onDismiss = { quickCreditsClient = null },
    )
  }

  editingPolicyClient?.let { client ->
    val freshClient =
      state.clients.firstOrNull { it.associationMac == client.associationMac } ?: client
    ClientPolicyDialog(
      client = freshClient,
      canInvokePause = state.canInvokePauseSharing,
      shizukuBound = shizukuBound,
      lastNativeLimitProbeDetail = state.lastNativeLimitProbeDetail,
      onApplyLimits = { min, mb ->
        onConfigureClientPolicy(freshClient.associationMac, min, mb)
        editingPolicyClient = null
      },
      onRenewCredits = { addMin, addMb ->
        onRenewClientCredits(freshClient.associationMac, addMin, addMb)
        editingPolicyClient = null
      },
      onResetUsageBaseline = {
        onResetClientUsageBaseline(freshClient.associationMac)
        editingPolicyClient = null
      },
      onClearLimits = {
        onClearClientPolicyLimits(freshClient.associationMac)
        editingPolicyClient = null
      },
      onProbeNativeLimit = { limitType, rawVal ->
        onTestNativeClientLimit(freshClient, limitType, rawVal)
        editingPolicyClient = null
      },
      onDismiss = { editingPolicyClient = null },
    )
  }

  editingScheduleClient?.let { client ->
    val freshClient =
      state.clients.firstOrNull { it.associationMac == client.associationMac } ?: client
    val windows = state.schedulesByMac[freshClient.associationMac].orEmpty()
    ClientScheduleDialog(
      client = freshClient,
      existingWindows = windows,
      precisionMode = state.schedulePrecisionMode,
      exactAlarmGranted = state.exactAlarmPermissionGranted,
      onSaveWindows = { updated ->
        onSaveClientSchedules(freshClient.associationMac, updated)
        editingScheduleClient = null
      },
      onDeleteAll = {
        onDeleteClientSchedules(freshClient.associationMac)
        editingScheduleClient = null
      },
      onOverrideTemporary = { minutes, reason ->
        onOverrideClientSchedule(freshClient.associationMac, minutes, reason)
      },
      onDismiss = { editingScheduleClient = null },
    )
  }

  if (showDnsDomainScreen) {
    DnsDomainScreen(
      state = state,
      feedbackMessage = dnsDomainFeedback,
      onClearFeedback = onClearDnsDomainFeedback,
      onBack = { showDnsDomainScreen = false },
      onSaveDns = onSaveDnsConfig,
      onRestoreSystemDns = onRestoreSystemDns,
      onRunDnsTest = onRunDnsTest,
      onProbeCapabilities = onProbeDnsDomainCapabilities,
      onSetGlobalBlocking = onSetGlobalDomainBlocking,
      onAddRule = onAddDomainRule,
      onUpdateRule = onUpdateDomainRule,
      onDeleteRule = onDeleteDomainRule,
      onExportRulesJson = onExportDomainRulesJson,
      onImportRulesJson = onImportDomainRulesJson,
      onStartEnforcement = onStartDomainEnforcement,
      onStopEnforcement = onStopDomainEnforcement,
      onSetEventLoggingOptIn = onSetDomainEventLoggingOptIn,
      onClearEvents = onClearDomainEvents,
      onExportEventsJson = onExportDomainEventsJson,
    )
    return
  }

  if (showAdvancedDiagnostics) {
    AdvancedDiagnosticsScreen(
      state = state,
      onBack = { showAdvancedDiagnostics = false },
      onRequestShizukuPermission = onRequestShizukuPermission,
      onInspectPause = onInspectPause,
      onCapturePauseBaseline = onCapturePauseBaseline,
      onCapturePauseAfterAndDiff = onCapturePauseAfterAndDiff,
      onSelectPauseCandidate = onSelectPauseCandidate,
      onRefreshGlobalQuota = onRefreshGlobalQuota,
      onTestGlobalQuota = onTestGlobalQuota,
      onRestoreGlobalQuota = onRestoreGlobalQuota,
    )
    return
  }

  val connectedClientsCount = state.clients.count { it.isCurrentlyAssociated }
  val pendingPairCount = state.restServer.pendingPairings.size

  BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
    val useRail = maxWidth >= 600.dp

    Scaffold(
      contentWindowInsets = WindowInsets.safeDrawing,
      topBar = {
        TopAppBar(
          colors =
            TopAppBarDefaults.topAppBarColors(
              containerColor = MaterialTheme.colorScheme.surface,
              titleContentColor = MaterialTheme.colorScheme.onSurface,
            ),
          title = {
            Column {
              Text(
                text = stringResource(R.string.header_title),
                style = MaterialTheme.typography.titleMedium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
              )
              Text(
                text = stringResource(R.string.header_subtitle),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
              )
            }
          },
          actions = {
            IconButton(
              onClick = {
                val report = onCopyReport()
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                cm?.setPrimaryClip(ClipData.newPlainText("Hotspot POC Report", report))
                Toast.makeText(
                  context,
                  context.getString(R.string.report_copied_toast),
                  Toast.LENGTH_SHORT,
                ).show()
              },
              modifier = Modifier.minimumInteractiveComponentSize().testTag("copy_report_button"),
            ) {
              Icon(
                imageVector = Icons.Filled.ContentCopy,
                contentDescription = stringResource(R.string.cd_copy_report),
              )
            }
            IconButton(
              onClick = onRefreshProbe,
              modifier = Modifier.minimumInteractiveComponentSize().testTag("refresh_probe_button"),
            ) {
              Icon(
                imageVector = Icons.Filled.Refresh,
                contentDescription = stringResource(R.string.cd_refresh_probe),
              )
            }
          },
        )
      },
      bottomBar = {
        if (!useRail) {
          NavigationBar(windowInsets = WindowInsets.navigationBars) {
            HotspotNavTab.entries.forEach { tab ->
              NavigationBarItem(
                selected = activeTab == tab,
                onClick = { activeTab = tab },
                icon = {
                  TabNavIcon(
                    tab = tab,
                    clientCount = connectedClientsCount,
                    pendingPairCount = pendingPairCount,
                  )
                },
                label = { Text(stringResource(tab.labelRes), maxLines = 1) },
                modifier = Modifier.testTag(tab.testTag),
              )
            }
          }
        }
      },
    ) { innerPadding ->
      Row(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
        if (useRail) {
          NavigationRail(modifier = Modifier.fillMaxHeight()) {
            HotspotNavTab.entries.forEach { tab ->
              NavigationRailItem(
                selected = activeTab == tab,
                onClick = { activeTab = tab },
                icon = {
                  TabNavIcon(
                    tab = tab,
                    clientCount = connectedClientsCount,
                    pendingPairCount = pendingPairCount,
                  )
                },
                label = { Text(stringResource(tab.labelRes), maxLines = 1) },
                modifier = Modifier.testTag(tab.testTag),
              )
            }
          }
        }

        Box(
          modifier = Modifier.weight(1f).fillMaxHeight(),
          contentAlignment = Alignment.TopCenter,
        ) {
          Column(modifier = Modifier.widthIn(max = 760.dp).fillMaxSize()) {
            state.verificationProgress?.let { vp ->
              Card(
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary),
                colors =
                  CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.primaryContainer
                  ),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp),
              ) {
                Column(
                  modifier = Modifier.fillMaxWidth().padding(12.dp),
                  verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                  Text(
                    text = "Live Verification (${vp.action}) — ${vp.secondsRemaining}s remaining",
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                  )
                  Text(
                    text = vp.statusMessage,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                  )
                  LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
              }
            }

            when (activeTab) {
              HotspotNavTab.HOME ->
                HomeTabContent(
                  state = state,
                  wifiPermissionGranted = wifiPermissionGranted,
                  onRequestWifiPermission = onRequestWifiPermission,
                  onRequestShizukuPermission = onRequestShizukuPermission,
                  onStartServer = onStartServer,
                  onStopServer = onStopServer,
                  onNavigateToClients = { activeTab = HotspotNavTab.CLIENTS },
                  onNavigateToServer = { activeTab = HotspotNavTab.SERVER },
                  onNavigateToSettings = { activeTab = HotspotNavTab.SETTINGS },
                )

              HotspotNavTab.CLIENTS ->
                ClientsTabContent(
                  state = state,
                  onPauseClient = onPauseClient,
                  onResumeClient = onResumeClient,
                  onEditLabel = { editingClient = it },
                  onOpenCredits = { quickCreditsClient = it },
                  onOpenPolicy = { editingPolicyClient = it },
                  onOpenSchedule = { editingScheduleClient = it },
                  onAllowReconnect = onAllowReconnect,
                  onOverrideSchedule = {
                    onOverrideClientSchedule(it.associationMac, 60, "Quick 1h override")
                  },
                  onResetUsageBaseline = { onResetClientUsageBaseline(it.associationMac) },
                )

              HotspotNavTab.REPORTS ->
                ReportsTabContent(
                  state = state,
                  summaryReport = usageSummaryReport,
                  selectedClientReport = selectedClientReport,
                  reportsLoading = reportsLoading,
                  onLoadReports = onLoadUsageReports,
                  onExportClientCsv = onExportClientCsv,
                  onExportClientJson = onExportClientJson,
                )

              HotspotNavTab.SERVER ->
                ServerTabContent(
                  server = state.restServer,
                  onStartServer = onStartServer,
                  onStopServer = onStopServer,
                  onRestartServer = onRestartServer,
                  onSaveServerConfig = onUpdateServerConfig,
                  onRotateToken = onRotateBearerToken,
                  onRevokeToken = onRevokeBearerToken,
                  onFetchActiveTokenForCopy = onFetchActiveTokenForCopy,
                  onApprovePairing = onApproveBrowserPairing,
                  onDenyPairing = onDenyBrowserPairing,
                  onRevokeSession = onRevokeBrowserSession,
                  onRevokeAllSessions = onRevokeAllBrowserSessions,
                  onSetMasterPassword = onSetMasterPassword,
                  onClearMasterPassword = onClearMasterPassword,
                  state = state,
                  onRefreshHostDevice = onRefreshHostDevice,
                  onRequestShizukuPermission = onRequestShizukuPermission,
                  onOpenAdvancedDiagnostics = { showAdvancedDiagnostics = true },
                  onCopyReport = onCopyReport,
                )

              HotspotNavTab.SETTINGS ->
                SettingsTabContent(
                  state = state,
                  onRequestShizukuPermission = onRequestShizukuPermission,
                  onSaveDefaultSettings = onSaveDefaultSettings,
                  onUpdateLimitEnforcementMode = onUpdateLimitEnforcementMode,
                  onRestoreOriginalConfig = onRestoreOriginalConfig,
                  onCopyReport = onCopyReport,
                  onOpenAdvancedDiagnostics = { showAdvancedDiagnostics = true },
                  onOpenDnsDomainScreen = { showDnsDomainScreen = true },
                )
            }
          }
        }
      }
    }
  }
}

@Composable
private fun TabNavIcon(tab: HotspotNavTab, clientCount: Int, pendingPairCount: Int) {
  when (tab) {
    HotspotNavTab.HOME -> Icon(Icons.Filled.Home, contentDescription = null)
    HotspotNavTab.CLIENTS ->
      if (clientCount > 0) {
        BadgedBox(badge = { Badge { Text(clientCount.toString()) } }) {
          Icon(Icons.Filled.Devices, contentDescription = null)
        }
      } else {
        Icon(Icons.Filled.Devices, contentDescription = null)
      }
    HotspotNavTab.REPORTS -> Icon(Icons.Filled.Assessment, contentDescription = null)
    HotspotNavTab.SERVER ->
      if (pendingPairCount > 0) {
        BadgedBox(badge = { Badge { Text(pendingPairCount.toString()) } }) {
          Icon(Icons.Filled.Api, contentDescription = null)
        }
      } else {
        Icon(Icons.Filled.Api, contentDescription = null)
      }
    HotspotNavTab.SETTINGS -> Icon(Icons.Filled.Settings, contentDescription = null)
  }
}
