package com.example

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.ui.HotspotScreen
import com.example.ui.HotspotViewModel
import com.example.ui.theme.HotspotPocTheme

class MainActivity : ComponentActivity() {

  private val viewModel: HotspotViewModel by viewModels()

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    enableEdgeToEdge()

    val requiredWifiPerm =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        Manifest.permission.NEARBY_WIFI_DEVICES
      } else {
        Manifest.permission.ACCESS_FINE_LOCATION
      }

    setContent {
      HotspotPocTheme {
        val uiState by viewModel.uiState.collectAsStateWithLifecycle()
        val usageSummaryReport by viewModel.usageSummaryReport.collectAsStateWithLifecycle()
        val selectedClientReport by viewModel.selectedClientReport.collectAsStateWithLifecycle()
        val reportsLoading by viewModel.reportsLoading.collectAsStateWithLifecycle()
        val dnsDomainFeedback by viewModel.dnsDomainFeedback.collectAsStateWithLifecycle()
        var wifiPermGranted by remember {
          mutableStateOf(
            ContextCompat.checkSelfPermission(this, requiredWifiPerm) ==
              PackageManager.PERMISSION_GRANTED
          )
        }
        val wifiPermissionLauncher =
          rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            wifiPermGranted = granted
            viewModel.refreshProbe()
          }

        val notifPermissionLauncher =
          rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            viewModel.markNotificationPermissionMissing(!granted)
            viewModel.startRestServer()
          }

        val handleStartServer: () -> Unit = {
          if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val notifGranted =
              ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
            if (!notifGranted) {
              notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else {
              viewModel.markNotificationPermissionMissing(false)
              viewModel.startRestServer()
            }
          } else {
            viewModel.startRestServer()
          }
        }

        val lifecycleOwner = LocalLifecycleOwner.current
        DisposableEffect(lifecycleOwner) {
          val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
              viewModel.refreshSchedulePrecision()
            }
          }
          lifecycleOwner.lifecycle.addObserver(observer)
          onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
        }

        HotspotScreen(
          state = uiState,
          wifiPermissionGranted = wifiPermGranted,
          onRequestWifiPermission = { wifiPermissionLauncher.launch(requiredWifiPerm) },
          onRefreshProbe = viewModel::refreshProbe,
          onRequestShizukuPermission = viewModel::requestShizukuPermission,
          onPauseClient = viewModel::requestPauseClient,
          onResumeClient = viewModel::requestResumeClient,
          onAllowReconnect = viewModel::requestAllowReconnect,
          onSaveClientSchedules = viewModel::saveClientSchedules,
          onDeleteClientSchedules = viewModel::deleteClientSchedules,
          onOverrideClientSchedule = viewModel::overrideClientSchedule,
          onTestNativeClientLimit = viewModel::requestTestNativeClientLimit,
          onRefreshGlobalQuota = viewModel::refreshGlobalQuota,
          onTestGlobalQuota = viewModel::requestTestGlobalQuota,
          onRestoreGlobalQuota = viewModel::requestRestoreGlobalQuota,
          onInspectPause = viewModel::inspectNativePause,
          onCapturePauseBaseline = viewModel::capturePauseBaseline,
          onCapturePauseAfterAndDiff = viewModel::capturePauseAfterAndDiff,
          onSelectPauseCandidate = viewModel::selectPauseCandidate,
          onConfigureClientPolicy = viewModel::configureClientPolicy,
          onRenewClientCredits = viewModel::renewClientCredits,
          onResetClientUsageBaseline = viewModel::resetClientUsageBaseline,
          onClearClientPolicyLimits = viewModel::clearClientPolicyLimits,
          onRestoreOriginalConfig = viewModel::requestRestoreOriginalConfig,
          onUpdateClientLabel = viewModel::updateClientLabel,
          onCopyReport = viewModel::buildDiagnosticReport,
          onConfirmPending = viewModel::confirmPendingAction,
          onDismissPending = viewModel::dismissConfirmation,
          onStartServer = handleStartServer,
          onStopServer = viewModel::stopRestServer,
          onRestartServer = viewModel::restartRestServer,
          onUpdateServerConfig = viewModel::updateServerConfig,
          onRotateBearerToken = viewModel::rotateBearerToken,
          onRevokeBearerToken = viewModel::revokeBearerToken,
          onFetchActiveTokenForCopy = viewModel::getActiveBearerTokenForCopy,
          onApproveBrowserPairing = viewModel::approveBrowserPairing,
          onDenyBrowserPairing = viewModel::denyBrowserPairing,
          onRevokeBrowserSession = viewModel::revokeBrowserSession,
          onRevokeAllBrowserSessions = viewModel::revokeAllBrowserSessions,
          onSetMasterPassword = viewModel::setMasterPassword,
          onClearMasterPassword = viewModel::clearMasterPassword,
          onSaveDefaultSettings = viewModel::updateDefaultSettings,
          onUpdateLimitEnforcementMode = viewModel::updateLimitEnforcementMode,
          usageSummaryReport = usageSummaryReport,
          selectedClientReport = selectedClientReport,
          reportsLoading = reportsLoading,
          onLoadUsageReports = viewModel::loadUsageReports,
          onExportClientCsv = viewModel::exportClientUsageCsv,
          onExportClientJson = viewModel::exportClientUsageJson,
          dnsDomainFeedback = dnsDomainFeedback,
          onClearDnsDomainFeedback = viewModel::clearDnsDomainFeedback,
          onRefreshHostDevice = viewModel::refreshHostDevice,
          onProbeDnsDomainCapabilities = viewModel::probeDnsDomainCapabilities,
          onSaveDnsConfig = viewModel::updateDnsConfig,
          onRestoreSystemDns = viewModel::restoreSystemDns,
          onRunDnsTest = viewModel::runDnsTest,
          onSetGlobalDomainBlocking = viewModel::setGlobalDomainBlocking,
          onAddDomainRule = viewModel::addDomainRule,
          onUpdateDomainRule = viewModel::updateDomainRule,
          onDeleteDomainRule = viewModel::deleteDomainRule,
          onExportDomainRulesJson = viewModel::exportDomainRulesJson,
          onImportDomainRulesJson = viewModel::importDomainRulesJson,
          onStartDomainEnforcement = viewModel::startDomainEnforcement,
          onStopDomainEnforcement = viewModel::stopDomainEnforcement,
          onSetDomainEventLoggingOptIn = viewModel::setDomainEventLoggingOptIn,
          onClearDomainEvents = viewModel::clearDomainEvents,
          onExportDomainEventsJson = viewModel::exportDomainEventsJson,
        )
      }
    }
  }
}
