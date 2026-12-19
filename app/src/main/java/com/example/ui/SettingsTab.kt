package com.example.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Schedule
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.model.ApiInventoryRow
import com.example.model.CapabilityProbeEntry
import com.example.model.CapabilityStatus
import com.example.model.HotspotUiState
import com.example.model.LimitEnforcementMode
import com.example.model.ShizukuStatus
import com.example.model.UserServiceState

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsTabContent(
  state: HotspotUiState,
  onRequestShizukuPermission: () -> Unit = {},
  onSaveDefaultSettings: (quotaMb: Long?, timeMinutes: Int?) -> Unit,
  onRestoreOriginalConfig: () -> Unit,
  onCopyReport: () -> String = { "" },
  onOpenAdvancedDiagnostics: () -> Unit = {},
  onUpdateLimitEnforcementMode: (LimitEnforcementMode) -> Unit = {},
  onOpenDnsDomainScreen: () -> Unit = {},
) {
  val context = LocalContext.current
  var defaultQuotaText by remember(state.defaultSettings.defaultQuotaMb) {
    mutableStateOf(state.defaultSettings.defaultQuotaMb?.toString() ?: "")
  }
  var defaultTimeText by remember(state.defaultSettings.defaultTimeMinutes) {
    mutableStateOf(state.defaultSettings.defaultTimeMinutes?.toString() ?: "")
  }

  LazyColumn(
    modifier = Modifier.fillMaxSize().testTag("settings_tab_list"),
    contentPadding = PaddingValues(16.dp),
    verticalArrangement = Arrangement.spacedBy(14.dp),
  ) {
    // 1. DNS & Domain Blocking Configuration Entry Card
    item {
      val dd = state.dnsDomain
      Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().testTag("open_dns_domain_card"),
      ) {
        Column(
          modifier = Modifier.fillMaxWidth().padding(16.dp),
          verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
          ) {
            Row(
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              Icon(Icons.Filled.Dns, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
              Text("DNS & Domain Blocking", style = MaterialTheme.typography.titleMedium)
            }
            StatusPill(
              text = dd.enforcementStatus.state.label,
              containerColor =
                if (dd.enforcementStatus.active) MaterialTheme.colorScheme.secondaryContainer
                else MaterialTheme.colorScheme.surfaceVariant,
              contentColor =
                if (dd.enforcementStatus.active) MaterialTheme.colorScheme.onSecondaryContainer
                else MaterialTheme.colorScheme.onSurfaceVariant,
              modifier = Modifier.testTag("settings_dns_state_pill"),
            )
          }
          KeyValueRow("DNS Configured", dd.dnsSettings.displaySummary())
          KeyValueRow(
            "Domain Rules",
            "${dd.rules.count { it.enabled }} active · ${dd.enforcementStatus.effectiveBackendLabel}",
          )
          Text(
            text = dd.enforcementStatus.summary,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )
          Button(
            onClick = onOpenDnsDomainScreen,
            modifier = Modifier.fillMaxWidth().testTag("open_dns_domain_button"),
          ) {
            Text("Configure DNS & Domain Blocking")
          }
        }
      }
    }

    // 1b. Access Schedule Timing & Exact Alarm Precision (Android 14)
    item {
      Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().testTag("schedule_precision_card"),
      ) {
        Column(
          modifier = Modifier.fillMaxWidth().padding(16.dp),
          verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
          ) {
            Row(
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              Icon(Icons.Filled.Schedule, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
              Text("Access Schedule Timing", style = MaterialTheme.typography.titleMedium)
            }
            StatusPill(
              text = state.schedulePrecisionMode.wireName,
              containerColor =
                if (state.exactAlarmPermissionGranted) MaterialTheme.colorScheme.secondaryContainer
                else MaterialTheme.colorScheme.tertiaryContainer,
              contentColor =
                if (state.exactAlarmPermissionGranted) MaterialTheme.colorScheme.onSecondaryContainer
                else MaterialTheme.colorScheme.onTertiaryContainer,
              modifier = Modifier.testTag("schedule_precision_pill"),
            )
          }
          KeyValueRow("Mode", state.schedulePrecisionMode.label)
          KeyValueRow(
            "Scheduled Clients",
            "${state.schedulesByMac.count { it.value.isNotEmpty() }} client(s) · ${state.schedulesByMac.values.sumOf { it.size }} window(s)",
          )
          Text(
            text =
              if (state.exactAlarmPermissionGranted) {
                "Exact alarm scheduling is enabled. Boot, time, and timezone changes also run catch-up evaluation."
              } else {
                "Exact alarm permission is not granted; schedules fall back to inexact windowing and 2s live polling while the foreground service is active. Samsung battery optimization may also defer idle wakeups."
              },
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )
          if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && !state.exactAlarmPermissionGranted) {
            OutlinedButton(
              onClick = {
                val intent =
                  Intent(
                    Settings.ACTION_REQUEST_SCHEDULE_EXACT_ALARM,
                    Uri.parse("package:${context.packageName}"),
                  ).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                  }
                runCatching { context.startActivity(intent) }
              },
              modifier = Modifier.fillMaxWidth().testTag("request_exact_alarm_button"),
            ) {
              Text("Grant Exact Alarm Permission")
            }
          }
        }
      }
    }

    // 2. Limit Enforcement Mode (Auto / Samsung Native / App-Managed)
    item {
      val le = state.limitEnforcement
      Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().testTag("limit_enforcement_card"),
      ) {
        Column(
          modifier = Modifier.fillMaxWidth().padding(16.dp),
          verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
          ) {
            Row(
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              Icon(Icons.Filled.Tune, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
              Text("Limit Enforcement Mode", style = MaterialTheme.typography.titleMedium)
            }
            StatusPill(
              text = le.configuredMode.wireName,
              containerColor = MaterialTheme.colorScheme.primaryContainer,
              contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
              modifier = Modifier.testTag("enforcement_configured_pill"),
            )
          }

          FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            LimitEnforcementMode.entries.forEach { mode ->
              FilterChip(
                selected = le.configuredMode == mode,
                onClick = { onUpdateLimitEnforcementMode(mode) },
                label = { Text(mode.label) },
                modifier = Modifier.testTag("enforcement_mode_${mode.wireName}"),
              )
            }
          }

          Text(
            text = le.configuredMode.description,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )

          KeyValueRow(
            "Effective Data Limit",
            le.effectiveDataMode.label,
            modifier = Modifier.testTag("effective_data_mode_row"),
          )
          KeyValueRow(
            "Effective Time Limit",
            le.effectiveTimeMode.label,
            modifier = Modifier.testTag("effective_time_mode_row"),
          )
          KeyValueRow(
            "Native Limit APIs",
            "Data(callable=${le.nativeDataLimitSupported}, verified=${le.nativeDataLimitVerified}) · Time(callable=${le.nativeTimeLimitSupported}, verified=${le.nativeTimeLimitVerified})",
          )

          Surface(
            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
            shape = RoundedCornerShape(8.dp),
          ) {
            Text(
              text = le.modeSelectionReason,
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurface,
              modifier = Modifier.fillMaxWidth().padding(10.dp).testTag("enforcement_reason_text"),
            )
          }
        }
      }
    }

    // 3. Default Policy for New Clients
    item {
      Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        shape = RoundedCornerShape(16.dp),
      ) {
        Column(
          modifier = Modifier.fillMaxWidth().padding(16.dp),
          verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
          Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            Icon(Icons.Filled.Tune, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
            Text("Default Limits for New Clients", style = MaterialTheme.typography.titleMedium)
          }
          Text(
            text =
              "Applied automatically once when a previously unseen client connects (existing policies and credits are never overwritten).",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            OutlinedTextField(
              value = defaultQuotaText,
              onValueChange = { defaultQuotaText = it.filter { ch -> ch.isDigit() }.take(6) },
              label = { Text("Quota (MB)") },
              keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
              singleLine = true,
              modifier = Modifier.weight(1f).testTag("default_quota_input"),
            )
            OutlinedTextField(
              value = defaultTimeText,
              onValueChange = { defaultTimeText = it.filter { ch -> ch.isDigit() }.take(5) },
              label = { Text("Time (min)") },
              keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
              singleLine = true,
              modifier = Modifier.weight(1f).testTag("default_time_input"),
            )
          }
          Button(
            onClick = {
              val q = defaultQuotaText.toLongOrNull()?.takeIf { it > 0L }
              val t = defaultTimeText.toIntOrNull()?.takeIf { it > 0 }
              onSaveDefaultSettings(q, t)
              Toast.makeText(context, "Default client settings saved", Toast.LENGTH_SHORT).show()
            },
            modifier = Modifier.fillMaxWidth().testTag("save_default_settings_button"),
          ) {
            Text("Save Default Client Policy")
          }
        }
      }
    }

    // 3. SoftAP Config & Backup Recovery
    item {
      val cfg = state.softApConfig
      Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        shape = RoundedCornerShape(16.dp),
      ) {
        Column(
          modifier = Modifier.fillMaxWidth().padding(16.dp),
          verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            Icon(Icons.Filled.Router, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
            Text(stringResource(R.string.section_softap_config), style = MaterialTheme.typography.titleMedium)
          }
          KeyValueRow("SSID (redacted)", cfg.ssidRedacted)
          KeyValueRow("Security / Band", "${cfg.securityTypeLabel} · ${cfg.bandSummary}")
          KeyValueRow("Max Clients", cfg.maxClients?.toString() ?: "Unknown")
          KeyValueRow(
            "Config Hash / Backup",
            "${cfg.configHash} · ${if (cfg.hasBackup) "Backed up" else "No backup yet"}",
          )
          OutlinedButton(
            onClick = onRestoreOriginalConfig,
            enabled = cfg.hasBackup && state.shizukuStatus == ShizukuStatus.AUTHORIZED_CONNECTED,
            modifier = Modifier.fillMaxWidth().testTag("restore_original_config_button"),
          ) {
            Icon(Icons.Filled.Restore, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text(stringResource(R.string.action_restore_original))
          }
        }
      }
    }
  }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AdvancedDiagnosticsScreen(
  state: HotspotUiState,
  onBack: () -> Unit,
  onRequestShizukuPermission: () -> Unit,
  onInspectPause: () -> Unit,
  onCapturePauseBaseline: () -> Unit,
  onCapturePauseAfterAndDiff: () -> Unit,
  onSelectPauseCandidate: (com.example.model.PauseMethodCandidate?) -> Unit,
  onRefreshGlobalQuota: () -> Unit,
  onTestGlobalQuota: (Long) -> Unit,
  onRestoreGlobalQuota: () -> Unit,
) {
  BackHandler(onBack = onBack)
  var showInventory by remember { mutableStateOf(false) }
  val shizukuBound =
    state.shizukuStatus == ShizukuStatus.AUTHORIZED_CONNECTED &&
      state.shizukuDiagnostics.userServiceState == UserServiceState.BOUND

  Scaffold(
    contentWindowInsets = WindowInsets.safeDrawing,
    topBar = {
      TopAppBar(
        colors =
          TopAppBarDefaults.topAppBarColors(
            containerColor = MaterialTheme.colorScheme.surface,
            titleContentColor = MaterialTheme.colorScheme.onSurface,
          ),
        navigationIcon = {
          IconButton(
            onClick = onBack,
            modifier = Modifier.minimumInteractiveComponentSize().testTag("advanced_diagnostics_back_button"),
          ) {
            Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back to Settings")
          }
        },
        title = {
          Column {
            Text("Advanced Diagnostics", style = MaterialTheme.typography.titleMedium)
            Text(
              "Shizuku UID · Scopes A/B/C · Samsung Binder Inventory",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
        },
      )
    },
  ) { innerPadding ->
    Box(
      modifier = Modifier.fillMaxSize().padding(innerPadding),
      contentAlignment = Alignment.TopCenter,
    ) {
      LazyColumn(
        modifier = Modifier.widthIn(max = 760.dp).fillMaxSize().testTag("advanced_diagnostics_list"),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
      ) {
        item {
          ShizukuFullAttributionCard(
            state = state,
            onRequestShizukuPermission = onRequestShizukuPermission,
          )
        }
        item {
          PauseInvestigationCard(
            investigation = state.pauseInvestigation,
            shizukuBound = shizukuBound,
            onInspectPause = onInspectPause,
            onCaptureBaseline = onCapturePauseBaseline,
            onCaptureAfterAndDiff = onCapturePauseAfterAndDiff,
            onSelectCandidate = { onSelectPauseCandidate(it) },
          )
        }
        item {
          GlobalQuotaCard(
            globalQuota = state.globalQuota,
            shizukuBound = shizukuBound,
            onRefreshGlobalQuota = onRefreshGlobalQuota,
            onTestGlobalQuota = onTestGlobalQuota,
            onRestoreGlobalQuota = onRestoreGlobalQuota,
          )
        }
        item {
          CapabilitiesInventoryCard(
            capabilities = state.capabilities,
            inventory = state.apiInventory,
            showInventory = showInventory,
            onToggleInventory = { showInventory = !showInventory },
          )
        }
        item {
          FullStructuredLogsCard(state = state)
        }
      }
    }
  }
}

@Composable
private fun ShizukuFullAttributionCard(
  state: HotspotUiState,
  onRequestShizukuPermission: () -> Unit,
) {
  val env = state.environment
  val diag = state.shizukuDiagnostics
  Card(
    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
  ) {
    Column(
      modifier = Modifier.fillMaxWidth().padding(16.dp),
      verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
      Text(
        text = "Shizuku 4-Layer Bridge & Attribution",
        style = MaterialTheme.typography.titleMedium,
      )
      KeyValueRow("Build", env.buildDisplay)
      KeyValueRow(
        "1. Provider & Binder",
        "provider=${if (diag.providerRegistered) "Registered" else "Missing"} · pingBinder=${diag.binderAlive}",
      )
      KeyValueRow(
        "2. Shizuku Auth",
        "${if (diag.permissionGranted) "Granted" else "Not Granted"} · ${state.shizukuModeLabel} (v${state.shizukuVersion ?: "-"})",
      )
      KeyValueRow("3. UserService", "${diag.userServiceState.label} · ${diag.executionPath}")
      KeyValueRow(
        "4. UIDs (App / Server / Service)",
        "app=${env.appUid} / server=${diag.shizukuServerUid ?: "-"} / service=${diag.userServiceUid ?: env.executionUid} (pid=${diag.userServicePid ?: env.executionPid})",
        modifier = Modifier.testTag("uid_attribution_row"),
      )
      KeyValueRow(
        "5. Package Attribution",
        "raw=${diag.rawContextPackage} -> exec=${env.executionPackage} · attr=${diag.attributionPackage}:${diag.attributionUid ?: "-"}",
        modifier = Modifier.testTag("package_attribution_row"),
      )
      KeyValueRow("Context Resolution", diag.contextResolutionNote)
      KeyValueRow("SELinux Context", env.selinuxContext)
      diag.userServiceError?.let { err ->
        Text(
          text = "UserService error: $err",
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.error,
          modifier = Modifier.testTag("userservice_error_text"),
        )
      }
      if (state.shizukuStatus != ShizukuStatus.AUTHORIZED_CONNECTED) {
        Button(
          onClick = onRequestShizukuPermission,
          modifier = Modifier.fillMaxWidth().testTag("authorize_shizuku_button"),
        ) {
          Text(stringResource(R.string.action_authorize_shizuku))
        }
      }
    }
  }
}

@Composable
private fun CapabilitiesInventoryCard(
  capabilities: List<CapabilityProbeEntry>,
  inventory: List<ApiInventoryRow>,
  showInventory: Boolean,
  onToggleInventory: () -> Unit,
) {
  Card(
    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
  ) {
    Column(
      modifier = Modifier.fillMaxWidth().padding(16.dp),
      verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
      Text(stringResource(R.string.section_capabilities), style = MaterialTheme.typography.titleMedium)
      capabilities.forEach { cap ->
        CapabilityDiagRow(cap)
      }
      HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.4f))
      Row(
        modifier =
          Modifier.fillMaxWidth()
            .minimumInteractiveComponentSize()
            .clickable { onToggleInventory() }
            .padding(vertical = 4.dp)
            .testTag("toggle_api_inventory_row"),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
      ) {
        Text(
          text = "${stringResource(R.string.section_api_inventory)} (${inventory.size})",
          style = MaterialTheme.typography.titleSmall,
        )
        Icon(
          imageVector = if (showInventory) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
          contentDescription = null,
        )
      }
      AnimatedVisibility(visible = showInventory) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
          inventory.forEach { row ->
            var expandRowTrace by remember(row.apiName, row.outcome) { mutableStateOf(false) }
            Surface(
              color = MaterialTheme.colorScheme.surfaceVariant,
              shape = RoundedCornerShape(8.dp),
            ) {
              Column(
                modifier = Modifier.fillMaxWidth().padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp),
              ) {
                Text(
                  text = "${row.apiName} -> ${row.outcome} (uid=${row.executionUid})",
                  style = MaterialTheme.typography.labelMedium,
                )
                Text(
                  text = row.permissionOrException,
                  style = MaterialTheme.typography.labelSmall,
                  color = MaterialTheme.colorScheme.error,
                )
                Text(
                  text = row.notes,
                  style = MaterialTheme.typography.labelSmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                row.stackTrace?.let { trace ->
                  Text(
                    text = if (expandRowTrace) "Hide stack trace" else "Show stack trace",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary,
                    modifier =
                      Modifier.minimumInteractiveComponentSize()
                        .clickable { expandRowTrace = !expandRowTrace }
                        .padding(top = 4.dp),
                  )
                  AnimatedVisibility(visible = expandRowTrace) {
                    Surface(
                      color = MaterialTheme.colorScheme.background,
                      shape = RoundedCornerShape(6.dp),
                    ) {
                      Text(
                        text = trace.trim(),
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                        modifier = Modifier.fillMaxWidth().padding(8.dp),
                      )
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}

@Composable
private fun CapabilityDiagRow(cap: CapabilityProbeEntry) {
  var showStackTrace by remember(cap.name, cap.stackTrace) { mutableStateOf(false) }
  val (bg, fg) =
    when (cap.status) {
      CapabilityStatus.SUPPORTED_AND_AUTHORIZED ->
        MaterialTheme.colorScheme.secondaryContainer to
          MaterialTheme.colorScheme.onSecondaryContainer
      CapabilityStatus.SUPPORTED_BUT_PERMISSION_DENIED ->
        MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.onErrorContainer
      CapabilityStatus.UNSUPPORTED ->
        MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.colorScheme.onSurfaceVariant
      CapabilityStatus.UNKNOWN ->
        MaterialTheme.colorScheme.tertiaryContainer to MaterialTheme.colorScheme.onTertiaryContainer
    }
  Surface(
    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
    shape = RoundedCornerShape(10.dp),
  ) {
    Column(
      modifier = Modifier.fillMaxWidth().padding(10.dp),
      verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
      Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
      ) {
        Text(
          text = cap.name.displayName,
          style = MaterialTheme.typography.titleSmall,
          modifier = Modifier.weight(1f),
        )
        StatusPill(text = cap.status.displayName, containerColor = bg, contentColor = fg)
      }
      Text(
        text = "${cap.apiSurface} · uid=${cap.executionUid}",
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.primary,
      )
      Text(
        text = cap.detail,
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
      )
      cap.exceptionSummary?.let { exc ->
        Text(
          text = exc,
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.error,
        )
      }
      cap.stackTrace?.let { trace ->
        Text(
          text = if (showStackTrace) "Hide stack trace" else "Show stack trace",
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.primary,
          modifier =
            Modifier.minimumInteractiveComponentSize()
              .clickable { showStackTrace = !showStackTrace }
              .testTag("toggle_stacktrace_${cap.name.wireName}"),
        )
        AnimatedVisibility(visible = showStackTrace) {
          Surface(
            color = MaterialTheme.colorScheme.background,
            shape = RoundedCornerShape(6.dp),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)),
          ) {
            Text(
              text = trace.trim(),
              style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
              modifier =
                Modifier.fillMaxWidth().padding(8.dp).testTag("stacktrace_text_${cap.name.wireName}"),
            )
          }
        }
      }
    }
  }
}

@Composable
private fun FullStructuredLogsCard(state: HotspotUiState) {
  Card(
    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
  ) {
    Column(
      modifier = Modifier.fillMaxWidth().padding(16.dp),
      verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
      Text(stringResource(R.string.section_diagnostics), style = MaterialTheme.typography.titleMedium)
      KeyValueRow("Last Operation", state.lastOperation)
      KeyValueRow("Last Exception", state.lastException ?: "None")
      KeyValueRow(
        "Last Callback",
        state.lastCallbackAtMs?.let { formatClock(it) } ?: "No callback received",
      )
      Surface(
        color = MaterialTheme.colorScheme.background,
        shape = RoundedCornerShape(8.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.4f)),
      ) {
        Column(
          modifier = Modifier.fillMaxWidth().padding(10.dp),
          verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
          val recentLogs = state.logs.takeLast(30).reversed()
          if (recentLogs.isEmpty()) {
            Text(
              text = "No structured events recorded yet.",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          } else {
            recentLogs.forEach { entry ->
              Text(
                text = "${formatClock(entry.timestampMs)} ${entry.line}",
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
              )
            }
          }
        }
      }
    }
  }
}
