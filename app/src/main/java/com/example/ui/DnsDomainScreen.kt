package com.example.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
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
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.dns.DnsPreset
import com.example.dns.DnsTestTarget
import com.example.dns.DomainEnforcementMode
import com.example.dns.DomainEnforcementState
import com.example.dns.DomainMatchMode
import com.example.dns.DomainRule
import com.example.dns.DomainRuleScope
import com.example.model.HotspotUiState

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun DnsDomainScreen(
  state: HotspotUiState,
  feedbackMessage: String?,
  onClearFeedback: () -> Unit,
  onBack: () -> Unit,
  onSaveDns: (DnsPreset, String, String, String, String) -> Unit,
  onRestoreSystemDns: () -> Unit,
  onRunDnsTest: (DnsTestTarget, String) -> Unit,
  onProbeCapabilities: () -> Unit,
  onSetGlobalBlocking: (Boolean) -> Unit,
  onAddRule: (String, DomainMatchMode, DomainRuleScope, String?) -> Unit,
  onUpdateRule: (String, String?, DomainMatchMode?, Boolean?, DomainRuleScope?, String?) -> Unit,
  onDeleteRule: (String) -> Unit,
  onExportRulesJson: () -> String,
  onImportRulesJson: (String) -> Unit,
  onStartEnforcement: (DomainEnforcementMode, Boolean) -> Unit,
  onStopEnforcement: () -> Unit,
  onSetEventLoggingOptIn: (Boolean) -> Unit,
  onClearEvents: () -> Unit,
  onExportEventsJson: () -> String,
) {
  BackHandler(onBack = onBack)
  val context = LocalContext.current
  val dd = state.dnsDomain
  val dnsCfg = dd.dnsSettings
  val enf = dd.enforcementStatus
  val cap = dd.capabilityProbe

  var selectedPreset by remember(dnsCfg.preset, dnsCfg.updatedAtMs) {
    mutableStateOf(dnsCfg.preset)
  }
  var customIpv4Primary by remember(dnsCfg.customPrimaryIpv4, dnsCfg.updatedAtMs) {
    mutableStateOf(dnsCfg.customPrimaryIpv4)
  }
  var customIpv4Secondary by remember(dnsCfg.customSecondaryIpv4, dnsCfg.updatedAtMs) {
    mutableStateOf(dnsCfg.customSecondaryIpv4)
  }
  var customIpv6Primary by remember(dnsCfg.customPrimaryIpv6, dnsCfg.updatedAtMs) {
    mutableStateOf(dnsCfg.customPrimaryIpv6)
  }
  var customIpv6Secondary by remember(dnsCfg.customSecondaryIpv6, dnsCfg.updatedAtMs) {
    mutableStateOf(dnsCfg.customSecondaryIpv6)
  }

  var testTarget by remember { mutableStateOf(DnsTestTarget.HOST_RESOLVER) }
  var testHostname by remember { mutableStateOf("example.com") }

  var selectedEnfMode by remember(dd.enforcementMode) { mutableStateOf(dd.enforcementMode) }
  var showTestTunConfirmDialog by remember { mutableStateOf(false) }

  var newRuleDomain by remember { mutableStateOf("") }
  var newRuleMatchMode by remember { mutableStateOf(DomainMatchMode.INCLUDE_SUBDOMAINS) }
  var newRuleScope by remember { mutableStateOf(DomainRuleScope.GLOBAL) }
  var newRuleClientMac by remember { mutableStateOf("") }

  var editingRule by remember { mutableStateOf<DomainRule?>(null) }
  var showImportDialog by remember { mutableStateOf(false) }
  var importJsonText by remember { mutableStateOf("") }
  var exportedJsonPreview by remember { mutableStateOf<Pair<String, String>?>(null) }

  if (showTestTunConfirmDialog) {
    AlertDialog(
      onDismissRequest = { showTestTunConfirmDialog = false },
      title = { Text("Enable Experimental Test TUN?") },
      text = {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
          Text(
            text =
              "Test Network TUN modifies Android test network routing preferences on this device. " +
                "Hotspot clients may experience a brief traffic interruption, and privileged TestApi permissions " +
                "may be unavailable on non-rooted retail One UI builds.",
            style = MaterialTheme.typography.bodySmall,
          )
          Text(
            text =
              "Tailscale check: ${if (cap.tailscaleActive) "Tailscale (${cap.tailscaleInterfaces.joinToString()}) detected. The app will not disable external VPNs." else "No active tailnet interface detected."}",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.primary,
          )
        }
      },
      confirmButton = {
        Button(
          onClick = {
            showTestTunConfirmDialog = false
            onStartEnforcement(selectedEnfMode, true)
          },
          modifier = Modifier.testTag("confirm_test_tun_optin_button"),
        ) {
          Text("I Understand, Enable")
        }
      },
      dismissButton = {
        OutlinedButton(
          onClick = { showTestTunConfirmDialog = false },
          modifier = Modifier.testTag("cancel_test_tun_optin_button"),
        ) {
          Text("Cancel")
        }
      },
    )
  }

  editingRule?.let { rule ->
    var editDomain by remember(rule.id) { mutableStateOf(rule.displayDomain) }
    var editMatchMode by remember(rule.id) { mutableStateOf(rule.matchMode) }
    var editScope by remember(rule.id) { mutableStateOf(rule.scope) }
    var editMac by remember(rule.id) { mutableStateOf(rule.clientMac.orEmpty()) }
    AlertDialog(
      onDismissRequest = { editingRule = null },
      title = { Text("Edit Domain Rule") },
      text = {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
          OutlinedTextField(
            value = editDomain,
            onValueChange = { editDomain = it },
            label = { Text("Domain") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth().testTag("edit_rule_domain_input"),
          )
          FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            DomainMatchMode.entries.forEach { mode ->
              FilterChip(
                selected = editMatchMode == mode,
                onClick = { editMatchMode = mode },
                label = { Text(mode.label) },
              )
            }
          }
          FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            DomainRuleScope.entries.forEach { scopeOpt ->
              FilterChip(
                selected = editScope == scopeOpt,
                onClick = { editScope = scopeOpt },
                label = { Text(scopeOpt.label) },
              )
            }
          }
          if (editScope == DomainRuleScope.CLIENT) {
            OutlinedTextField(
              value = editMac,
              onValueChange = { editMac = it },
              label = { Text("Client MAC (aa:bb:cc:dd:ee:ff)") },
              singleLine = true,
              modifier = Modifier.fillMaxWidth(),
            )
          }
        }
      },
      confirmButton = {
        Button(
          onClick = {
            onUpdateRule(
              rule.id,
              editDomain.trim(),
              editMatchMode,
              null,
              editScope,
              if (editScope == DomainRuleScope.CLIENT) editMac.trim() else null,
            )
            editingRule = null
          },
          modifier = Modifier.testTag("save_edited_rule_button"),
        ) {
          Text("Save")
        }
      },
      dismissButton = {
        OutlinedButton(onClick = { editingRule = null }) { Text("Cancel") }
      },
    )
  }

  if (showImportDialog) {
    AlertDialog(
      onDismissRequest = { showImportDialog = false },
      title = { Text("Import Domain Rules (JSON)") },
      text = {
        OutlinedTextField(
          value = importJsonText,
          onValueChange = { importJsonText = it },
          label = { Text("Paste rules JSON payload") },
          minLines = 4,
          maxLines = 8,
          modifier = Modifier.fillMaxWidth().testTag("import_domain_rules_input"),
        )
      },
      confirmButton = {
        Button(
          onClick = {
            onImportRulesJson(importJsonText)
            showImportDialog = false
          },
          enabled = importJsonText.isNotBlank(),
          modifier = Modifier.testTag("confirm_import_rules_button"),
        ) {
          Text("Import")
        }
      },
      dismissButton = {
        OutlinedButton(onClick = { showImportDialog = false }) { Text("Cancel") }
      },
    )
  }

  exportedJsonPreview?.let { (title, payload) ->
    AlertDialog(
      onDismissRequest = { exportedJsonPreview = null },
      title = { Text(title) },
      text = {
        Surface(
          color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
          shape = RoundedCornerShape(8.dp),
        ) {
          Text(
            text = payload.take(3500),
            style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
            modifier = Modifier.fillMaxWidth().padding(10.dp),
          )
        }
      },
      confirmButton = {
        Button(
          onClick = {
            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            cm?.setPrimaryClip(ClipData.newPlainText(title, payload))
            Toast.makeText(context, "Copied JSON to clipboard", Toast.LENGTH_SHORT).show()
            exportedJsonPreview = null
          },
        ) {
          Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
          Spacer(Modifier.width(4.dp))
          Text("Copy JSON")
        }
      },
      dismissButton = {
        TextButton(onClick = { exportedJsonPreview = null }) { Text("Close") }
      },
    )
  }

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
            modifier = Modifier.minimumInteractiveComponentSize().testTag("dns_domain_back_button"),
          ) {
            Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back to Settings")
          }
        },
        title = {
          Column {
            Text("DNS & Domain Blocking", style = MaterialTheme.typography.titleMedium)
            Text(
              "Configured policy vs Effective packet backend",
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
        modifier = Modifier.widthIn(max = 760.dp).fillMaxSize().testTag("dns_domain_list"),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
      ) {
        val activeError = dd.lastValidationError
        if (!feedbackMessage.isNullOrBlank() || !activeError.isNullOrBlank()) {
          item {
            val isErr = !activeError.isNullOrBlank()
            Surface(
              color =
                if (isErr) MaterialTheme.colorScheme.errorContainer
                else MaterialTheme.colorScheme.primaryContainer,
              shape = RoundedCornerShape(12.dp),
              modifier = Modifier.fillMaxWidth().testTag("dns_domain_feedback_banner"),
            ) {
              Row(
                modifier = Modifier.fillMaxWidth().padding(12.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
              ) {
                Text(
                  text = activeError ?: feedbackMessage.orEmpty(),
                  style = MaterialTheme.typography.labelMedium,
                  color =
                    if (isErr) MaterialTheme.colorScheme.onErrorContainer
                    else MaterialTheme.colorScheme.onPrimaryContainer,
                  modifier = Modifier.weight(1f),
                )
                TextButton(onClick = onClearFeedback) { Text("Dismiss") }
              }
            }
          }
        }

        // 1. Configured vs Effective Summary Card
        item {
          val (stateBg, stateFg) = enforcementStateColors(enf.state)
          Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth().testTag("dns_domain_status_card"),
          ) {
            Column(
              modifier = Modifier.fillMaxWidth().padding(16.dp),
              verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              val enabledRules = dd.rules.count { it.enabled }
              val pillLabel =
                when {
                  enf.rollbackPending -> "Rollback pending"
                  !enf.active && (enabledRules > 0 || dnsCfg.preset != DnsPreset.SYSTEM) -> "Saved — not enforced"
                  else -> enf.state.label
                }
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
                  Text("Configured vs Effective Engine", style = MaterialTheme.typography.titleMedium)
                }
                StatusPill(
                  text = pillLabel,
                  containerColor = stateBg,
                  contentColor = stateFg,
                  modifier = Modifier.testTag("domain_enforcement_state_badge"),
                )
              }
              KeyValueRow("DNS Configured", dnsCfg.displaySummary(), modifier = Modifier.testTag("dns_configured_summary"))
              KeyValueRow("Saved Rules", "${dd.rules.size} rule(s) · Gen #${dd.ruleGenerationId}")
              KeyValueRow("Enabled Rules", "$enabledRules enabled of ${dd.rules.size}")
              KeyValueRow("Global Switch", if (dd.globalBlockingEnabled) "Enabled" else "Disabled")
              KeyValueRow(
                "Traffic Path Active",
                "${enf.effectiveBackendLabel} · ${if (enf.active) "Running" else "Not enforced"}",
                modifier = Modifier.testTag("effective_backend_row"),
              )
              KeyValueRow(
                "Verified Client Result",
                enf.testedClientLabel ?: "None recorded (requires client-side DNS check)",
              )
              KeyValueRow(
                "Last Check",
                enf.lastCheckedAtMs?.let { formatClock(it) } ?: "Not checked yet",
              )
              Text(
                text = enf.summary,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.testTag("enforcement_summary_text"),
              )
            }
          }
        }

        // 2. DNS Resolver Configuration Card
        item {
          Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth().testTag("dns_config_card"),
          ) {
            Column(
              modifier = Modifier.fillMaxWidth().padding(16.dp),
              verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              Text("DNS Resolver Presets", style = MaterialTheme.typography.titleMedium)
              FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
              ) {
                DnsPreset.entries.forEach { preset ->
                  FilterChip(
                    selected = selectedPreset == preset,
                    onClick = { selectedPreset = preset },
                    label = { Text(preset.label) },
                    modifier = Modifier.testTag("dns_preset_${preset.wireName}"),
                  )
                }
              }
              Text(
                text = selectedPreset.description,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
              )
              if (selectedPreset != DnsPreset.SYSTEM && selectedPreset != DnsPreset.CUSTOM) {
                KeyValueRow(
                  "Preset Resolvers",
                  "IPv4: ${selectedPreset.primaryIpv4} / ${selectedPreset.secondaryIpv4}\nIPv6: ${selectedPreset.primaryIpv6 ?: "-"} / ${selectedPreset.secondaryIpv6 ?: "-"}",
                )
              }
              if (selectedPreset == DnsPreset.CUSTOM) {
                OutlinedTextField(
                  value = customIpv4Primary,
                  onValueChange = { customIpv4Primary = it },
                  label = { Text("Primary IPv4 (required)") },
                  placeholder = { Text("e.g. 9.9.9.9") },
                  singleLine = true,
                  modifier = Modifier.fillMaxWidth().testTag("dns_custom_ipv4_primary"),
                )
                OutlinedTextField(
                  value = customIpv4Secondary,
                  onValueChange = { customIpv4Secondary = it },
                  label = { Text("Secondary IPv4 (optional)") },
                  placeholder = { Text("e.g. 149.112.112.112") },
                  singleLine = true,
                  modifier = Modifier.fillMaxWidth().testTag("dns_custom_ipv4_secondary"),
                )
                OutlinedTextField(
                  value = customIpv6Primary,
                  onValueChange = { customIpv6Primary = it },
                  label = { Text("Primary IPv6 (optional)") },
                  singleLine = true,
                  modifier = Modifier.fillMaxWidth().testTag("dns_custom_ipv6_primary"),
                )
                OutlinedTextField(
                  value = customIpv6Secondary,
                  onValueChange = { customIpv6Secondary = it },
                  label = { Text("Secondary IPv6 (optional)") },
                  singleLine = true,
                  modifier = Modifier.fillMaxWidth().testTag("dns_custom_ipv6_secondary"),
                )
              }
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
              ) {
                Button(
                  onClick = {
                    onSaveDns(
                      selectedPreset,
                      customIpv4Primary,
                      customIpv4Secondary,
                      customIpv6Primary,
                      customIpv6Secondary,
                    )
                  },
                  modifier = Modifier.weight(1f).testTag("save_dns_config_button"),
                ) {
                  Text("Save DNS")
                }
                OutlinedButton(
                  onClick = onRestoreSystemDns,
                  modifier = Modifier.weight(1f).testTag("restore_system_dns_button"),
                ) {
                  Icon(Icons.Filled.Restore, contentDescription = null, modifier = Modifier.size(16.dp))
                  Spacer(Modifier.width(4.dp))
                  Text("Restore System")
                }
              }
            }
          }
        }

        // 3. Test DNS & Read-Only Capability Probe
        item {
          Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth().testTag("dns_test_probe_card"),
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
                Text("DNS Verification & Capability Probe", style = MaterialTheme.typography.titleMedium)
                OutlinedButton(
                  onClick = onProbeCapabilities,
                  modifier = Modifier.testTag("probe_dns_capabilities_button"),
                ) {
                  Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                  Spacer(Modifier.width(4.dp))
                  Text("Probe APIs")
                }
              }

              FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                DnsTestTarget.entries.forEach { target ->
                  FilterChip(
                    selected = testTarget == target,
                    onClick = { testTarget = target },
                    label = { Text(target.label) },
                    modifier = Modifier.testTag("dns_test_target_${target.wireName}"),
                  )
                }
              }
              OutlinedTextField(
                value = testHostname,
                onValueChange = { testHostname = it },
                label = { Text("Test hostname") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth().testTag("dns_test_hostname_input"),
              )
              Button(
                onClick = { onRunDnsTest(testTarget, testHostname) },
                enabled = testHostname.isNotBlank(),
                modifier = Modifier.fillMaxWidth().testTag("run_dns_test_button"),
              ) {
                Text("Run ${testTarget.label}")
              }

              dd.lastDnsTest?.let { res ->
                Surface(
                  color =
                    if (res.ok) MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.55f)
                    else MaterialTheme.colorScheme.tertiaryContainer.copy(alpha = 0.65f),
                  shape = RoundedCornerShape(10.dp),
                  modifier = Modifier.fillMaxWidth().testTag("dns_test_result_card"),
                ) {
                  Column(
                    modifier = Modifier.fillMaxWidth().padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                  ) {
                    Text(
                      text = "${res.targetLabel} · ${if (res.ok) "Resolved (${res.latencyMs} ms)" else "Unavailable / Failed"}",
                      style = MaterialTheme.typography.labelLarge,
                      fontWeight = FontWeight.SemiBold,
                    )
                    if (res.resolvedAddresses.isNotEmpty()) {
                      Text(
                        text = "${res.hostname} -> ${res.resolvedAddresses.joinToString(", ")}",
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                      )
                    }
                    res.errorMessage?.let { err ->
                      Text(text = err, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.error)
                    }
                    Text(
                      text = res.scopeNote,
                      style = MaterialTheme.typography.labelSmall,
                      color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                  }
                }
              }

              HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.35f))
              KeyValueRow("Samsung Native DNS", if (cap.samsungNativeDnsSupported) "Detected" else "Blocked / Not found")
              KeyValueRow("Test Network TUN", if (cap.testNetworkSupported) "Service reachable (UID ${cap.executionUid})" else "Unavailable")
              KeyValueRow("Receive Tethered Queries", if (cap.canReceiveTetheredQueries) "Yes" else "No (blocked)")
              KeyValueRow("Forward Allowed Queries", if (cap.canForwardAllowedQueries) "Yes" else "No")
              KeyValueRow("Attribute Clients", if (cap.canAttributeClients) "Yes" else "No")
              cap.missingPrerequisite?.let { missing ->
                KeyValueRow("Missing Prerequisite", missing)
              }
              KeyValueRow("Tailscale Coexistence", if (cap.tailscaleActive) "Active (${cap.tailscaleInterfaces.joinToString()})" else "Not active")
              KeyValueRow("Recommended Mode", cap.recommendedBackend.label)
              Text(
                text = cap.summary,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.testTag("capability_probe_summary"),
              )
            }
          }
        }

        // 4. Honest Limitations & Enforcement Engine Card
        item {
          Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth().testTag("domain_enforcement_card"),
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
                  Icon(Icons.Filled.Security, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                  Text("Domain Filtering Engine", style = MaterialTheme.typography.titleMedium)
                }
                Switch(
                  checked = dd.globalBlockingEnabled,
                  onCheckedChange = onSetGlobalBlocking,
                  modifier = Modifier.testTag("global_domain_blocking_switch"),
                )
              }

              Surface(
                color = MaterialTheme.colorScheme.tertiaryContainer.copy(alpha = 0.55f),
                shape = RoundedCornerShape(10.dp),
              ) {
                Row(
                  modifier = Modifier.fillMaxWidth().padding(10.dp),
                  horizontalArrangement = Arrangement.spacedBy(8.dp),
                  verticalAlignment = Alignment.Top,
                ) {
                  Icon(Icons.Filled.Warning, contentDescription = null, tint = MaterialTheme.colorScheme.tertiary, modifier = Modifier.size(18.dp))
                  Text(
                    text =
                      "Honest scope: DoH, DoT, ECH, direct IP access, and client-side VPNs bypass plaintext DNS/SNI inspection. " +
                        "Hotspot host phone traffic is never filtered by hotspot client rules.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onTertiaryContainer,
                  )
                }
              }

              Text("Preferred Filtering Backend", style = MaterialTheme.typography.labelLarge)
              FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
              ) {
                DomainEnforcementMode.entries.forEach { mode ->
                  FilterChip(
                    selected = selectedEnfMode == mode,
                    onClick = { selectedEnfMode = mode },
                    label = { Text(mode.label) },
                    modifier = Modifier.testTag("domain_mode_${mode.wireName}"),
                  )
                }
              }

              val experimentalUnavailable =
                selectedEnfMode == DomainEnforcementMode.TEST_TUN_SHIZZY_PORT ||
                  (selectedEnfMode == DomainEnforcementMode.SAMSUNG_NATIVE_DNS && !cap.samsungNativeDnsSupported)
              if (experimentalUnavailable) {
                Text(
                  text =
                    if (selectedEnfMode == DomainEnforcementMode.TEST_TUN_SHIZZY_PORT) {
                      "Saved — not enforced: experimental Test TUN live datapath is unavailable until verified on device. Keep Config Only active."
                    } else {
                      "Unsupported on this firmware: no authorized Samsung native DNS/domain setter detected."
                    },
                  style = MaterialTheme.typography.labelSmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
              ) {
                Button(
                  onClick = {
                    if (selectedEnfMode == DomainEnforcementMode.TEST_TUN_SHIZZY_PORT && !dd.testTunOptInConfirmed) {
                      showTestTunConfirmDialog = true
                    } else {
                      onStartEnforcement(selectedEnfMode, selectedEnfMode != DomainEnforcementMode.TEST_TUN_SHIZZY_PORT || dd.testTunOptInConfirmed)
                    }
                  },
                  enabled = !experimentalUnavailable,
                  modifier = Modifier.weight(1f).testTag("start_domain_enforcement_button"),
                ) {
                  Icon(Icons.Filled.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
                  Spacer(Modifier.width(4.dp))
                  Text(if (selectedEnfMode == DomainEnforcementMode.CONFIG_ONLY) "Keep Config Only" else "Apply / Start")
                }
                OutlinedButton(
                  onClick = onStopEnforcement,
                  colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                  modifier = Modifier.weight(1f).testTag("stop_domain_enforcement_button"),
                ) {
                  Icon(Icons.Filled.Stop, contentDescription = null, modifier = Modifier.size(16.dp))
                  Spacer(Modifier.width(4.dp))
                  Text("Stop & Restore")
                }
              }
              KeyValueRow(
                "Packet Stats",
                "Inspected=${enf.inspectedPackets} · Blocked=${enf.blockedPackets} · Skipped=${enf.skippedPackets}",
              )
            }
          }
        }

        // 5. Add Domain Rule & Rules List
        item {
          Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth().testTag("domain_rules_card"),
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
                  Icon(Icons.Filled.Block, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                  Text("Blocked Domain Rules (${dd.rules.size})", style = MaterialTheme.typography.titleMedium)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                  OutlinedButton(
                    onClick = { exportedJsonPreview = "Export Domain Rules JSON" to onExportRulesJson() },
                    modifier = Modifier.testTag("export_domain_rules_button"),
                  ) {
                    Text("Export")
                  }
                  OutlinedButton(
                    onClick = { showImportDialog = true },
                    modifier = Modifier.testTag("import_domain_rules_button"),
                  ) {
                    Text("Import")
                  }
                }
              }

              OutlinedTextField(
                value = newRuleDomain,
                onValueChange = { newRuleDomain = it },
                label = { Text("Domain (e.g. example.com, *.ads.example.net)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth().testTag("new_domain_rule_input"),
              )
              FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                DomainMatchMode.entries.forEach { mode ->
                  FilterChip(
                    selected = newRuleMatchMode == mode,
                    onClick = { newRuleMatchMode = mode },
                    label = { Text(mode.label) },
                    modifier = Modifier.testTag("new_rule_match_${mode.wireName}"),
                  )
                }
              }
              FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                DomainRuleScope.entries.forEach { scopeOpt ->
                  FilterChip(
                    selected = newRuleScope == scopeOpt,
                    onClick = { newRuleScope = scopeOpt },
                    label = { Text(scopeOpt.label) },
                    modifier = Modifier.testTag("new_rule_scope_${scopeOpt.wireName}"),
                  )
                }
              }
              if (newRuleScope == DomainRuleScope.CLIENT) {
                if (state.clients.isNotEmpty()) {
                  FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    state.clients.forEach { c ->
                      FilterChip(
                        selected = newRuleClientMac.equals(c.associationMac, ignoreCase = true),
                        onClick = { newRuleClientMac = c.associationMac },
                        label = { Text("${c.label} (${c.associationMac.takeLast(5)})") },
                      )
                    }
                  }
                }
                OutlinedTextField(
                  value = newRuleClientMac,
                  onValueChange = { newRuleClientMac = it },
                  label = { Text("Client MAC (required for client scope)") },
                  singleLine = true,
                  modifier = Modifier.fillMaxWidth().testTag("new_rule_client_mac_input"),
                )
              }
              Button(
                onClick = {
                  onAddRule(
                    newRuleDomain,
                    newRuleMatchMode,
                    newRuleScope,
                    if (newRuleScope == DomainRuleScope.CLIENT) newRuleClientMac else null,
                  )
                  newRuleDomain = ""
                },
                enabled = newRuleDomain.isNotBlank(),
                modifier = Modifier.fillMaxWidth().testTag("add_domain_rule_button"),
              ) {
                Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp))
                Text("Add Domain Rule")
              }

              HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.35f))

              if (dd.rules.isEmpty()) {
                Text(
                  text = "No blocked domains configured yet.",
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                  modifier = Modifier.testTag("empty_domain_rules_text"),
                )
              } else {
                dd.rules.forEach { rule ->
                  Surface(
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth().testTag("domain_rule_row_${rule.id}"),
                  ) {
                    Row(
                      modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                      verticalAlignment = Alignment.CenterVertically,
                      horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                      Column(modifier = Modifier.weight(1f)) {
                        Text(
                          text = rule.displayDomain,
                          style = MaterialTheme.typography.titleSmall,
                          maxLines = 1,
                          overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                          text =
                            "${rule.matchMode.label} · ${if (rule.scope == DomainRuleScope.CLIENT) "Client ${rule.clientMac}" else "Global"}",
                          style = MaterialTheme.typography.labelSmall,
                          color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                      }
                      Row(verticalAlignment = Alignment.CenterVertically) {
                        Switch(
                          checked = rule.enabled,
                          onCheckedChange = { checked ->
                            onUpdateRule(rule.id, null, null, checked, null, null)
                          },
                          modifier = Modifier.testTag("toggle_domain_rule_${rule.id}"),
                        )
                        IconButton(
                          onClick = { editingRule = rule },
                          modifier = Modifier.minimumInteractiveComponentSize().testTag("edit_domain_rule_${rule.id}"),
                        ) {
                          Icon(Icons.Filled.Edit, contentDescription = "Edit rule ${rule.displayDomain}")
                        }
                        IconButton(
                          onClick = { onDeleteRule(rule.id) },
                          modifier = Modifier.minimumInteractiveComponentSize().testTag("delete_domain_rule_${rule.id}"),
                        ) {
                          Icon(
                            Icons.Filled.Delete,
                            contentDescription = "Delete rule ${rule.displayDomain}",
                            tint = MaterialTheme.colorScheme.error,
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

        // 6. Opt-In Redacted Domain Event Log
        item {
          Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth().testTag("domain_events_card"),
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
                Column(modifier = Modifier.weight(1f)) {
                  Text("Domain Event Log (Opt-In)", style = MaterialTheme.typography.titleMedium)
                  Text(
                    text = "Disabled by default for privacy. Logs redacted domain events only.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                  )
                }
                Switch(
                  checked = dd.eventLoggingOptIn,
                  onCheckedChange = onSetEventLoggingOptIn,
                  modifier = Modifier.testTag("domain_event_logging_switch"),
                )
              }
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
              ) {
                OutlinedButton(
                  onClick = { exportedJsonPreview = "Domain Events JSON" to onExportEventsJson() },
                  modifier = Modifier.weight(1f),
                ) {
                  Text("Export Events")
                }
                OutlinedButton(
                  onClick = onClearEvents,
                  modifier = Modifier.weight(1f).testTag("clear_domain_events_button"),
                ) {
                  Text("Clear")
                }
              }
              if (dd.recentEvents.isEmpty()) {
                Text(
                  text = "No domain events recorded.",
                  style = MaterialTheme.typography.labelSmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              } else {
                dd.recentEvents.take(20).forEach { ev ->
                  Text(
                    text = "${formatClock(ev.timestampMs)} · ${ev.redactedDomain} · ${ev.outcome} (${ev.engine})",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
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

@Composable
private fun enforcementStateColors(state: DomainEnforcementState): Pair<Color, Color> =
  when (state) {
    DomainEnforcementState.VERIFIED_FROM_CLIENT ->
      MaterialTheme.colorScheme.secondaryContainer to MaterialTheme.colorScheme.onSecondaryContainer
    DomainEnforcementState.APPLIED_TO_HOTSPOT,
    DomainEnforcementState.SAVED ->
      MaterialTheme.colorScheme.primaryContainer to MaterialTheme.colorScheme.onPrimaryContainer
    DomainEnforcementState.DEGRADED ->
      MaterialTheme.colorScheme.tertiaryContainer to MaterialTheme.colorScheme.onTertiaryContainer
    DomainEnforcementState.UNSUPPORTED,
    DomainEnforcementState.NOT_ENFORCED ->
      MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.colorScheme.onSurfaceVariant
  }
