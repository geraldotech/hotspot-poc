package com.example.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AddCircleOutline
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.PauseCircle
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Schedule
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.model.ClientOperationalStatus
import com.example.model.EnforcementVerdict
import com.example.model.HotspotRuntimeState
import com.example.model.HotspotUiState
import com.example.model.LastPolicyVerificationSummary
import com.example.model.PauseObservedState
import com.example.model.PauseReason
import com.example.model.SharingAuthState
import com.example.model.TestClient
import com.example.schedule.ScheduleEvaluator

@Composable
fun ClientsTabContent(
  state: HotspotUiState,
  onPauseClient: (TestClient) -> Unit,
  onResumeClient: (TestClient) -> Unit,
  onEditLabel: (TestClient) -> Unit,
  onOpenCredits: (TestClient) -> Unit,
  onOpenPolicy: (TestClient) -> Unit,
  onOpenSchedule: (TestClient) -> Unit = {},
  onAllowReconnect: (TestClient) -> Unit = {},
  onOverrideSchedule: (TestClient) -> Unit = {},
  onResetUsageBaseline: (TestClient) -> Unit = {},
) {
  LazyColumn(
    modifier = Modifier.fillMaxSize().testTag("clients_tab_list"),
    contentPadding = PaddingValues(16.dp),
    verticalArrangement = Arrangement.spacedBy(12.dp),
  ) {
    state.recoveryStatusNote?.let { note ->
      item {
        Surface(
          color = MaterialTheme.colorScheme.tertiaryContainer.copy(alpha = 0.75f),
          shape = RoundedCornerShape(12.dp),
          modifier = Modifier.fillMaxWidth().testTag("recovery_status_banner"),
        ) {
          Text(
            text = note,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onTertiaryContainer,
            modifier = Modifier.padding(12.dp),
          )
        }
      }
    }

    state.lastPolicySummary?.let { summary ->
      item { LastVerificationBanner(summary) }
    }

    if (state.clients.isEmpty()) {
      item {
        Card(
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
          shape = RoundedCornerShape(16.dp),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Column(
            modifier = Modifier.fillMaxWidth().padding(28.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            Icon(
              Icons.Filled.Devices,
              contentDescription = null,
              tint = MaterialTheme.colorScheme.primary,
              modifier = Modifier.size(36.dp),
            )
            Text(
              text =
                if (state.hotspotState == HotspotRuntimeState.RUNNING) {
                  stringResource(R.string.empty_clients_hotspot_running)
                } else {
                  stringResource(R.string.empty_clients_hotspot_stopped)
                },
              style = MaterialTheme.typography.bodyMedium,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
              modifier = Modifier.testTag("empty_clients_text"),
            )
          }
        }
      }
    } else {
      items(state.clients, key = { it.associationMac }) { client ->
        ClientCardItem(
          client = client,
          canInvokePause = state.canInvokePauseSharing,
          onPause = { onPauseClient(client) },
          onResume = { onResumeClient(client) },
          onEditLabel = { onEditLabel(client) },
          onOpenCredits = { onOpenCredits(client) },
          onOpenPolicy = { onOpenPolicy(client) },
          onOpenSchedule = { onOpenSchedule(client) },
          onAllowReconnect = { onAllowReconnect(client) },
          onOverrideSchedule = { onOverrideSchedule(client) },
          onResetUsageBaseline = { onResetUsageBaseline(client) },
        )
      }
    }
  }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ClientCardItem(
  client: TestClient,
  canInvokePause: Boolean,
  onPause: () -> Unit,
  onResume: () -> Unit,
  onEditLabel: () -> Unit,
  onOpenCredits: () -> Unit,
  onOpenPolicy: () -> Unit,
  onOpenSchedule: () -> Unit = {},
  onAllowReconnect: () -> Unit = {},
  onOverrideSchedule: () -> Unit = {},
  onResetUsageBaseline: () -> Unit = {},
) {
  var showDetails by remember(client.associationMac) { mutableStateOf(false) }
  var showRawDump by remember(client.associationMac) { mutableStateOf(false) }

  val pol = client.policyRecord
  val consumedBytes = pol?.trackedUsageBytes ?: client.totalBytes
  val capBytes = pol?.quotaBytes

  Card(
    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
    shape = RoundedCornerShape(16.dp),
    modifier = Modifier.fillMaxWidth().testTag("client_card_${client.associationMac}"),
  ) {
    Column(
      modifier = Modifier.fillMaxWidth().padding(16.dp),
      verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
      // Top identity row: Friendly name, IP, Wi-Fi pill, Edit button
      Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
      ) {
        Row(
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.spacedBy(10.dp),
          modifier = Modifier.weight(1f),
        ) {
          Box(
            modifier =
              Modifier.size(10.dp)
                .clip(CircleShape)
                .background(
                  if (client.isCurrentlyAssociated) MaterialTheme.colorScheme.secondary
                  else MaterialTheme.colorScheme.outline
                )
          )
          Column {
            Text(
              text = client.label,
              style = MaterialTheme.typography.titleMedium,
              maxLines = 1,
              overflow = TextOverflow.Ellipsis,
              modifier = Modifier.testTag("client_display_name_${client.associationMac}"),
            )
            val detectedSub =
              client.detectedName?.takeIf {
                it.isNotBlank() && !it.equals(client.label, ignoreCase = false)
              }
            Text(
              text =
                buildString {
                  append(client.ipAddress ?: "IP unassigned")
                  if (detectedSub != null) append(" · Detected: $detectedSub")
                },
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.primary,
            )
          }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
          StatusPill(
            text = if (client.isCurrentlyAssociated) "Connected" else "Offline",
            containerColor =
              if (client.isCurrentlyAssociated) MaterialTheme.colorScheme.secondaryContainer
              else MaterialTheme.colorScheme.surfaceVariant,
            contentColor =
              if (client.isCurrentlyAssociated) MaterialTheme.colorScheme.onSecondaryContainer
              else MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.testTag("client_wifi_status_${client.associationMac}"),
          )
          IconButton(
            onClick = onEditLabel,
            modifier = Modifier.minimumInteractiveComponentSize().testTag("rename_client_${client.associationMac}"),
          ) {
            Icon(Icons.Filled.Edit, contentDescription = stringResource(R.string.cd_edit_label))
          }
        }
      }

      // Operational Pause Sharing status & honest telemetry pills
      FlowRow(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
      ) {
        val (opBg, opFg) = operationalStatusColors(client.operationalStatus)
        StatusPill(
          text = client.operationalStatus.label,
          containerColor = opBg,
          contentColor = opFg,
          modifier = Modifier.testTag("client_operational_status_${client.associationMac}"),
        )
        val (verdictBg, verdictFg) = verdictColors(client.enforcementVerdict)
        StatusPill(
          text = client.enforcementVerdict.label,
          containerColor = verdictBg,
          contentColor = verdictFg,
          modifier = Modifier.testTag("client_enforcement_verdict_${client.associationMac}"),
        )
        StatusPill(
          text = "Desired: ${client.desiredSharing.label}" + (pol?.let { " (v${it.policyVersion})" } ?: ""),
          containerColor = MaterialTheme.colorScheme.surfaceVariant,
          contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
          modifier = Modifier.testTag("client_desired_sharing_${client.associationMac}"),
        )
        val (pauseBg, pauseFg) = pauseObservedColors(client.pauseState)
        StatusPill(
          text = "Platform: ${client.pauseState.label} (${client.nativeEnforcementState.label})",
          containerColor = pauseBg,
          contentColor = pauseFg,
          modifier = Modifier.testTag("client_pause_status_${client.associationMac}"),
        )
        if (client.offlineResumePending) {
          StatusPill(
            text = "Reconnect Release Pending",
            containerColor = MaterialTheme.colorScheme.primaryContainer,
            contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
            modifier = Modifier.testTag("client_offline_resume_${client.associationMac}"),
          )
        }
        val activeReasons = pol?.effectivePauseReasons.orEmpty()
        activeReasons.forEach { reason ->
          StatusPill(
            text = reason.label,
            containerColor = MaterialTheme.colorScheme.errorContainer,
            contentColor = MaterialTheme.colorScheme.onErrorContainer,
            modifier = Modifier.testTag("client_pause_reason_${client.associationMac}_${reason.wireName}"),
          )
        }
      }

      val activeReasons = pol?.effectivePauseReasons.orEmpty()
      if (activeReasons.isNotEmpty()) {
        val reasonNote =
          when {
            PauseReason.MANUAL_PAUSE in activeReasons &&
              (PauseReason.DATA_QUOTA_EXHAUSTED in activeReasons || PauseReason.TIME_LIMIT_EXPIRED in activeReasons) ->
              "Manual Pause + Limit Exhausted active: grant credits or reset baseline AND tap Resume to restore access."
            PauseReason.MANUAL_PAUSE in activeReasons && PauseReason.SCHEDULE in activeReasons ->
              "Manual Pause + Access Schedule active: both must be cleared/resumed before access restores."
            PauseReason.MANUAL_PAUSE in activeReasons ->
              "Manual Pause active: adding credits or resetting baseline preserves this manual pause until you tap Resume."
            PauseReason.SCHEDULE in activeReasons ->
              "Access Schedule active (${ScheduleEvaluator.formatTransitionLabel(client.nextScheduleTransition)}). Tap Override (1h) or wait for window end."
            PauseReason.DATA_QUOTA_EXHAUSTED in activeReasons || PauseReason.TIME_LIMIT_EXPIRED in activeReasons ->
              "Limit Exhausted: Resume will be rejected until you add credits, raise base limits, or reset baseline."
            PauseReason.ADMIN_HOLD in activeReasons ->
              "Admin Hold active: clear policy or explicitly disable pause to restore access."
            else -> null
          }
        if (reasonNote != null) {
          Text(
            text = reasonNote,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.error,
            modifier = Modifier.testTag("client_pause_reason_note_${client.associationMac}"),
          )
        }
      }
      client.scheduleSummary?.takeIf { it.totalCount > 0 }?.let { sched ->
        val nextText = ScheduleEvaluator.formatTransitionLabel(sched.nextTransition ?: client.nextScheduleTransition)
        Text(
          text = "Schedule (${sched.enabledCount}/${sched.totalCount} active) · Next: $nextText",
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.primary,
          modifier = Modifier.testTag("client_schedule_summary_${client.associationMac}"),
        )
      }

      // Unified Quota / Balance Summary (0/null quota -> Unlimited; missing counter -> Unavailable)
      val counterUnavailable =
        consumedBytes == null && client.telemetrySource.equals("Unavailable", ignoreCase = true)
      val unlimitedQuota = capBytes == null || capBytes <= 0L
      Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.SpaceBetween,
        ) {
          Text(
            text =
              if (counterUnavailable) "Consumed: Unavailable"
              else "Consumed: ${formatBytes(consumedBytes)}",
            style = MaterialTheme.typography.bodySmall,
            fontWeight = FontWeight.Medium,
            color =
              if (counterUnavailable) MaterialTheme.colorScheme.tertiary
              else MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.testTag("client_consumed_text_${client.associationMac}"),
          )
          Text(
            text =
              if (unlimitedQuota) "Allowance: Unlimited · Remaining: Unlimited"
              else "Remaining: ${formatBytes(pol.remainingQuotaBytes)} / ${pol.dataQuotaMb} MB",
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.primary,
            modifier = Modifier.testTag("client_allowance_text_${client.associationMac}"),
          )
        }
        if (capBytes != null && capBytes > 0L) {
          val fraction = ((consumedBytes ?: 0L).toFloat() / capBytes.toFloat()).coerceIn(0f, 1f)
          LinearProgressIndicator(
            progress = { fraction },
            modifier = Modifier.fillMaxWidth(),
          )
        }
        if (pol != null) {
          val remainStr = formatRemainingTime(pol.expiresAtMs)
          val parts = buildList {
            pol.policyQuotaMb?.let { add("Policy: ${it}MB") } ?: add("Policy: Unlimited")
            if (pol.bonusCreditMb > 0L) add("Bonus: +${pol.bonusCreditMb}MB")
            pol.policyTimeMinutes?.let { add("Time: ${it}m") }
            if (pol.bonusCreditMinutes > 0) add("+${pol.bonusCreditMinutes}m credit")
            remainStr?.let { add("Time left: $it") }
            if (pol.discontinuityCount > 0) add("Discont: ${pol.discontinuityCount}")
            if (pol.isExpired && !pol.expiredReason.isNullOrBlank()) add(pol.expiredReason)
          }
          if (parts.isNotEmpty()) {
            Text(
              text = parts.joinToString(" · "),
              style = MaterialTheme.typography.labelSmall,
              color = if (pol.isExpired) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
              modifier = Modifier.testTag("client_policy_summary_${client.associationMac}"),
            )
          }
        }
      }

      // Single Contextual Primary Action: Pause / Resume / Retry Release / Allow Reconnect (disabled while in-flight)
      val isInFlightUi = client.operationalStatus.isInFlightRequest
      val isAllowStillPaused =
        !isInFlightUi &&
          client.desiredSharing == SharingAuthState.ACTIVE &&
          client.pauseState == PauseObservedState.PAUSED_VERIFIED
      val isAllowUnconfirmed =
        !isInFlightUi &&
          client.desiredSharing == SharingAuthState.ACTIVE &&
          !isAllowStillPaused &&
          (client.offlineResumePending || client.pendingNativeAction == "RESUME") &&
          client.pauseState != PauseObservedState.SHARING_ACTIVE
      val isPausedUi =
        isAllowStillPaused ||
          client.operationalStatus.isPausedDisplay ||
          client.pauseState == PauseObservedState.PAUSED_VERIFIED ||
          (!isInFlightUi && client.desiredSharing == SharingAuthState.PAUSED)
      val canInvokeOfflineOrOnline =
        canInvokePause || !client.isCurrentlyAssociated

      if (isAllowStillPaused) {
        Text(
          text = "Still paused on Samsung — desired access is Allow.",
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.error,
          modifier = Modifier.testTag("mismatch_still_paused_${client.associationMac}"),
        )
      } else if (isAllowUnconfirmed) {
        Text(
          text = "Release unconfirmed — awaiting native confirmation.",
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.tertiary,
          modifier = Modifier.testTag("mismatch_release_unconfirmed_${client.associationMac}"),
        )
      }

      if (isPausedUi) {
        Button(
          onClick = { if (!client.isCurrentlyAssociated) onAllowReconnect() else onResume() },
          enabled = canInvokeOfflineOrOnline && !isInFlightUi,
          modifier = Modifier.fillMaxWidth().testTag("resume_client_${client.associationMac}"),
        ) {
          Icon(Icons.Filled.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
          Spacer(Modifier.width(6.dp))
          Text(
            text =
              when {
                isInFlightUi -> "Resuming..."
                isAllowStillPaused -> "Retry release"
                !client.isCurrentlyAssociated -> "Allow Reconnect"
                else -> stringResource(R.string.action_resume_sharing)
              },
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
          )
        }
      } else {
        if (isAllowUnconfirmed) {
          OutlinedButton(
            onClick = { if (!client.isCurrentlyAssociated) onAllowReconnect() else onResume() },
            enabled = canInvokeOfflineOrOnline,
            modifier = Modifier.fillMaxWidth().testTag("allow_reconnect_${client.associationMac}"),
          ) {
            Icon(Icons.Filled.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(6.dp))
            Text(
              text = if (!client.isCurrentlyAssociated) "Retry Reconnect Release" else "Retry release",
              maxLines = 1,
              overflow = TextOverflow.Ellipsis,
            )
          }
        }
        Button(
          onClick = onPause,
          enabled = canInvokeOfflineOrOnline && !isInFlightUi,
          colors =
            ButtonDefaults.buttonColors(
              containerColor = MaterialTheme.colorScheme.tertiary,
              contentColor = MaterialTheme.colorScheme.onTertiary,
            ),
          modifier = Modifier.fillMaxWidth().testTag("pause_client_${client.associationMac}"),
        ) {
          Icon(Icons.Filled.PauseCircle, contentDescription = null, modifier = Modifier.size(16.dp))
          Spacer(Modifier.width(6.dp))
          Text(
            text =
              when {
                client.operationalStatus == ClientOperationalStatus.PAUSE_REQUESTED ||
                  client.operationalStatus == ClientOperationalStatus.APPLYING_PAUSE -> "Pausing..."
                client.operationalStatus == ClientOperationalStatus.RESUME_REQUESTED ||
                  client.operationalStatus == ClientOperationalStatus.APPLYING_RESUME -> "Resuming..."
                else -> stringResource(R.string.action_pause_sharing)
              },
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
          )
        }
      }

      if (PauseReason.SCHEDULE in activeReasons) {
        OutlinedButton(
          onClick = onOverrideSchedule,
          modifier = Modifier.fillMaxWidth().testTag("override_schedule_${client.associationMac}"),
        ) {
          Icon(Icons.Filled.Schedule, contentDescription = null, modifier = Modifier.size(16.dp))
          Spacer(Modifier.width(6.dp))
          Text("Override Schedule (1h)", maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
      }

      // Secondary actions: + Credits, Policy, Schedule
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
      ) {
        OutlinedButton(
          onClick = onOpenCredits,
          modifier = Modifier.weight(1f).testTag("credits_client_${client.associationMac}"),
        ) {
          Icon(Icons.Filled.AddCircleOutline, contentDescription = null, modifier = Modifier.size(16.dp))
          Spacer(Modifier.width(4.dp))
          Text(stringResource(R.string.action_add_credits), maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        OutlinedButton(
          onClick = onOpenPolicy,
          modifier = Modifier.weight(1.1f).testTag("policy_client_${client.associationMac}"),
        ) {
          Icon(Icons.Filled.Tune, contentDescription = null, modifier = Modifier.size(16.dp))
          Spacer(Modifier.width(4.dp))
          Text("Policy", maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        OutlinedButton(
          onClick = onOpenSchedule,
          modifier = Modifier.weight(1.1f).testTag("schedule_client_${client.associationMac}"),
        ) {
          Icon(Icons.Filled.Schedule, contentDescription = null, modifier = Modifier.size(16.dp))
          Spacer(Modifier.width(4.dp))
          Text("Schedule", maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
      }

      // Technical Details Drawer (MAC, 6-stage pipeline, latency metrics, raw telemetry)
      Row(
        modifier =
          Modifier.fillMaxWidth()
            .minimumInteractiveComponentSize()
            .clickable { showDetails = !showDetails }
            .testTag("toggle_client_details_${client.associationMac}"),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
      ) {
        Text(
          text = "Technical Details, 6-Stage Matrix & Latency",
          style = MaterialTheme.typography.labelMedium,
          color = MaterialTheme.colorScheme.primary,
        )
        Icon(
          imageVector = if (showDetails) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
          contentDescription = null,
          tint = MaterialTheme.colorScheme.primary,
        )
      }

      AnimatedVisibility(visible = showDetails) {
        Column(
          modifier = Modifier.fillMaxWidth(),
          verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
          HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.4f))
          KeyValueRow("MAC Address", client.associationMac + (client.matchedMacFormat?.let { " (key=$it)" } ?: ""))
          KeyValueRow("Association State", client.associationState.label)
          KeyValueRow("1. Desired State", "${client.desiredSharing.name} (offlineResumePending=${client.offlineResumePending})")
          KeyValueRow("2. Policy Saved", client.policySavedStatus.label)
          KeyValueRow("3. Native API Call", client.nativeApiCallStatus.label)
          KeyValueRow("4. Platform State", "${client.pauseState.label} / ${client.nativeEnforcementState.label}")
          client.nativeVerificationTimestampMs?.let { ts ->
            KeyValueRow("Verification Time", "${formatClock(ts)} (${client.nativeVerificationProvenance ?: "-"})")
          }
          KeyValueRow("5. Connectivity", client.connectivityStatus.label)
          KeyValueRow("6. Enforcement Verdict", client.enforcementVerdict.label)

          val lat = client.latencyMetrics
          KeyValueRow(
            "Latency Metrics",
            "api=${lat.apiCallLatencyMs ?: "-"}ms · nativePause=${lat.nativePauseDelayMs ?: "-"}ms · stall=${lat.apiToTrafficStallMs ?: "-"}ms",
          )
          KeyValueRow(
            "Counters (${client.telemetrySource})",
            "Rx=${formatBytes(client.rxBytes)} · Tx=${formatBytes(client.txBytes)} · Resets=${pol?.counterResetCount ?: 0} · Discont=${pol?.discontinuityCount ?: 0}",
          )
          if (client.pauseNote.isNotBlank()) {
            Text(
              text = client.pauseNote,
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
          if (client.rawDetailsDump.isNotBlank()) {
            Text(
              text = if (showRawDump) "Hide raw getWifiApClientDetails dump" else "Show raw getWifiApClientDetails dump",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.primary,
              modifier =
                Modifier.minimumInteractiveComponentSize()
                  .clickable { showRawDump = !showRawDump }
                  .testTag("toggle_raw_dump_${client.associationMac}"),
            )
            AnimatedVisibility(visible = showRawDump) {
              Surface(
                color = MaterialTheme.colorScheme.background,
                shape = RoundedCornerShape(6.dp),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)),
              ) {
                Text(
                  text = client.rawDetailsDump,
                  style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                  modifier = Modifier.fillMaxWidth().padding(8.dp).testTag("raw_dump_text_${client.associationMac}"),
                )
              }
            }
          }
        }
      }
    }
  }
}

@Composable
private fun LastVerificationBanner(summary: LastPolicyVerificationSummary) {
  Surface(
    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.7f),
    shape = RoundedCornerShape(12.dp),
    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.45f)),
    modifier = Modifier.fillMaxWidth().testTag("last_policy_summary_card"),
  ) {
    Column(
      modifier = Modifier.fillMaxWidth().padding(12.dp),
      verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
      Text(
        text = "Last Enforcement (${summary.action} · ${summary.targetMac})",
        style = MaterialTheme.typography.labelMedium,
        fontWeight = FontWeight.SemiBold,
      )
      KeyValueRow("Verdict", "${summary.enforcementVerdict.label} (${summary.operationStatus.label})")
      summary.latencyMs?.let { KeyValueRow("Observed Latency", "${it} ms") }
      Text(
        text = summary.detail,
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
      )
    }
  }
}

@Composable
private fun pauseObservedColors(state: PauseObservedState): Pair<Color, Color> =
  when (state) {
    PauseObservedState.SHARING_ACTIVE ->
      MaterialTheme.colorScheme.secondaryContainer to MaterialTheme.colorScheme.onSecondaryContainer
    PauseObservedState.PAUSED_VERIFIED,
    PauseObservedState.CALL_SUCCEEDED_PAUSE_UNVERIFIED,
    PauseObservedState.UNVERIFIED_DISCONNECTED ->
      MaterialTheme.colorScheme.tertiaryContainer to MaterialTheme.colorScheme.onTertiaryContainer
    PauseObservedState.NATIVE_NOT_PAUSED,
    PauseObservedState.PERMISSION_DENIED,
    PauseObservedState.FAILED ->
      MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.onErrorContainer
    PauseObservedState.UNKNOWN ->
      MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.colorScheme.onSurfaceVariant
  }

@Composable
private fun verdictColors(verdict: EnforcementVerdict): Pair<Color, Color> =
  when (verdict) {
    EnforcementVerdict.VERIFIED_PAUSED,
    EnforcementVerdict.VERIFIED_ACTIVE ->
      MaterialTheme.colorScheme.secondaryContainer to MaterialTheme.colorScheme.onSecondaryContainer
    EnforcementVerdict.APPLIED_UNVERIFIED ->
      MaterialTheme.colorScheme.tertiaryContainer to MaterialTheme.colorScheme.onTertiaryContainer
    EnforcementVerdict.FAILED,
    EnforcementVerdict.NOT_ENFORCED,
    EnforcementVerdict.UNSUPPORTED ->
      MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.onErrorContainer
    EnforcementVerdict.NOT_REQUESTED ->
      MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.colorScheme.onSurfaceVariant
  }

@Composable
private fun operationalStatusColors(status: ClientOperationalStatus): Pair<Color, Color> =
  when (status) {
    ClientOperationalStatus.ACTIVE,
    ClientOperationalStatus.RESUME_APPLIED_VERIFIED ->
      MaterialTheme.colorScheme.secondaryContainer to MaterialTheme.colorScheme.onSecondaryContainer
    ClientOperationalStatus.PAUSED,
    ClientOperationalStatus.PAUSE_APPLIED_VERIFIED ->
      MaterialTheme.colorScheme.tertiaryContainer to MaterialTheme.colorScheme.onTertiaryContainer
    ClientOperationalStatus.PAUSE_REQUESTED,
    ClientOperationalStatus.RESUME_REQUESTED,
    ClientOperationalStatus.APPLYING_PAUSE,
    ClientOperationalStatus.APPLYING_RESUME ->
      MaterialTheme.colorScheme.primaryContainer to MaterialTheme.colorScheme.onPrimaryContainer
    ClientOperationalStatus.FAILED ->
      MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.onErrorContainer
    ClientOperationalStatus.UNKNOWN ->
      MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.colorScheme.onSurfaceVariant
  }
