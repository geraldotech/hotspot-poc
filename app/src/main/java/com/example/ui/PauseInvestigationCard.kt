package com.example.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.CompareArrows
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.PauseCircle
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.model.NativePauseInvestigationState
import com.example.model.PauseCapabilityVerdict
import com.example.model.PauseMethodCandidate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun PauseInvestigationCard(
  investigation: NativePauseInvestigationState,
  shizukuBound: Boolean,
  onInspectPause: () -> Unit,
  onCaptureBaseline: () -> Unit,
  onCaptureAfterAndDiff: () -> Unit,
  onSelectCandidate: (PauseMethodCandidate) -> Unit,
) {
  var showDetails by remember { mutableStateOf(false) }

  val (verdictBg, verdictFg) =
    when (investigation.verdict) {
      PauseCapabilityVerdict.DISCOVERED_AND_AUTHORIZED ->
        MaterialTheme.colorScheme.secondaryContainer to MaterialTheme.colorScheme.onSecondaryContainer
      PauseCapabilityVerdict.DISCOVERED_BUT_PERMISSION_DENIED,
      PauseCapabilityVerdict.NO_USABLE_API_FOUND ->
        MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.onErrorContainer
      PauseCapabilityVerdict.UNKNOWN ->
        MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.colorScheme.onSurfaceVariant
    }

  Card(
    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
    modifier = Modifier.fillMaxWidth().testTag("pause_investigation_card"),
  ) {
    Column(
      modifier = Modifier.fillMaxWidth().padding(16.dp),
      verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
      Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
      ) {
        Row(
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.spacedBy(8.dp),
          modifier = Modifier.weight(1f),
        ) {
          Icon(
            imageVector = Icons.Filled.PauseCircle,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
          )
          Text(
            text = stringResource(R.string.section_pause_investigation),
            style = MaterialTheme.typography.titleMedium,
          )
        }
        Surface(
          color = verdictBg,
          shape = RoundedCornerShape(999.dp),
          modifier = Modifier.testTag("pause_verdict_badge"),
        ) {
          Text(
            text = investigation.verdict.label,
            style = MaterialTheme.typography.labelMedium,
            color = verdictFg,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
          )
        }
      }

      Text(
        text = investigation.summary,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurface,
      )

      Text(
        text = "Preferred API: ${investigation.preferredMethodLabel}" +
          (investigation.selectedCandidate?.let { " | Test Selected: ${it.signature}" } ?: ""),
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.primary,
      )
      Text(
        text = "Traffic Callback: ${investigation.trafficCallbackStatus}",
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
      )

      @OptIn(ExperimentalLayoutApi::class)
      FlowRow(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
      ) {
        PauseMetricChip("Services: ${investigation.binderServices.size}")
        PauseMetricChip("Methods: ${investigation.methodCandidates.size}")
        PauseMetricChip("Shell Cmds: ${investigation.shellProbes.size}")
        PauseMetricChip("Diffs: ${investigation.diffEntries.size}")
      }

      investigation.lastInvokeDetail?.let { detail ->
        Surface(
          color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
          shape = RoundedCornerShape(8.dp),
          modifier = Modifier.fillMaxWidth().testTag("pause_last_invoke_box"),
        ) {
          Column(
            modifier = Modifier.fillMaxWidth().padding(10.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
          ) {
            Text(
              text = detail,
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurface,
            )
            investigation.lastInvokeStackTrace?.let { trace ->
              Text(
                text = trace.lines().take(6).joinToString("\n"),
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                color = MaterialTheme.colorScheme.error,
              )
            }
          }
        }
      }

      HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.4f))

      Text(
        text = "Manual Settings State Comparison (Before vs. After Pause Sharing)",
        style = MaterialTheme.typography.labelLarge,
        fontWeight = FontWeight.SemiBold,
      )
      Text(
        text = "1) Tap Capture Baseline, 2) Toggle Pause Sharing on a device in Samsung Settings, 3) Tap Capture After & Diff.",
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
      )

      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
      ) {
        OutlinedButton(
          onClick = onCaptureBaseline,
          enabled = shizukuBound && !investigation.isCapturingState,
          modifier = Modifier.weight(1f).testTag("capture_pause_baseline_button"),
        ) {
          Icon(Icons.Filled.Search, contentDescription = null, modifier = Modifier.size(16.dp))
          Spacer(Modifier.width(4.dp))
          Text(stringResource(R.string.action_capture_baseline))
        }
        Button(
          onClick = onCaptureAfterAndDiff,
          enabled =
            shizukuBound && !investigation.isCapturingState && investigation.baselineSnapshot != null,
          modifier = Modifier.weight(1f).testTag("capture_pause_after_button"),
        ) {
          Icon(Icons.AutoMirrored.Filled.CompareArrows, contentDescription = null, modifier = Modifier.size(16.dp))
          Spacer(Modifier.width(4.dp))
          Text(stringResource(R.string.action_capture_after_diff))
        }
      }

      investigation.baselineSnapshot?.let { base ->
        Text(
          text = "Baseline @ ${formatPauseClock(base.capturedAtMs)} (uid=${base.executionUid}, SemGetters=${base.semGetters.size}, Settings=${base.settingsKeys.size})",
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
      }
      investigation.afterPauseSnapshot?.let { after ->
        Text(
          text = "After @ ${formatPauseClock(after.capturedAtMs)} · Found ${investigation.diffEntries.size} state changes",
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.primary,
          fontWeight = FontWeight.Medium,
        )
      }

      if (investigation.diffEntries.isNotEmpty()) {
        Surface(
          color = MaterialTheme.colorScheme.background,
          shape = RoundedCornerShape(8.dp),
          border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.45f)),
          modifier = Modifier.fillMaxWidth().testTag("pause_diff_list"),
        ) {
          Column(
            modifier = Modifier.fillMaxWidth().padding(10.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            investigation.diffEntries.take(20).forEach { entry ->
              Column {
                Text(
                  text = "[${entry.section}] ${entry.key}",
                  style = MaterialTheme.typography.labelSmall,
                  fontWeight = FontWeight.SemiBold,
                  color = MaterialTheme.colorScheme.primary,
                )
                Text(
                  text = "BEFORE: ${entry.beforeValue}",
                  style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                  text = "AFTER:  ${entry.afterValue}",
                  style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                  color = MaterialTheme.colorScheme.onSurface,
                )
              }
            }
          }
        }
      }

      HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.4f))

      Row(
        modifier =
          Modifier.fillMaxWidth()
            .clickable { showDetails = !showDetails }
            .padding(vertical = 4.dp)
            .testTag("toggle_pause_methods_button"),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
      ) {
        Text(
          text =
            "Inspected Services, Methods (${investigation.methodCandidates.size}) & Shell Commands (${investigation.shellProbes.size})",
          style = MaterialTheme.typography.labelLarge,
          color = MaterialTheme.colorScheme.primary,
        )
        Icon(
          imageVector = if (showDetails) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
          contentDescription = null,
        )
      }

      AnimatedVisibility(visible = showDetails) {
        Column(
          modifier = Modifier.fillMaxWidth().testTag("pause_methods_section"),
          verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          OutlinedButton(
            onClick = onInspectPause,
            enabled = shizukuBound,
            modifier = Modifier.fillMaxWidth().testTag("re_inspect_pause_button"),
          ) {
            Text(stringResource(R.string.action_re_inspect_pause))
          }

          if (investigation.binderServices.isNotEmpty()) {
            Text(
              text = "Binder Services: " + investigation.binderServices.joinToString(" | "),
              style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }

          investigation.shellProbes.forEach { sp ->
            Surface(
              color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
              shape = RoundedCornerShape(8.dp),
            ) {
              Column(
                modifier = Modifier.fillMaxWidth().padding(8.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp),
              ) {
                Text(
                  text = "$ ${sp.command} (exit=${sp.exitCode}, supported=${sp.supported})",
                  style = MaterialTheme.typography.labelSmall,
                  fontWeight = FontWeight.SemiBold,
                )
                if (sp.stdoutExcerpt.isNotBlank()) {
                  Text(
                    text = sp.stdoutExcerpt.take(360),
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                  )
                }
                if (sp.stderrExcerpt.isNotBlank()) {
                  Text(
                    text = "err: ${sp.stderrExcerpt.take(220)}",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                    color = MaterialTheme.colorScheme.error,
                  )
                }
              }
            }
          }

          investigation.methodCandidates.take(35).forEach { cand ->
            val isSelectable = cand.category == "PAUSE_RESUME_CANDIDATE"
            val isSelected = investigation.selectedCandidate?.signature == cand.signature
            Surface(
              color =
                if (isSelected) MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.6f)
                else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f),
              shape = RoundedCornerShape(8.dp),
              border =
                if (isSelected) BorderStroke(1.dp, MaterialTheme.colorScheme.primary) else null,
            ) {
              Column(
                modifier = Modifier.fillMaxWidth().padding(8.dp),
                verticalArrangement = Arrangement.spacedBy(3.dp),
              ) {
                Row(
                  modifier = Modifier.fillMaxWidth(),
                  horizontalArrangement = Arrangement.SpaceBetween,
                  verticalAlignment = Alignment.CenterVertically,
                ) {
                  Text(
                    text = "${cand.signature} -> ${cand.returnType}",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f),
                  )
                  if (isSelectable) {
                    Text(
                      text = if (isSelected) "Selected" else "Select Test",
                      style = MaterialTheme.typography.labelSmall,
                      color = MaterialTheme.colorScheme.primary,
                      fontWeight = FontWeight.SemiBold,
                      modifier =
                        Modifier.clickable { onSelectCandidate(cand) }.padding(horizontal = 6.dp, vertical = 2.dp),
                    )
                  }
                }
                Text(
                  text = "${cand.category} | ${cand.authStatus}",
                  style = MaterialTheme.typography.labelSmall,
                  color = MaterialTheme.colorScheme.primary,
                )
                Text(
                  text = cand.detail,
                  style = MaterialTheme.typography.labelSmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                cand.exceptionSummary?.let { exc ->
                  Text(
                    text = exc,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.error,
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
private fun PauseMetricChip(text: String) {
  Surface(
    color = MaterialTheme.colorScheme.surfaceVariant,
    shape = RoundedCornerShape(999.dp),
  ) {
    Text(
      text = text,
      style = MaterialTheme.typography.labelSmall,
      modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
    )
  }
}

private fun formatPauseClock(ms: Long): String =
  SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(ms))
