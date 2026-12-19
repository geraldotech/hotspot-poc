package com.example.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Schedule
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.model.TestClient
import com.example.schedule.ScheduleEvaluator
import com.example.schedule.SchedulePrecisionMode
import com.example.schedule.ScheduleWindow
import java.util.TimeZone
import java.util.UUID

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ClientScheduleDialog(
  client: TestClient,
  existingWindows: List<ScheduleWindow>,
  precisionMode: SchedulePrecisionMode,
  exactAlarmGranted: Boolean,
  onSaveWindows: (List<ScheduleWindow>) -> Unit,
  onDeleteAll: () -> Unit,
  onOverrideTemporary: (Int?, String?) -> Unit,
  onDismiss: () -> Unit,
) {
  val windowsState = remember(client.associationMac, existingWindows) {
    mutableStateListOf<ScheduleWindow>().apply { addAll(existingWindows) }
  }
  var labelInput by remember(client.associationMac) { mutableStateOf("Bedtime") }
  var startInput by remember(client.associationMac) { mutableStateOf("22:00") }
  var endInput by remember(client.associationMac) { mutableStateOf("07:00") }
  var fullDay24h by remember(client.associationMac) { mutableStateOf(false) }
  var daysSet by remember(client.associationMac) {
    mutableStateOf(setOf(1, 2, 3, 4, 5, 6, 7))
  }
  var timezoneInput by remember(client.associationMac) {
    mutableStateOf(existingWindows.firstOrNull()?.timezoneId ?: TimeZone.getDefault().id)
  }
  var validationError by remember(client.associationMac) { mutableStateOf<String?>(null) }

  val evalNow = remember(windowsState.toList()) {
    ScheduleEvaluator.evaluate(windowsState.toList(), System.currentTimeMillis())
  }
  val crossesMidnight = ScheduleEvaluator.isCrossMidnight(startInput, endInput, fullDay24h)
  val overrideActive = evalNow.activeOverrideUntilMs != null && evalNow.activeOverrideUntilMs > System.currentTimeMillis()

  AlertDialog(
    onDismissRequest = onDismiss,
    title = {
      Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
      ) {
        Icon(Icons.Filled.Schedule, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
        Text("Access Schedule", style = MaterialTheme.typography.titleMedium)
      }
    },
    text = {
      Column(
        modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        Text(
          text = "${client.label} (${client.associationMac})",
          style = MaterialTheme.typography.labelLarge,
          color = MaterialTheme.colorScheme.primary,
        )

        Surface(
          color =
            if (exactAlarmGranted) MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.55f)
            else MaterialTheme.colorScheme.tertiaryContainer.copy(alpha = 0.6f),
          shape = RoundedCornerShape(8.dp),
        ) {
          Column(
            modifier = Modifier.fillMaxWidth().padding(8.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
          ) {
            Text(
              text = "Precision: ${precisionMode.label}",
              style = MaterialTheme.typography.labelSmall,
              fontWeight = FontWeight.SemiBold,
            )
            Text(
              text = "Next change: ${ScheduleEvaluator.formatTransitionLabel(evalNow.nextTransition)}",
              style = MaterialTheme.typography.labelSmall,
              modifier = Modifier.testTag("schedule_next_transition_text"),
            )
            if (overrideActive) {
              Text(
                text = "Temporary schedule override active until ${formatClock(evalNow.activeOverrideUntilMs!!)}.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.primary,
              )
            }
          }
        }

        if (evalNow.overlapWarnings.isNotEmpty()) {
          Surface(
            color = MaterialTheme.colorScheme.tertiaryContainer.copy(alpha = 0.7f),
            shape = RoundedCornerShape(8.dp),
          ) {
            Text(
              text = evalNow.overlapWarnings.joinToString("\n"),
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onTertiaryContainer,
              modifier = Modifier.fillMaxWidth().padding(8.dp),
            )
          }
        }

        if (windowsState.isEmpty()) {
          Text(
            text = "No schedule windows configured. Add a pause window below (cross-midnight windows like 22:00 to 07:00 are attributed to the start weekday).",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )
        } else {
          windowsState.forEachIndexed { idx, w ->
            val windowCrosses = ScheduleEvaluator.isCrossMidnight(w.startTime, w.endTime, w.fullDay24h)
            Surface(
              color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
              shape = RoundedCornerShape(10.dp),
              border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.4f)),
              modifier = Modifier.fillMaxWidth().testTag("schedule_window_row_${w.id}"),
            ) {
              Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
              ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                  val windowDuration = ScheduleEvaluator.computeDurationMinutes(w.startTime, w.endTime, w.fullDay24h)
                  Text(
                    text =
                      w.label.ifBlank { "Window #${idx + 1}" } +
                        if (w.fullDay24h) " · All day (24 h)"
                        else " · ${w.startTime}–${w.endTime}" +
                          (if (windowCrosses) " (+1 day)" else "") +
                          (windowDuration?.let { " · ${ScheduleEvaluator.formatDurationLabel(it)}" }.orEmpty()),
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                  )
                  Text(
                    text =
                      w.daysOfWeek.sorted().joinToString(", ") { ScheduleEvaluator.dayShortName(it) } +
                        " · ${w.timezoneId}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                  )
                }
                Switch(
                  checked = w.enabled,
                  onCheckedChange = { checked ->
                    windowsState[idx] = w.copy(enabled = checked, updatedAtMs = System.currentTimeMillis())
                  },
                )
                IconButton(
                  onClick = { windowsState.removeAt(idx) },
                  modifier = Modifier.minimumInteractiveComponentSize().testTag("delete_schedule_window_${w.id}"),
                ) {
                  Icon(
                    Icons.Filled.Delete,
                    contentDescription = "Remove schedule window",
                    tint = MaterialTheme.colorScheme.error,
                  )
                }
              }
            }
          }
        }

        if (windowsState.isNotEmpty()) {
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            OutlinedButton(
              onClick = { onOverrideTemporary(60, "Temporary 1h override from UI") },
              modifier = Modifier.weight(1f).testTag("schedule_override_1h_button"),
            ) {
              Text("Override 1h")
            }
            if (overrideActive) {
              OutlinedButton(
                onClick = { onOverrideTemporary(0, "Override cleared from UI") },
                modifier = Modifier.weight(1f).testTag("schedule_clear_override_button"),
              ) {
                Text("Clear Override")
              }
            }
          }
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.45f))

        Text("Add Pause Window", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.SemiBold)

        OutlinedTextField(
          value = labelInput,
          onValueChange = { labelInput = it.take(40) },
          label = { Text("Window Label (e.g. Bedtime, School)") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth().testTag("schedule_label_input"),
        )

        Row(
          modifier = Modifier.fillMaxWidth(),
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.SpaceBetween,
        ) {
          Text("Full Day (24h)", style = MaterialTheme.typography.labelMedium)
          Switch(
            checked = fullDay24h,
            onCheckedChange = { fullDay24h = it },
            modifier = Modifier.testTag("schedule_24h_switch"),
          )
        }

        if (!fullDay24h) {
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            OutlinedTextField(
              value = startInput,
              onValueChange = {
                startInput = it.take(5)
                validationError = null
              },
              label = { Text("Pause at (HH:mm)") },
              singleLine = true,
              modifier = Modifier.weight(1f).testTag("schedule_start_input"),
            )
            OutlinedTextField(
              value = endInput,
              onValueChange = {
                endInput = it.take(5)
                validationError = null
              },
              label = { Text(if (crossesMidnight) "Resume (+1 day)" else "Resume at (HH:mm)") },
              singleLine = true,
              modifier = Modifier.weight(1f).testTag("schedule_end_input"),
            )
          }
        }

        FlowRow(
          horizontalArrangement = Arrangement.spacedBy(6.dp),
          verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
          (1..7).forEach { isoDay ->
            val selected = isoDay in daysSet
            FilterChip(
              selected = selected,
              onClick = {
                daysSet =
                  if (selected && daysSet.size > 1) daysSet - isoDay
                  else daysSet + isoDay
              },
              label = { Text(ScheduleEvaluator.dayShortName(isoDay)) },
              modifier = Modifier.testTag("schedule_day_$isoDay"),
            )
          }
        }

        OutlinedTextField(
          value = timezoneInput,
          onValueChange = {
            timezoneInput = it.trim()
            validationError = null
          },
          label = { Text("IANA Timezone") },
          singleLine = true,
          modifier = Modifier.fillMaxWidth().testTag("schedule_timezone_input"),
        )

        val previewText =
          remember(startInput, endInput, fullDay24h, daysSet, timezoneInput) {
            ScheduleEvaluator.formatWindowPreview(
              startTime = startInput,
              endTime = endInput,
              fullDay24h = fullDay24h,
              daysOfWeek = daysSet.toList(),
              timezoneId = timezoneInput.trim().ifBlank { TimeZone.getDefault().id },
            )
          }

        Surface(
          color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
          shape = RoundedCornerShape(8.dp),
          modifier = Modifier.fillMaxWidth().testTag("schedule_live_preview_card"),
        ) {
          Column(
            modifier = Modifier.fillMaxWidth().padding(8.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
          ) {
            Text(
              text = "Live 24-hour preview",
              style = MaterialTheme.typography.labelSmall,
              fontWeight = FontWeight.SemiBold,
            )
            Text(
              text = previewText,
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
              modifier = Modifier.testTag("schedule_live_preview_text"),
            )
          }
        }

        validationError?.let { err ->
          Text(
            text = err,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.error,
          )
        }

        OutlinedButton(
          onClick = {
            val trimmedStart = startInput.trim()
            val trimmedEnd = endInput.trim()
            if (!fullDay24h) {
              if (ScheduleEvaluator.parseTimeMinutes(trimmedStart) == null ||
                ScheduleEvaluator.parseTimeMinutes(trimmedEnd) == null
              ) {
                validationError = "Enter strict 24-hour times in HH:mm format (00:00–23:59)."
                return@OutlinedButton
              }
            }
            val nowMs = System.currentTimeMillis()
            val candidate =
              ScheduleWindow(
                id = "win_" + UUID.randomUUID().toString().take(8),
                mac = client.associationMac,
                enabled = true,
                label = labelInput.trim().ifBlank { "Access Schedule" },
                startTime = if (fullDay24h) "00:00" else trimmedStart,
                endTime = if (fullDay24h) "00:00" else trimmedEnd,
                fullDay24h = fullDay24h,
                daysOfWeek = daysSet,
                timezoneId = timezoneInput.trim().ifBlank { TimeZone.getDefault().id },
                createdAtMs = nowMs,
                updatedAtMs = nowMs,
              )
            val err = ScheduleEvaluator.validateWindow(candidate)
            if (err != null) {
              validationError = err.message
            } else {
              validationError = null
              windowsState.add(candidate)
            }
          },
          modifier = Modifier.fillMaxWidth().testTag("schedule_add_window_button"),
        ) {
          Icon(Icons.Filled.Add, contentDescription = null)
          Spacer(Modifier.width(6.dp))
          Text("Add Pause Window")
        }

        if (existingWindows.isNotEmpty()) {
          TextButton(
            onClick = onDeleteAll,
            modifier = Modifier.fillMaxWidth().testTag("schedule_delete_all_button"),
          ) {
            Text("Delete All Schedules for Client", color = MaterialTheme.colorScheme.error)
          }
        }
      }
    },
    confirmButton = {
      Button(
        onClick = {
          val err = ScheduleEvaluator.validateWindows(windowsState.toList())
          if (err != null) {
            validationError = err.message
          } else {
            onSaveWindows(windowsState.toList())
          }
        },
        modifier = Modifier.testTag("schedule_save_button"),
      ) {
        Text("Save Schedule")
      }
    },
    dismissButton = {
      OutlinedButton(
        onClick = onDismiss,
        modifier = Modifier.testTag("schedule_cancel_button"),
      ) {
        Text("Cancel")
      }
    },
  )
}
