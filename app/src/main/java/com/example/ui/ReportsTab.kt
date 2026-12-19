package com.example.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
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
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Assessment
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.History
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.model.HotspotUiState
import com.example.reporting.ClientDailyUsagePoint
import com.example.reporting.ClientUsageReport
import com.example.reporting.UsageReportRepository
import com.example.reporting.UsageSummaryReport

enum class ReportRangeMode(val label: String, val days: Int?) {
  SEVEN_DAYS("Last 7 days", 7),
  THIRTY_DAYS("Last 30 days", 30),
  CUSTOM("Custom", null),
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ReportsTabContent(
  state: HotspotUiState,
  summaryReport: UsageSummaryReport?,
  selectedClientReport: ClientUsageReport?,
  reportsLoading: Boolean,
  onLoadReports: (days: Int?, fromDate: String?, toDate: String?, clientMac: String?) -> Unit,
  onExportClientCsv: (ClientUsageReport) -> String = { UsageReportRepository.exportClientReportCsv(it) },
  onExportClientJson: (ClientUsageReport) -> String = { UsageReportRepository.exportClientReportJson(it) },
) {
  val context = LocalContext.current
  var rangeMode by rememberSaveable { mutableStateOf(ReportRangeMode.THIRTY_DAYS) }
  var fromInput by rememberSaveable { mutableStateOf(summaryReport?.window?.fromDate ?: "") }
  var toInput by rememberSaveable { mutableStateOf(summaryReport?.window?.toDate ?: "") }
  var selectedClientMac by rememberSaveable { mutableStateOf<String?>(null) }

  val customValid =
    UsageReportRepository.isValidDateString(fromInput) &&
      UsageReportRepository.isValidDateString(toInput)

  // Merge known clients from live list and summary report for selector chips
  val clientChoices =
    remember(state.clients, summaryReport) {
      val map = LinkedHashMap<String, String>()
      state.clients.forEach { map[it.associationMac] = it.label }
      summaryReport?.clients?.forEach { entry ->
        if (!map.containsKey(entry.mac)) {
          map[entry.mac] = entry.deviceName
        }
      }
      map.entries.toList()
    }

  val activeSeries: List<ClientDailyUsagePoint> =
    if (selectedClientMac != null && selectedClientReport != null) {
      selectedClientReport.dailySeries
    } else {
      summaryReport?.dailySeries.orEmpty()
    }

  val activeHasData =
    if (selectedClientMac != null) {
      selectedClientReport?.hasRecordedData == true
    } else {
      summaryReport?.hasRecordedData == true
    }

  val totalBytes =
    if (selectedClientMac != null) selectedClientReport?.totalBytes ?: 0L
    else summaryReport?.totalBytes ?: 0L
  val cellBytes =
    if (selectedClientMac != null) selectedClientReport?.cellularBytes ?: 0L
    else summaryReport?.cellularBytes ?: 0L
  val wifiBytes =
    if (selectedClientMac != null) selectedClientReport?.wifiSharingBytes ?: 0L
    else summaryReport?.wifiSharingBytes ?: 0L

  val windowLabel =
    if (selectedClientMac != null && selectedClientReport != null) {
      "${selectedClientReport.window.fromDate} .. ${selectedClientReport.window.toDate} (${selectedClientReport.window.days}d)"
    } else if (summaryReport != null) {
      "${summaryReport.window.fromDate} .. ${summaryReport.window.toDate} (${summaryReport.window.days}d)"
    } else {
      "Last 30 days"
    }

  LazyColumn(
    modifier = Modifier.fillMaxSize().testTag("reports_tab_list"),
    contentPadding = PaddingValues(16.dp),
    verticalArrangement = Arrangement.spacedBy(14.dp),
  ) {
    // 1. Filter & Controls Card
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
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
          ) {
            Row(
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              Icon(Icons.Filled.Assessment, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
              Text("Usage Reports (Room SQLite)", style = MaterialTheme.typography.titleMedium)
            }
            StatusPill(
              text = windowLabel,
              containerColor = MaterialTheme.colorScheme.surfaceVariant,
              contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }

          Text(
            text =
              "Persisted per-client daily totals across app restarts and counter resets, segmented by Cellular vs Wi-Fi Sharing upstream.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )

          FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            FilterChip(
              selected = rangeMode == ReportRangeMode.SEVEN_DAYS,
              onClick = {
                rangeMode = ReportRangeMode.SEVEN_DAYS
                onLoadReports(7, null, null, selectedClientMac)
              },
              label = { Text(ReportRangeMode.SEVEN_DAYS.label) },
              modifier = Modifier.testTag("report_range_7d"),
            )
            FilterChip(
              selected = rangeMode == ReportRangeMode.THIRTY_DAYS,
              onClick = {
                rangeMode = ReportRangeMode.THIRTY_DAYS
                onLoadReports(30, null, null, selectedClientMac)
              },
              label = { Text(ReportRangeMode.THIRTY_DAYS.label) },
              modifier = Modifier.testTag("report_range_30d"),
            )
            FilterChip(
              selected = rangeMode == ReportRangeMode.CUSTOM,
              onClick = {
                rangeMode = ReportRangeMode.CUSTOM
                if (fromInput.isBlank() && summaryReport != null) {
                  fromInput = summaryReport.window.fromDate
                  toInput = summaryReport.window.toDate
                }
              },
              label = { Text(ReportRangeMode.CUSTOM.label) },
              modifier = Modifier.testTag("report_range_custom"),
            )
          }

          if (rangeMode == ReportRangeMode.CUSTOM) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              OutlinedTextField(
                value = fromInput,
                onValueChange = { fromInput = it.take(10) },
                label = { Text("From (YYYY-MM-DD)") },
                isError = fromInput.isNotBlank() && !UsageReportRepository.isValidDateString(fromInput),
                singleLine = true,
                modifier = Modifier.weight(1f).testTag("report_from_input"),
              )
              OutlinedTextField(
                value = toInput,
                onValueChange = { toInput = it.take(10) },
                label = { Text("To (YYYY-MM-DD)") },
                isError = toInput.isNotBlank() && !UsageReportRepository.isValidDateString(toInput),
                singleLine = true,
                modifier = Modifier.weight(1f).testTag("report_to_input"),
              )
            }
            Button(
              onClick = {
                onLoadReports(null, fromInput.trim(), toInput.trim(), selectedClientMac)
              },
              enabled = customValid,
              modifier = Modifier.fillMaxWidth().testTag("report_apply_custom_button"),
            ) {
              Text("Apply Custom Date Range")
            }
          }

          if (clientChoices.isNotEmpty()) {
            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.35f))
            Text(
              text = "Device Filter",
              style = MaterialTheme.typography.labelMedium,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            FlowRow(
              horizontalArrangement = Arrangement.spacedBy(8.dp),
              verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
              FilterChip(
                selected = selectedClientMac == null,
                onClick = {
                  selectedClientMac = null
                  if (rangeMode == ReportRangeMode.CUSTOM && customValid) {
                    onLoadReports(null, fromInput.trim(), toInput.trim(), null)
                  } else {
                    onLoadReports(rangeMode.days ?: 30, null, null, null)
                  }
                },
                label = { Text("All Clients") },
                modifier = Modifier.testTag("report_client_all"),
              )
              clientChoices.forEach { (mac, name) ->
                FilterChip(
                  selected = selectedClientMac == mac,
                  onClick = {
                    selectedClientMac = mac
                    if (rangeMode == ReportRangeMode.CUSTOM && customValid) {
                      onLoadReports(null, fromInput.trim(), toInput.trim(), mac)
                    } else {
                      onLoadReports(rangeMode.days ?: 30, null, null, mac)
                    }
                  },
                  label = { Text(name, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                  modifier = Modifier.testTag("report_client_$mac"),
                )
              }
            }
          }

          if (reportsLoading) {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
          }
        }
      }
    }

    // 2. Empty state vs Totals + Daily Chart
    if (!activeHasData && !reportsLoading) {
      item {
        Card(
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
          shape = RoundedCornerShape(16.dp),
          modifier = Modifier.fillMaxWidth().testTag("report_empty_state"),
        ) {
          Column(
            modifier = Modifier.fillMaxWidth().padding(28.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            Icon(
              Icons.Filled.Assessment,
              contentDescription = null,
              tint = MaterialTheme.colorScheme.primary,
              modifier = Modifier.size(36.dp),
            )
            Text(
              text = "No recorded data",
              style = MaterialTheme.typography.titleMedium,
              fontWeight = FontWeight.SemiBold,
            )
            Text(
              text =
                "No client byte counters or lifecycle events have been recorded for the selected date range yet.",
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
        }
      }
    } else if (activeHasData) {
      // KPI Breakdown Row
      item {
        val telemetryStatus =
          if (selectedClientMac != null) selectedClientReport?.telemetryStatus ?: "UNAVAILABLE"
          else summaryReport?.telemetryStatus ?: "UNAVAILABLE"
        val discontinuityCount =
          if (selectedClientMac != null) selectedClientReport?.discontinuityCount ?: 0
          else summaryReport?.discontinuityCount ?: 0
        val unattributedBytes =
          if (selectedClientMac != null) selectedClientReport?.unattributedBytes ?: 0L
          else summaryReport?.unattributedBytes ?: 0L
        val (telBg, telFg) =
          when (telemetryStatus) {
            "CONFIRMED" ->
              MaterialTheme.colorScheme.secondaryContainer to
                MaterialTheme.colorScheme.onSecondaryContainer
            "PARTIAL" ->
              MaterialTheme.colorScheme.tertiaryContainer to
                MaterialTheme.colorScheme.onTertiaryContainer
            else ->
              MaterialTheme.colorScheme.errorContainer to
                MaterialTheme.colorScheme.onErrorContainer
          }

        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
          FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            StatusPill(
              text = "Telemetry: $telemetryStatus",
              containerColor = telBg,
              contentColor = telFg,
              modifier = Modifier.testTag("report_telemetry_status"),
            )
            if (discontinuityCount > 0) {
              StatusPill(
                text = "Discontinuities: $discontinuityCount",
                containerColor = MaterialTheme.colorScheme.tertiaryContainer,
                contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
                modifier = Modifier.testTag("report_discontinuity_pill"),
              )
            }
            if (unattributedBytes > 0L) {
              StatusPill(
                text = "Unattributed: ${formatBytes(unattributedBytes)}",
                containerColor = MaterialTheme.colorScheme.surfaceVariant,
                contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.testTag("report_unattributed_pill"),
              )
            }
          }

          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            ReportKpiCard(
              title = "Total",
              value = formatBytes(totalBytes),
              modifier = Modifier.weight(1f).testTag("report_total_bytes"),
            )
            ReportKpiCard(
              title = "Cellular",
              value = formatBytes(cellBytes),
              modifier = Modifier.weight(1f).testTag("report_cellular_bytes"),
            )
            ReportKpiCard(
              title = "Wi-Fi Sharing",
              value = formatBytes(wifiBytes),
              modifier = Modifier.weight(1f).testTag("report_wifi_bytes"),
            )
          }
        }
      }

      // Daily Consumption Bar Chart
      if (activeSeries.isNotEmpty()) {
        item {
          Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth(),
          ) {
            Column(
              modifier = Modifier.fillMaxWidth().padding(16.dp),
              verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              Text(
                text = "Daily Data Consumption",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
              )
              DailyUsageBarChart(
                series = activeSeries,
                modifier = Modifier.fillMaxWidth().height(150.dp).testTag("report_daily_chart"),
              )
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
              ) {
                Text(
                  text = activeSeries.first().date,
                  style = MaterialTheme.typography.labelSmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                  text = activeSeries.last().date,
                  style = MaterialTheme.typography.labelSmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
              Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                LegendChip("Cellular", MaterialTheme.colorScheme.primary)
                LegendChip("Wi-Fi Sharing", MaterialTheme.colorScheme.secondary)
                LegendChip("Other / Unknown", MaterialTheme.colorScheme.tertiary)
              }
            }
          }
        }
      }

      // Selected Client Export + Daily Table + Events
      if (selectedClientMac != null && selectedClientReport != null) {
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
              Text(
                text = "${selectedClientReport.deviceName} (${selectedClientReport.mac})",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
              )
              KeyValueRow(
                "Telemetry Integrity",
                "${selectedClientReport.telemetryStatus} · Discontinuities=${selectedClientReport.discontinuityCount} · Unattributed=${formatBytes(selectedClientReport.unattributedBytes)}",
              )
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
              ) {
                OutlinedButton(
                  onClick = {
                    val csv = onExportClientCsv(selectedClientReport)
                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    cm?.setPrimaryClip(ClipData.newPlainText("Usage Report CSV", csv))
                    Toast.makeText(context, "Client CSV report copied", Toast.LENGTH_SHORT).show()
                  },
                  modifier = Modifier.weight(1f).testTag("report_export_csv_button"),
                ) {
                  Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                  Spacer(Modifier.width(6.dp))
                  Text("Copy CSV")
                }
                OutlinedButton(
                  onClick = {
                    val json = onExportClientJson(selectedClientReport)
                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    cm?.setPrimaryClip(ClipData.newPlainText("Usage Report JSON", json))
                    Toast.makeText(context, "Client JSON report copied", Toast.LENGTH_SHORT).show()
                  },
                  modifier = Modifier.weight(1f).testTag("report_export_json_button"),
                ) {
                  Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                  Spacer(Modifier.width(6.dp))
                  Text("Copy JSON")
                }
              }

              val nonZeroDays = selectedClientReport.dailySeries.filter { it.totalBytes > 0L }.reversed()
              if (nonZeroDays.isNotEmpty()) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.35f))
                Text("Recorded Daily Totals", style = MaterialTheme.typography.labelMedium)
                nonZeroDays.forEach { pt ->
                  KeyValueRow(
                    pt.date,
                    "${formatBytes(pt.totalBytes)} (Cell ${formatBytes(pt.cellularBytes)} · Wi-Fi ${formatBytes(pt.wifiSharingBytes)})",
                  )
                }
              }
            }
          }
        }

        if (selectedClientReport.events.isNotEmpty()) {
          item {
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
                  Icon(Icons.Filled.History, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                  Text("Lifecycle Events (${selectedClientReport.events.size})", style = MaterialTheme.typography.titleSmall)
                }
                selectedClientReport.events.take(25).forEach { ev ->
                  Surface(
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                    shape = RoundedCornerShape(8.dp),
                  ) {
                    Column(modifier = Modifier.fillMaxWidth().padding(8.dp)) {
                      Text(
                        text = "${formatClock(ev.timestampMs)} · ${ev.eventType} (${ev.upstreamMode})",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.primary,
                      )
                      if (ev.note.isNotBlank()) {
                        Text(
                          text = ev.note,
                          style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                          color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                      }
                    }
                  }
                }
              }
            }
          }
        }
      } else if (summaryReport != null && summaryReport.clients.isNotEmpty()) {
        // Per-client breakdown rows in summary view
        item {
          Text(
            text = "Per-Client Breakdown (tap to inspect & export)",
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.SemiBold,
          )
        }
        items(summaryReport.clients, key = { it.mac }) { entry ->
          Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            shape = RoundedCornerShape(14.dp),
            modifier =
              Modifier.fillMaxWidth()
                .clickable {
                  selectedClientMac = entry.mac
                  if (rangeMode == ReportRangeMode.CUSTOM && customValid) {
                    onLoadReports(null, fromInput.trim(), toInput.trim(), entry.mac)
                  } else {
                    onLoadReports(rangeMode.days ?: 30, null, null, entry.mac)
                  }
                }
                .testTag("report_summary_client_${entry.mac}"),
          ) {
            Row(
              modifier = Modifier.fillMaxWidth().padding(14.dp),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.weight(1f),
              ) {
                Icon(Icons.Filled.Devices, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Column {
                  Text(
                    text = entry.deviceName,
                    style = MaterialTheme.typography.titleSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                  )
                  Text(
                    text = entry.mac,
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                  )
                }
              }
              Column(horizontalAlignment = Alignment.End) {
                Text(
                  text = formatBytes(entry.totalBytes),
                  style = MaterialTheme.typography.labelLarge,
                  fontWeight = FontWeight.Bold,
                  color = MaterialTheme.colorScheme.primary,
                )
                Text(
                  text = "Cell ${formatBytes(entry.cellularBytes)} · Wi-Fi ${formatBytes(entry.wifiSharingBytes)}",
                  style = MaterialTheme.typography.labelSmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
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
private fun ReportKpiCard(
  title: String,
  value: String,
  modifier: Modifier = Modifier,
) {
  Card(
    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
    shape = RoundedCornerShape(14.dp),
    modifier = modifier,
  ) {
    Column(
      modifier = Modifier.fillMaxWidth().padding(12.dp),
      verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
      Text(
        text = title,
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
      )
      Text(
        text = value,
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.Bold,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
      )
    }
  }
}

@Composable
private fun LegendChip(label: String, color: Color) {
  Row(
    verticalAlignment = Alignment.CenterVertically,
    horizontalArrangement = Arrangement.spacedBy(6.dp),
  ) {
    Box(modifier = Modifier.size(10.dp).clip(CircleShape).background(color))
    Text(text = label, style = MaterialTheme.typography.labelSmall)
  }
}

@Composable
private fun DailyUsageBarChart(
  series: List<ClientDailyUsagePoint>,
  modifier: Modifier = Modifier,
) {
  val primaryColor = MaterialTheme.colorScheme.primary
  val secondaryColor = MaterialTheme.colorScheme.secondary
  val tertiaryColor = MaterialTheme.colorScheme.tertiary
  val gridColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)

  Canvas(modifier = modifier) {
    if (series.isEmpty()) return@Canvas
    val maxBytes = series.maxOf { it.totalBytes }.coerceAtLeast(1L)
    val count = series.size
    val slotWidth = size.width / count.toFloat()
    val barWidth = (slotWidth * 0.68f).coerceAtLeast(2f)
    val leftOffset = (slotWidth - barWidth) / 2f

    // Subtle horizontal gridlines (25%, 50%, 75%)
    listOf(0.25f, 0.5f, 0.75f, 1f).forEach { frac ->
      val y = size.height * (1f - frac)
      drawLine(
        color = gridColor,
        start = Offset(0f, y),
        end = Offset(size.width, y),
        strokeWidth = 1f,
      )
    }

    series.forEachIndexed { idx, pt ->
      val x = idx * slotWidth + leftOffset
      val totalFrac = pt.totalBytes.toFloat() / maxBytes.toFloat()
      val totalH = totalFrac * size.height
      if (totalH <= 0f) return@forEachIndexed

      val cellH = (pt.cellularBytes.toFloat() / maxBytes.toFloat()) * size.height
      val wifiH = (pt.wifiSharingBytes.toFloat() / maxBytes.toFloat()) * size.height
      val otherH = (totalH - cellH - wifiH).coerceAtLeast(0f)

      var cursorY = size.height
      if (cellH > 0f) {
        drawRect(
          color = primaryColor,
          topLeft = Offset(x, cursorY - cellH),
          size = Size(barWidth, cellH),
        )
        cursorY -= cellH
      }
      if (wifiH > 0f) {
        drawRect(
          color = secondaryColor,
          topLeft = Offset(x, cursorY - wifiH),
          size = Size(barWidth, wifiH),
        )
        cursorY -= wifiH
      }
      if (otherH > 0f) {
        drawRect(
          color = tertiaryColor,
          topLeft = Offset(x, cursorY - otherH),
          size = Size(barWidth, otherH),
        )
      }
    }
  }
}
