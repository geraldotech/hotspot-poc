package com.example.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.model.PauseReason
import com.example.model.TestClient

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ClientPolicyDialog(
  client: TestClient,
  canInvokePause: Boolean,
  shizukuBound: Boolean,
  lastNativeLimitProbeDetail: String?,
  onApplyLimits: (timeLimitMinutes: Int?, dataQuotaMb: Long?) -> Unit,
  onRenewCredits: (addMinutes: Int?, addQuotaMb: Long?) -> Unit,
  onClearLimits: () -> Unit,
  onProbeNativeLimit: (limitType: String, rawValue: Long) -> Unit,
  onDismiss: () -> Unit,
  onResetUsageBaseline: () -> Unit = {},
) {
  val pol = client.policyRecord
  var unlimitedTime by remember(client.associationMac) {
    mutableStateOf(pol?.policyTimeMinutes == null || pol.policyTimeMinutes <= 0)
  }
  var minutesText by remember(client.associationMac) {
    mutableStateOf(pol?.policyTimeMinutes?.toString() ?: "")
  }
  var unlimitedQuota by remember(client.associationMac) {
    mutableStateOf(pol?.policyQuotaMb == null || pol.policyQuotaMb <= 0L)
  }
  var quotaMbText by remember(client.associationMac) {
    mutableStateOf(pol?.policyQuotaMb?.toString() ?: "")
  }
  var nativeRawInput by remember(client.associationMac) {
    mutableStateOf("")
  }

  val consumedBytes = pol?.trackedUsageBytes ?: client.totalBytes ?: 0L
  val baselineBytes = pol?.quotaStartBytes

  AlertDialog(
    onDismissRequest = onDismiss,
    title = {
      Text(
        text = stringResource(R.string.policy_dialog_title),
        style = MaterialTheme.typography.titleMedium,
      )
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
            if (canInvokePause) MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.6f)
            else MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.65f),
          shape = RoundedCornerShape(8.dp),
          border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.4f)),
        ) {
          Text(
            text =
              buildString {
                append("Set Base Policy sets recurring quota/time caps (0 or Unlimited = no cap) without erasing tracked usage or bonus credits. ")
                append("Add Credits tops up on top of the base cap. Reset Baseline zeros tracked consumption to the current device counter.")
                if (!canInvokePause) {
                  append(" Note: Shizuku native Pause Sharing is not ready yet; policy state still saves cleanly.")
                }
              },
            style = MaterialTheme.typography.labelSmall,
            color =
              if (canInvokePause) MaterialTheme.colorScheme.onSecondaryContainer
              else MaterialTheme.colorScheme.onErrorContainer,
            modifier = Modifier.fillMaxWidth().padding(8.dp),
          )
        }

        Surface(
          color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
          shape = RoundedCornerShape(8.dp),
        ) {
          Column(
            modifier = Modifier.fillMaxWidth().padding(8.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
          ) {
            if (pol != null) {
              val reasons = pol.effectivePauseReasons
              Text(
                text =
                  buildString {
                    append("Status: ${client.operationalStatus.label} · Policy v${pol.policyVersion}")
                    if (reasons.isNotEmpty()) {
                      append(" · Reasons: ${reasons.joinToString(", ") { it.label }}")
                    }
                    if (pol.isExpired) append(" · EXPIRED (${pol.expiredReason ?: "limit reached"})")
                  },
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.SemiBold,
                color =
                  if (pol.isExpired || reasons.isNotEmpty()) MaterialTheme.colorScheme.error
                  else MaterialTheme.colorScheme.onSurface,
              )
              if (PauseReason.MANUAL_PAUSE in reasons) {
                Text(
                  text = "Manual Pause stays active after +Credits or Reset Baseline until you explicitly tap Resume.",
                  style = MaterialTheme.typography.labelSmall,
                  color = MaterialTheme.colorScheme.error,
                )
              }
            }
            val consumedUnavailable =
              pol?.trackedUsageBytes == null && client.totalBytes == null && client.telemetrySource.equals("Unavailable", ignoreCase = true)
            Text(
              text =
                "Consumed: ${if (consumedUnavailable) "Unavailable" else formatBytes(consumedBytes)} · Baseline: ${formatBytes(baselineBytes)}" +
                  if ((pol?.discontinuityCount ?: 0) > 0) " · Discont: ${pol?.discontinuityCount}" else "",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
              text =
                "Remaining: ${pol?.remainingQuotaBytes?.let { formatBytes(it) } ?: "Unlimited"} · Total Allowance: ${pol?.dataQuotaMb?.let { "${it}MB" } ?: "Unlimited"} · ${pol?.timeLimitMinutes?.let { "${it}m" } ?: "Unlimited"}",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.primary,
            )
            if (pol != null && (pol.bonusCreditMb > 0L || pol.bonusCreditMinutes > 0)) {
              Text(
                text =
                  "Bonus Credits (preserved on Save Policy): +${pol.bonusCreditMb} MB · +${pol.bonusCreditMinutes} min (Renewals=${pol.creditRenewalCount})",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
              )
            }
          }
        }

        // Base Data Quota + Unlimited toggle
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.SpaceBetween,
          verticalAlignment = Alignment.CenterVertically,
        ) {
          Text(
            text = "Unlimited Data Quota",
            style = MaterialTheme.typography.labelMedium,
          )
          Switch(
            checked = unlimitedQuota,
            onCheckedChange = { checked ->
              unlimitedQuota = checked
              if (checked) {
                quotaMbText = "0"
              } else if (quotaMbText.isBlank() || quotaMbText == "0") {
                quotaMbText = "500"
              }
            },
            modifier = Modifier.testTag("policy_unlimited_quota_switch"),
          )
        }
        OutlinedTextField(
          value = quotaMbText,
          onValueChange = { raw ->
            val filtered = raw.filter { ch -> ch.isDigit() }.take(6)
            quotaMbText = filtered
            val parsed = filtered.toLongOrNull()
            unlimitedQuota = filtered.isEmpty() || parsed == 0L
          },
          label = { Text(stringResource(R.string.label_data_quota_mb)) },
          placeholder = { Text("0 = Unlimited") },
          keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
          singleLine = true,
          modifier = Modifier.fillMaxWidth().testTag("policy_quota_input"),
        )

        // Base Time Limit + Unlimited toggle
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.SpaceBetween,
          verticalAlignment = Alignment.CenterVertically,
        ) {
          Text(
            text = "Unlimited Time Limit",
            style = MaterialTheme.typography.labelMedium,
          )
          Switch(
            checked = unlimitedTime,
            onCheckedChange = { checked ->
              unlimitedTime = checked
              if (checked) {
                minutesText = "0"
              } else if (minutesText.isBlank() || minutesText == "0") {
                minutesText = "60"
              }
            },
            modifier = Modifier.testTag("policy_unlimited_time_switch"),
          )
        }
        OutlinedTextField(
          value = minutesText,
          onValueChange = { raw ->
            val filtered = raw.filter { ch -> ch.isDigit() }.take(5)
            minutesText = filtered
            val parsed = filtered.toIntOrNull()
            unlimitedTime = filtered.isEmpty() || parsed == 0
          },
          label = { Text(stringResource(R.string.label_time_limit_minutes)) },
          placeholder = { Text("0 = Unlimited") },
          keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
          singleLine = true,
          modifier = Modifier.fillMaxWidth().testTag("policy_time_input"),
        )

        Text(
          text = "Add Credits (additive top-up, preserves base policy):",
          style = MaterialTheme.typography.labelMedium,
          fontWeight = FontWeight.Medium,
        )
        FlowRow(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.spacedBy(8.dp),
          verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
          OutlinedButton(
            onClick = { onRenewCredits(15, null) },
            modifier = Modifier.testTag("renew_15m_button"),
          ) {
            Text("+15 min")
          }
          OutlinedButton(
            onClick = { onRenewCredits(60, null) },
            modifier = Modifier.testTag("renew_60m_button"),
          ) {
            Text("+60 min")
          }
          OutlinedButton(
            onClick = { onRenewCredits(null, 250L) },
            modifier = Modifier.testTag("renew_250mb_button"),
          ) {
            Text("+250 MB")
          }
        }

        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          OutlinedButton(
            onClick = onResetUsageBaseline,
            modifier = Modifier.weight(1f).testTag("reset_usage_baseline_button"),
          ) {
            Text(stringResource(R.string.action_reset_baseline))
          }
          TextButton(
            onClick = onClearLimits,
            modifier = Modifier.weight(1f).testTag("clear_policy_limits_button"),
          ) {
            Text(stringResource(R.string.action_reset_policy), color = MaterialTheme.colorScheme.error)
          }
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.45f))

        Text(
          text = "Scope B: Samsung Native Per-Client Limit Probe",
          style = MaterialTheme.typography.labelLarge,
          fontWeight = FontWeight.SemiBold,
        )
        Text(
          text =
            "Raw getWifiApClientDetails fields: dataLimitRaw=${client.nativeDataLimitRaw ?: "-"} · " +
              "timeLimitRaw=${client.nativeTimeLimitRaw ?: "-"} · remainTimeRaw=${client.nativeRemainTimeRaw ?: "-"}",
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.primary,
        )

        OutlinedTextField(
          value = nativeRawInput,
          onValueChange = { nativeRawInput = it.filter { ch -> ch.isDigit() }.take(14) },
          label = { Text("Raw long value (test unit semantics, e.g. 5 or 10485760)") },
          keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
          singleLine = true,
          modifier = Modifier.fillMaxWidth().testTag("scope_b_raw_input"),
        )

        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          val parsedRaw = nativeRawInput.toLongOrNull()
          OutlinedButton(
            onClick = { if (parsedRaw != null) onProbeNativeLimit("MOBILE_DATA", parsedRaw) },
            enabled = shizukuBound && parsedRaw != null,
            modifier = Modifier.weight(1f).testTag("probe_native_data_limit_button"),
          ) {
            Text("Test Data Limit")
          }
          OutlinedButton(
            onClick = { if (parsedRaw != null) onProbeNativeLimit("TIME", parsedRaw) },
            enabled = shizukuBound && parsedRaw != null,
            modifier = Modifier.weight(1f).testTag("probe_native_time_limit_button"),
          ) {
            Text("Test Time Limit")
          }
        }

        lastNativeLimitProbeDetail?.let { detail ->
          Surface(
            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
            shape = RoundedCornerShape(8.dp),
          ) {
            Text(
              text = detail,
              style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
              modifier = Modifier.fillMaxWidth().padding(8.dp),
            )
          }
        }
      }
    },
    confirmButton = {
      Button(
        onClick = {
          val minVal = if (unlimitedTime) null else minutesText.toIntOrNull()?.takeIf { it > 0 }
          val mbVal = if (unlimitedQuota) null else quotaMbText.toLongOrNull()?.takeIf { it > 0L }
          onApplyLimits(minVal, mbVal)
        },
        modifier = Modifier.testTag("save_policy_limits_button"),
      ) {
        Text(stringResource(R.string.action_save_limits))
      }
    },
    dismissButton = {
      OutlinedButton(
        onClick = onDismiss,
        modifier = Modifier.testTag("cancel_policy_limits_button"),
      ) {
        Text(stringResource(R.string.action_cancel))
      }
    },
  )
}
