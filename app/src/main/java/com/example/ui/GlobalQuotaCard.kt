package com.example.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.DataUsage
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.model.GlobalQuotaState

/**
 * Scope C: Entire-hotspot global daily data quota probe card.
 * Completely independent from Scope A Pause Sharing and Scope B per-client controls.
 */
@Composable
fun GlobalQuotaCard(
  globalQuota: GlobalQuotaState,
  shizukuBound: Boolean,
  onRefreshGlobalQuota: () -> Unit,
  onTestGlobalQuota: (Long) -> Unit,
  onRestoreGlobalQuota: () -> Unit,
) {
  var limitInput by remember { mutableStateOf("") }

  Card(
    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
    modifier = Modifier.fillMaxWidth().testTag("global_quota_card"),
  ) {
    Column(
      modifier = Modifier.fillMaxWidth().padding(16.dp),
      verticalArrangement = Arrangement.spacedBy(8.dp),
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
            imageVector = Icons.Filled.DataUsage,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
          )
          Text(
            text = stringResource(R.string.section_global_quota),
            style = MaterialTheme.typography.titleMedium,
          )
        }
        Surface(
          color = MaterialTheme.colorScheme.surfaceVariant,
          shape = RoundedCornerShape(999.dp),
        ) {
          Text(
            text = "Scope C (Global)",
            style = MaterialTheme.typography.labelMedium,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
          )
        }
      }

      Text(
        text = "Applies to the ENTIRE hotspot (independent of per-client Pause Sharing). Probe reads raw values from SemWifiManager and backs up original quota before testing.",
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
      )

      Text(
        text = "Daily Data Limit Raw: ${globalQuota.dailyDataLimitRaw ?: "Unread"} · Today's Total Usage Raw: ${globalQuota.todaysTotalUsageRaw ?: "Unread"}",
        style = MaterialTheme.typography.bodySmall,
        fontWeight = FontWeight.Medium,
        modifier = Modifier.testTag("global_quota_values_text"),
      )
      Text(
        text = "Setter: ${globalQuota.setMethodSignature} · Original Backup Raw: ${globalQuota.originalBackupLimitRaw ?: "Not backed up"}",
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.primary,
      )

      globalQuota.lastProbeDetail?.let { detail ->
        Surface(
          color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
          shape = RoundedCornerShape(8.dp),
        ) {
          Text(
            text = detail,
            style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.fillMaxWidth().padding(8.dp).testTag("global_quota_probe_detail"),
          )
        }
      }

      globalQuota.error?.let { err ->
        Text(
          text = "Error: $err",
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.error,
        )
      }

      OutlinedTextField(
        value = limitInput,
        onValueChange = { limitInput = it.filter { ch -> ch.isDigit() }.take(14) },
        label = { Text(stringResource(R.string.label_global_quota_raw)) },
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        singleLine = true,
        modifier = Modifier.fillMaxWidth().testTag("global_quota_input"),
      )

      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
      ) {
        OutlinedButton(
          onClick = onRefreshGlobalQuota,
          enabled = shizukuBound,
          modifier = Modifier.weight(1f).testTag("refresh_global_quota_button"),
        ) {
          Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
          Spacer(Modifier.width(4.dp))
          Text("Read")
        }
        Button(
          onClick = {
            val v = limitInput.toLongOrNull() ?: return@Button
            onTestGlobalQuota(v)
          },
          enabled = shizukuBound && globalQuota.setMethodPresent && limitInput.toLongOrNull() != null,
          modifier = Modifier.weight(1f).testTag("test_global_quota_button"),
        ) {
          Text(stringResource(R.string.action_test_global_quota))
        }
      }

      OutlinedButton(
        onClick = onRestoreGlobalQuota,
        enabled = shizukuBound && globalQuota.originalBackupLimitRaw != null && globalQuota.setMethodPresent,
        modifier = Modifier.fillMaxWidth().testTag("restore_global_quota_button"),
      ) {
        Icon(Icons.Filled.Restore, contentDescription = null, modifier = Modifier.size(16.dp))
        Spacer(Modifier.width(6.dp))
        Text(stringResource(R.string.action_restore_global_quota))
      }
    }
  }
}
