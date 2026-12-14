package com.example.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.model.TestClient

/**
 * Dedicated additive credit top-up dialog (`+ Credits`). Never overwrites baseline Policy limits.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun QuickCreditsDialog(
  client: TestClient,
  onGrantCredits: (addMinutes: Int?, addDataMb: Long?) -> Unit,
  onDismiss: () -> Unit,
) {
  var addMinutesText by remember(client.associationMac) { mutableStateOf("") }
  var addDataMbText by remember(client.associationMac) { mutableStateOf("") }
  val pol = client.policyRecord

  AlertDialog(
    onDismissRequest = onDismiss,
    title = { Text("Add Client Credits", style = MaterialTheme.typography.titleMedium) },
    text = {
      Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        Text(
          text = "${client.label} (${client.associationMac})",
          style = MaterialTheme.typography.labelLarge,
          color = MaterialTheme.colorScheme.primary,
        )
        Text(
          text =
            "Credits stack additively on top of base policy limits " +
              "(current bonus: +${pol?.bonusCreditMb ?: 0} MB, +${pol?.bonusCreditMinutes ?: 0} min) and resume sharing if paused.",
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        FlowRow(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.spacedBy(8.dp),
          verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          OutlinedButton(
            onClick = { onGrantCredits(15, null) },
            modifier = Modifier.testTag("quick_credit_15m"),
          ) { Text("+15 min") }
          OutlinedButton(
            onClick = { onGrantCredits(60, null) },
            modifier = Modifier.testTag("quick_credit_60m"),
          ) { Text("+60 min") }
          OutlinedButton(
            onClick = { onGrantCredits(null, 250L) },
            modifier = Modifier.testTag("quick_credit_250mb"),
          ) { Text("+250 MB") }
          OutlinedButton(
            onClick = { onGrantCredits(null, 500L) },
            modifier = Modifier.testTag("quick_credit_500mb"),
          ) { Text("+500 MB") }
        }

        OutlinedTextField(
          value = addDataMbText,
          onValueChange = { addDataMbText = it.filter { ch -> ch.isDigit() }.take(6) },
          label = { Text("Custom + Data Credit (MB)") },
          keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
          singleLine = true,
          modifier = Modifier.fillMaxWidth().testTag("quick_credit_mb_input"),
        )
        OutlinedTextField(
          value = addMinutesText,
          onValueChange = { addMinutesText = it.filter { ch -> ch.isDigit() }.take(5) },
          label = { Text("Custom + Time Credit (minutes)") },
          keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
          singleLine = true,
          modifier = Modifier.fillMaxWidth().testTag("quick_credit_min_input"),
        )
      }
    },
    confirmButton = {
      val parsedMb = addDataMbText.toLongOrNull()?.takeIf { it > 0L }
      val parsedMin = addMinutesText.toIntOrNull()?.takeIf { it > 0 }
      Button(
        onClick = { onGrantCredits(parsedMin, parsedMb) },
        enabled = parsedMb != null || parsedMin != null,
        modifier = Modifier.testTag("quick_credit_apply_button"),
      ) {
        Text("Grant Credits")
      }
    },
    dismissButton = {
      OutlinedButton(onClick = onDismiss) {
        Text(stringResource(R.string.action_cancel))
      }
    },
  )
}
