package com.example.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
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
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.model.PendingConfirmation
import com.example.model.TestClient

@Composable
fun PolicyConfirmationDialog(
  confirmation: PendingConfirmation,
  configHash: String,
  onConfirm: () -> Unit,
  onDismiss: () -> Unit,
) {
  val (title, body, confirmLabel, isDestructive) =
    when (confirmation) {
      is PendingConfirmation.PauseClient ->
        Quad(
          stringResource(R.string.confirm_pause_title),
          "Invoke Samsung native Pause Sharing for ${confirmation.client.associationMac} (${confirmation.client.label}) via Shizuku.\n\nExpected behavior: keep client Wi-Fi associated while suspending its internet access without disconnecting other clients.",
          stringResource(R.string.action_confirm_pause),
          false,
        )
      is PendingConfirmation.ResumeClient ->
        Quad(
          stringResource(R.string.confirm_resume_title),
          "Invoke Samsung native Resume Sharing for ${confirmation.client.associationMac} (${confirmation.client.label}) via Shizuku without forcing Wi-Fi reconnection.",
          stringResource(R.string.action_confirm_resume),
          false,
        )
      is PendingConfirmation.TestNativeClientLimit ->
        Quad(
          stringResource(R.string.confirm_native_limit_title),
          "Invoke Scope B Samsung native per-client limit setter (${confirmation.limitType}) with raw value=${confirmation.rawValue} for ${confirmation.client.associationMac}.\n\nBefore and after getWifiApClientDetails() fields will be captured to determine exact units and behavior.",
          stringResource(R.string.action_proceed),
          false,
        )
      is PendingConfirmation.TestGlobalQuota ->
        Quad(
          stringResource(R.string.confirm_global_quota_title),
          "Invoke Scope C SemWifiManager.setWifiApDailyDataLimit(${confirmation.rawLimitValue}).\n\nApplies to the ENTIRE hotspot (independent of per-client Pause Sharing). Original quota is backed up for one-tap restoration.",
          stringResource(R.string.action_proceed),
          false,
        )
      is PendingConfirmation.RestoreGlobalQuota ->
        Quad(
          stringResource(R.string.confirm_restore_global_quota_title),
          "Restore Scope C global daily hotspot limit to its backed-up raw value (${confirmation.originalRawValue}).",
          stringResource(R.string.action_restore_confirm),
          false,
        )
      PendingConfirmation.RestoreOriginalConfig ->
        Quad(
          stringResource(R.string.confirm_restore_title),
          "Restore the backed-up original SoftAP configuration (hash=$configHash: SSID, passphrase, bands, client-control flag, and original lists).",
          stringResource(R.string.action_restore_confirm),
          false,
        )
    }

  AlertDialog(
    onDismissRequest = onDismiss,
    title = { Text(title, style = MaterialTheme.typography.titleMedium) },
    text = { Text(body, style = MaterialTheme.typography.bodyMedium) },
    confirmButton = {
      Button(
        onClick = onConfirm,
        modifier = Modifier.testTag("confirm_policy_dialog_button"),
        colors =
          if (isDestructive) {
            ButtonDefaults.buttonColors(
              containerColor = MaterialTheme.colorScheme.error,
              contentColor = MaterialTheme.colorScheme.onError,
            )
          } else {
            ButtonDefaults.buttonColors()
          },
      ) {
        Text(confirmLabel)
      }
    },
    dismissButton = {
      OutlinedButton(
        onClick = onDismiss,
        modifier = Modifier.testTag("cancel_policy_dialog_button"),
      ) {
        Text(stringResource(R.string.action_cancel))
      }
    },
  )
}

@Composable
fun EditClientLabelDialog(
  client: TestClient,
  onSave: (String) -> Unit,
  onDismiss: () -> Unit,
) {
  var text by remember(client.associationMac) { mutableStateOf(client.customName ?: client.label) }
  AlertDialog(
    onDismissRequest = onDismiss,
    title = { Text(stringResource(R.string.edit_label_title)) },
    text = {
      Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
          text = "MAC: ${client.associationMac}",
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.primary,
        )
        client.detectedName?.takeIf { it.isNotBlank() }?.let { detected ->
          Text(
            text = "Original detected name: $detected",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )
        }
        Text(
          text = "Local app & dashboard alias stored by MAC address (independent of Samsung Settings). Leave blank to revert to detected name.",
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(4.dp))
        OutlinedTextField(
          value = text,
          onValueChange = { text = it.take(64) },
          label = { Text(stringResource(R.string.label_friendly_name)) },
          singleLine = true,
          modifier = Modifier.fillMaxWidth().testTag("client_label_input"),
        )
      }
    },
    confirmButton = {
      Button(
        onClick = { onSave(text) },
        modifier = Modifier.testTag("save_client_label_button"),
      ) {
        Text(stringResource(R.string.action_save))
      }
    },
    dismissButton = {
      OutlinedButton(onClick = onDismiss) {
        Text(stringResource(R.string.action_cancel))
      }
    },
  )
}

private data class Quad(
  val title: String,
  val body: String,
  val confirmLabel: String,
  val isDestructive: Boolean,
)
