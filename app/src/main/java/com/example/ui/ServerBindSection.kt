package com.example.ui

import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lan
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.model.ListenerBindOutcome
import com.example.model.RestBindMode
import com.example.model.RestServerUiState
import com.example.server.CorsOriginValidator
import com.example.server.LocalNetworkResolver
import com.example.server.ParsedCorsOrigins

@Composable
fun ListenerOutcomesCardSection(outcomes: List<ListenerBindOutcome>) {
  if (outcomes.isEmpty()) return
  Surface(
    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
    shape = RoundedCornerShape(8.dp),
    modifier = Modifier.fillMaxWidth().testTag("server_listener_outcomes"),
  ) {
    Column(
      modifier = Modifier.fillMaxWidth().padding(10.dp),
      verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
      Text(
        text = "Per-Listener Bind Outcomes",
        style = MaterialTheme.typography.labelSmall,
        fontWeight = FontWeight.SemiBold,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
      )
      outcomes.forEach { outcome ->
        Column(
          modifier = Modifier.fillMaxWidth().testTag("listener_outcome_${outcome.ipv4Address}"),
          verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
          ) {
            Text(
              text = "${outcome.interfaceName} · ${outcome.ipv4Address}:${outcome.port}",
              style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
              fontWeight = FontWeight.Medium,
              modifier = Modifier.weight(1f),
            )
            StatusPill(
              text = if (outcome.bound) "BOUND" else "FAILED",
              containerColor =
                if (outcome.bound) MaterialTheme.colorScheme.secondaryContainer
                else MaterialTheme.colorScheme.errorContainer,
              contentColor =
                if (outcome.bound) MaterialTheme.colorScheme.onSecondaryContainer
                else MaterialTheme.colorScheme.onErrorContainer,
            )
          }
          outcome.error?.takeIf { it.isNotBlank() }?.let { err ->
            Text(
              text = err,
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.error,
            )
          }
        }
      }
    }
  }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ServerBindConfigCard(
  context: Context,
  server: RestServerUiState,
  isRunning: Boolean,
  portText: String,
  onPortTextChange: (String) -> Unit,
  portValid: Boolean,
  parsedPort: Int?,
  selectedMode: RestBindMode,
  onSelectedModeChange: (RestBindMode) -> Unit,
  selectedIface: String?,
  onSelectedIfaceChange: (String?) -> Unit,
  selectedAddresses: List<String>,
  onSelectedAddressesChange: (List<String>) -> Unit,
  customIpText: String,
  onCustomIpTextChange: (String) -> Unit,
  trimmedCustomIp: String,
  customIpFormatError: String?,
  customIpValid: Boolean,
  corsOriginsText: String,
  onCorsOriginsTextChange: (String) -> Unit,
  parsedCors: ParsedCorsOrigins,
  corsValid: Boolean,
  onSaveServerConfig: (
    port: Int,
    bindMode: RestBindMode,
    selectedInterfaceName: String?,
    allowedCorsOrigins: List<String>?,
    customBindIp: String?,
    selectedInterfaceAddresses: List<String>?,
  ) -> Unit,
) {
  val selectedAddrsError =
    if (selectedMode == RestBindMode.SELECTED_INTERFACES && selectedAddresses.isEmpty()) {
      "Select at least one eligible IPv4 interface for multi-bind."
    } else {
      null
    }
  val selectedAddrsValid = selectedAddrsError == null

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
        Icon(Icons.Filled.Lan, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
        Text("Bind Interface & Port", style = MaterialTheme.typography.titleMedium)
      }

      OutlinedTextField(
        value = portText,
        onValueChange = { onPortTextChange(it.filter { ch -> ch.isDigit() }.take(5)) },
        label = { Text("TCP Port (1024 - 65535)") },
        isError = !portValid,
        supportingText = {
          if (!portValid) Text("Enter a valid unprivileged port between 1024 and 65535")
        },
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        singleLine = true,
        modifier = Modifier.fillMaxWidth().testTag("server_port_input"),
      )

      Text(
        text = "Bind Mode",
        style = MaterialTheme.typography.labelMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
      )
      FlowRow(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
      ) {
        RestBindMode.entries.forEach { mode ->
          FilterChip(
            selected = selectedMode == mode,
            onClick = { onSelectedModeChange(mode) },
            label = { Text(mode.label, maxLines = 1, overflow = TextOverflow.Ellipsis) },
            modifier = Modifier.testTag("bind_mode_${mode.name}"),
          )
        }
      }

      if (selectedMode == RestBindMode.SELECTED_INTERFACES) {
        Surface(
          color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f),
          shape = RoundedCornerShape(8.dp),
          modifier = Modifier.fillMaxWidth().testTag("selected_interfaces_help"),
        ) {
          Text(
            text =
              if (selectedAddrsError != null) {
                selectedAddrsError
              } else {
                "Multi-Bind active: ${selectedAddresses.size} eligible IPv4 address(es) selected (${selectedAddresses.joinToString(", ")}). Excluded WAN/cellular interfaces cannot be selected."
              },
            style = MaterialTheme.typography.labelSmall,
            color =
              if (selectedAddrsError != null) MaterialTheme.colorScheme.error
              else MaterialTheme.colorScheme.onPrimaryContainer,
            modifier = Modifier.padding(10.dp),
          )
        }
      }

      if (selectedMode == RestBindMode.CUSTOM_ADDRESS) {
        OutlinedTextField(
          value = customIpText,
          onValueChange = onCustomIpTextChange,
          label = { Text("Custom Local IPv4 Address") },
          placeholder = { Text("e.g. 192.168.131.16 or 100.x.y.z") },
          isError = customIpFormatError != null,
          supportingText = {
            if (customIpFormatError != null) {
              Text(customIpFormatError)
            } else {
              Text("Bind strictly to a single local IPv4 address (RFC1918 LAN, 127.0.0.1, or Tailscale 100.64.0.0/10).")
            }
          },
          singleLine = true,
          modifier = Modifier.fillMaxWidth().testTag("custom_bind_ip_input"),
        )
      }

      if (server.availableInterfaces.isNotEmpty()) {
        Text(
          text =
            if (selectedMode == RestBindMode.SELECTED_INTERFACES) {
              "Check Eligible Interfaces to Multi-Bind (cellular/WAN excluded):"
            } else {
              "Detected Interfaces (cellular excluded from Hotspot/Multi-Bind/Custom):"
            },
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        server.availableInterfaces.forEach { iface ->
          val isMultiMode = selectedMode == RestBindMode.SELECTED_INTERFACES
          val isCheckedInMulti = iface.ipv4Address in selectedAddresses
          val isChosen =
            if (isMultiMode) {
              isCheckedInMulti
            } else {
              selectedMode == RestBindMode.CUSTOM_ADDRESS &&
                (trimmedCustomIp == iface.ipv4Address ||
                  (trimmedCustomIp.isEmpty() && selectedIface == iface.name))
            }

          fun toggleInterfaceSelection() {
            if (!iface.isEligible) return
            if (isMultiMode) {
              val next =
                if (iface.ipv4Address in selectedAddresses) {
                  selectedAddresses - iface.ipv4Address
                } else {
                  (selectedAddresses + iface.ipv4Address).distinct()
                }
              onSelectedAddressesChange(next)
            } else {
              onSelectedModeChange(RestBindMode.CUSTOM_ADDRESS)
              onSelectedIfaceChange(iface.name)
              onCustomIpTextChange(iface.ipv4Address)
            }
          }

          Surface(
            color =
              if (isChosen) {
                MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f)
              } else {
                MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f)
              },
            shape = RoundedCornerShape(8.dp),
            border =
              if (iface.name == server.hotspotInterfaceName) {
                BorderStroke(1.dp, MaterialTheme.colorScheme.secondary.copy(alpha = 0.6f))
              } else null,
            modifier =
              Modifier.fillMaxWidth()
                .testTag("iface_row_${iface.name}")
                .clickable(enabled = iface.isEligible) { toggleInterfaceSelection() },
          ) {
            Row(
              modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              if (isMultiMode) {
                Checkbox(
                  checked = isCheckedInMulti,
                  onCheckedChange = { if (iface.isEligible) toggleInterfaceSelection() },
                  enabled = iface.isEligible,
                  modifier = Modifier.testTag("iface_checkbox_${iface.name}"),
                )
              }
              Column(modifier = Modifier.weight(1f)) {
                Text(
                  text = "${iface.name} · ${iface.ipv4Address}",
                  style = MaterialTheme.typography.labelMedium.copy(fontFamily = FontFamily.Monospace),
                  fontWeight = FontWeight.SemiBold,
                )
                Text(
                  text = "${iface.category} · ${iface.note}",
                  style = MaterialTheme.typography.labelSmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
              StatusPill(
                text = if (iface.isEligible) "Eligible" else "Excluded",
                containerColor =
                  if (iface.isEligible) MaterialTheme.colorScheme.secondaryContainer
                  else MaterialTheme.colorScheme.errorContainer,
                contentColor =
                  if (iface.isEligible) MaterialTheme.colorScheme.onSecondaryContainer
                  else MaterialTheme.colorScheme.onErrorContainer,
              )
            }
          }
        }
      }

      OutlinedTextField(
        value = corsOriginsText,
        onValueChange = onCorsOriginsTextChange,
        label = { Text("Allowed External CORS Origins (optional, blank = disabled)") },
        placeholder = { Text("http://192.168.1.50:3000") },
        isError = !corsValid,
        supportingText = {
          if (!corsValid) {
            Text("Invalid origin(s): ${parsedCors.rejectedEntries.joinToString(", ")}. Wildcards (*) are rejected.")
          } else {
            Text("Leave blank for same-origin only (recommended). Wildcards (*) are never permitted.")
          }
        },
        minLines = 1,
        maxLines = 3,
        modifier = Modifier.fillMaxWidth().testTag("cors_origins_input"),
      )

      OutlinedButton(
        onClick = {
          if (portValid && parsedPort != null && corsValid && customIpValid && selectedAddrsValid) {
            val saveCustomIp =
              if (selectedMode == RestBindMode.CUSTOM_ADDRESS) {
                trimmedCustomIp.takeIf { it.isNotEmpty() }
              } else {
                server.customBindIp
              }
            val saveSelectedAddrs =
              if (selectedMode == RestBindMode.SELECTED_INTERFACES) {
                selectedAddresses.filter { LocalNetworkResolver.isAllowedCustomBindIpv4(it) }.distinct()
              } else {
                server.selectedInterfaceAddresses
              }
            onSaveServerConfig(
              parsedPort,
              selectedMode,
              selectedIface,
              parsedCors.validOrigins,
              saveCustomIp,
              saveSelectedAddrs,
            )
            Toast.makeText(
              context,
              if (isRunning) "Saved config (tap Restart above to apply port/bind changes)"
              else "Server configuration saved",
              Toast.LENGTH_SHORT,
            ).show()
          }
        },
        enabled = portValid && corsValid && customIpValid && selectedAddrsValid,
        modifier = Modifier.fillMaxWidth().testTag("save_server_config_button"),
      ) {
        Text("Save Server Configuration")
      }
    }
  }
}
