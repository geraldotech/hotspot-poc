package com.example.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Api
import androidx.compose.material.icons.filled.BatteryChargingFull
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.device.HostDeviceDiagnostics
import com.example.model.AppAboutInfoProvider
import com.example.model.HotspotUiState
import com.example.model.RestBindMode
import com.example.model.RestServerStatus
import com.example.model.RestServerUiState
import com.example.model.ShizukuDiagnostics
import com.example.model.ShizukuStatus
import com.example.security.MasterPasswordManager
import com.example.server.CorsOriginValidator
import com.example.server.LocalNetworkResolver
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ServerTabContent(
  server: RestServerUiState,
  onStartServer: () -> Unit,
  onStopServer: () -> Unit,
  onRestartServer: () -> Unit,
  onSaveServerConfig: (
    port: Int,
    bindMode: RestBindMode,
    selectedInterfaceName: String?,
    allowedCorsOrigins: List<String>?,
    customBindIp: String?,
    selectedInterfaceAddresses: List<String>?,
  ) -> Unit,
  onRotateToken: () -> Unit,
  onRevokeToken: () -> Unit,
  onFetchActiveTokenForCopy: suspend () -> String?,
  onApprovePairing: (String) -> Unit = {},
  onDenyPairing: (String) -> Unit = {},
  onRevokeSession: (String) -> Unit = {},
  onRevokeAllSessions: () -> Unit = {},
  onSetMasterPassword: (String) -> Result<Unit> = { Result.success(Unit) },
  onClearMasterPassword: () -> Unit = {},
  state: HotspotUiState? = null,
  onRefreshHostDevice: () -> Unit = {},
  onRequestShizukuPermission: () -> Unit = {},
  onOpenAdvancedDiagnostics: () -> Unit = {},
  onCopyReport: () -> String = { "" },
) {
  val context = LocalContext.current
  val scope = rememberCoroutineScope()

  var masterPasswordInput by remember { mutableStateOf("") }
  var masterPasswordError by remember { mutableStateOf<String?>(null) }

  var portText by remember(server.port) { mutableStateOf(server.port.toString()) }
  var selectedMode by remember(server.bindMode) { mutableStateOf(server.bindMode) }
  var selectedIface by remember(server.selectedInterfaceName) {
    mutableStateOf(server.selectedInterfaceName)
  }
  var selectedAddresses by remember(server.selectedInterfaceAddresses) {
    mutableStateOf(server.selectedInterfaceAddresses)
  }
  var customIpText by remember(server.customBindIp) {
    mutableStateOf(server.customBindIp.orEmpty())
  }
  var corsOriginsText by remember(server.allowedCorsOrigins) {
    mutableStateOf(server.allowedCorsOrigins.joinToString("\n"))
  }

  val parsedPort = portText.toIntOrNull()
  val portValid = parsedPort != null && parsedPort in 1024..65535
  val trimmedCustomIp = customIpText.trim()
  val customIpFormatError: String? =
    when {
      selectedMode != RestBindMode.CUSTOM_ADDRESS -> null
      trimmedCustomIp.isEmpty() && selectedIface.isNullOrBlank() ->
        "Enter a local IPv4 address (127.0.0.1, RFC1918 LAN, or Tailscale 100.64.0.0/10) or tap an eligible interface below."
      trimmedCustomIp.isNotEmpty() && !LocalNetworkResolver.isValidIpv4Literal(trimmedCustomIp) ->
        "Invalid dotted IPv4 address format."
      trimmedCustomIp == "0.0.0.0" ->
        "Select 'All IPv4 Interfaces (0.0.0.0)' instead of entering 0.0.0.0 here."
      trimmedCustomIp.isNotEmpty() && !LocalNetworkResolver.isAllowedCustomBindIpv4(trimmedCustomIp) ->
        "Only 127.0.0.1, RFC1918 LAN, or Tailscale 100.64.0.0/10 IPv4 addresses are allowed."
      else -> null
    }
  val customIpValid = customIpFormatError == null
  val parsedCors = remember(corsOriginsText) { CorsOriginValidator.parseAndValidateList(corsOriginsText) }
  val corsValid = parsedCors.rejectedEntries.isEmpty()
  val isRunning = server.status == RestServerStatus.RUNNING
  val isTransitioning =
    server.status == RestServerStatus.STARTING || server.status == RestServerStatus.STOPPING
  val showAllIpv4Warning =
    selectedMode == RestBindMode.ALL_IPV4_INTERFACES ||
      server.bindMode == RestBindMode.ALL_IPV4_INTERFACES ||
      server.boundMode == RestBindMode.ALL_IPV4_INTERFACES

  LazyColumn(
    modifier = Modifier.fillMaxSize().testTag("server_tab_list"),
    contentPadding = PaddingValues(16.dp),
    verticalArrangement = Arrangement.spacedBy(14.dp),
  ) {
    // 1. Server Status & Controls Card
    item {
      val (statusBg, statusFg) =
        when (server.status) {
          RestServerStatus.RUNNING ->
            MaterialTheme.colorScheme.secondaryContainer to
              MaterialTheme.colorScheme.onSecondaryContainer
          RestServerStatus.STARTING,
          RestServerStatus.STOPPING ->
            MaterialTheme.colorScheme.tertiaryContainer to
              MaterialTheme.colorScheme.onTertiaryContainer
          RestServerStatus.ERROR ->
            MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.onErrorContainer
          RestServerStatus.STOPPED ->
            MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.colorScheme.onSurfaceVariant
        }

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
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
          ) {
            Row(
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              Icon(Icons.Filled.Api, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
              Text(text = "Embedded REST API v1", style = MaterialTheme.typography.titleMedium)
            }
            StatusPill(
              text = server.status.label,
              containerColor = statusBg,
              contentColor = statusFg,
              modifier = Modifier.testTag("server_status_badge"),
            )
          }

          FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            StatusPill(
              text =
                if (server.foregroundServiceActive) "Foreground Service: Active"
                else "Foreground Service: Idle",
              containerColor =
                if (server.foregroundServiceActive) MaterialTheme.colorScheme.primaryContainer
                else MaterialTheme.colorScheme.surfaceVariant,
              contentColor =
                if (server.foregroundServiceActive) MaterialTheme.colorScheme.onPrimaryContainer
                else MaterialTheme.colorScheme.onSurfaceVariant,
              modifier = Modifier.testTag("fgs_status_pill"),
            )
            StatusPill(
              text =
                if (server.allowedCorsOrigins.isEmpty()) "CORS: Disabled"
                else "CORS: ${server.allowedCorsOrigins.size} Origin(s)",
              containerColor =
                if (server.allowedCorsOrigins.isEmpty()) MaterialTheme.colorScheme.secondaryContainer
                else MaterialTheme.colorScheme.tertiaryContainer,
              contentColor =
                if (server.allowedCorsOrigins.isEmpty()) MaterialTheme.colorScheme.onSecondaryContainer
                else MaterialTheme.colorScheme.onTertiaryContainer,
              modifier = Modifier.testTag("cors_status_pill"),
            )
            StatusPill(
              text = if (server.ipv6Disabled) "IPv4-only · IPv6 off" else "Dual-stack",
              containerColor = MaterialTheme.colorScheme.surfaceVariant,
              contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
              modifier = Modifier.testTag("ipv4_only_pill"),
            )
            StatusPill(
              text = "Rate Limit: 60 req/min",
              containerColor = MaterialTheme.colorScheme.surfaceVariant,
              contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            val sessionInMemoryOnly =
              server.sessionPersistenceMode.contains("In-Memory", ignoreCase = true)
            StatusPill(
              text = "Sessions: ${server.sessionPersistenceMode}",
              containerColor =
                if (sessionInMemoryOnly) MaterialTheme.colorScheme.tertiaryContainer
                else MaterialTheme.colorScheme.secondaryContainer,
              contentColor =
                if (sessionInMemoryOnly) MaterialTheme.colorScheme.onTertiaryContainer
                else MaterialTheme.colorScheme.onSecondaryContainer,
              modifier = Modifier.testTag("session_persistence_mode_pill"),
            )
          }

          if (server.notificationPermissionMissing) {
            Surface(
              color = MaterialTheme.colorScheme.tertiaryContainer.copy(alpha = 0.7f),
              shape = RoundedCornerShape(8.dp),
            ) {
              Text(
                text =
                  "Notification permission is denied; foreground service notification may be hidden on Android 13+.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onTertiaryContainer,
                modifier = Modifier.fillMaxWidth().padding(8.dp),
              )
            }
          }

          KeyValueRow(
            "Bound Listener(s)",
            if (isRunning && server.boundIp != null) {
              "${server.boundIp}:${server.boundPort ?: server.port} (${server.boundInterface ?: server.boundMode?.name ?: server.bindMode.name})"
            } else {
              "Not bound (configured: ${server.bindMode.label} · port ${server.port})"
            },
            modifier = Modifier.testTag("server_effective_bind"),
          )

          if (server.activeListeners.isNotEmpty()) {
            Surface(
              color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
              shape = RoundedCornerShape(8.dp),
              modifier = Modifier.fillMaxWidth().testTag("server_active_listeners"),
            ) {
              Column(
                modifier = Modifier.fillMaxWidth().padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp),
              ) {
                Text(
                  text = "Bound Socket Listeners",
                  style = MaterialTheme.typography.labelSmall,
                  fontWeight = FontWeight.SemiBold,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                server.activeListeners.forEach { listener ->
                  Text(
                    text = listener,
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                    color = MaterialTheme.colorScheme.onSurface,
                  )
                }
              }
            }
          }

          ListenerOutcomesCardSection(server.listenerOutcomes)

          if (server.restartRequired) {
            Surface(
              color = MaterialTheme.colorScheme.tertiaryContainer.copy(alpha = 0.85f),
              shape = RoundedCornerShape(10.dp),
              border = BorderStroke(1.dp, MaterialTheme.colorScheme.tertiary),
              modifier = Modifier.fillMaxWidth().testTag("server_restart_required_banner"),
            ) {
              Row(
                modifier = Modifier.fillMaxWidth().padding(10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
              ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                  Text(
                    text = "Restart Required",
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onTertiaryContainer,
                  )
                  Text(
                    text = "Saved binding (${server.bindMode.label} :${server.port}) differs from active listener (${server.boundIp}:${server.boundPort}).",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onTertiaryContainer,
                  )
                }
                Spacer(Modifier.width(8.dp))
                Button(
                  onClick = onRestartServer,
                  enabled = portValid && !isTransitioning,
                  modifier = Modifier.testTag("restart_required_action_button"),
                ) {
                  Text("Restart")
                }
              }
            }
          }

          if (showAllIpv4Warning) {
            Surface(
              color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.72f),
              shape = RoundedCornerShape(10.dp),
              border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.65f)),
              modifier = Modifier.fillMaxWidth().testTag("all_ipv4_warning_banner"),
            ) {
              Row(
                modifier = Modifier.fillMaxWidth().padding(10.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.Top,
              ) {
                Icon(
                  Icons.Filled.Warning,
                  contentDescription = null,
                  tint = MaterialTheme.colorScheme.error,
                  modifier = Modifier.size(18.dp),
                )
                Text(
                  text =
                    "Exposure Warning: All IPv4 Interfaces (0.0.0.0) listens on all IPv4 interfaces including cellular if carrier routing reaches the device. IPv6 remains disabled. Require browser pairing and Bearer auth.",
                  style = MaterialTheme.typography.labelSmall,
                  color = MaterialTheme.colorScheme.onErrorContainer,
                )
              }
            }
          }

          server.reachableUrl?.let { url ->
            val dashUrl = server.dashboardUrl ?: "$url/"
            Surface(
              color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f),
              shape = RoundedCornerShape(10.dp),
              border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.4f)),
              modifier = Modifier.fillMaxWidth().testTag("server_url_card"),
            ) {
              Column(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
              ) {
                Row(
                  modifier = Modifier.fillMaxWidth(),
                  verticalAlignment = Alignment.CenterVertically,
                  horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                  Column(modifier = Modifier.weight(1f)) {
                    Text(
                      text = "Confirmed Reachable URL (${server.boundInterface ?: server.bindMode.name})",
                      style = MaterialTheme.typography.labelSmall,
                      color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                      text = dashUrl,
                      style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                      fontWeight = FontWeight.SemiBold,
                      color = MaterialTheme.colorScheme.primary,
                      modifier = Modifier.testTag("server_dashboard_url"),
                    )
                  }
                  OutlinedButton(
                    onClick = {
                      copyToClipboard(context, "Hotspot Dashboard URL", dashUrl)
                      Toast.makeText(context, "Copied $dashUrl", Toast.LENGTH_SHORT).show()
                    },
                    modifier = Modifier.testTag("copy_server_url_button"),
                  ) {
                    Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Copy URL")
                  }
                }
                server.hotspotAccessUrl?.let { hUrl ->
                  AccessUrlRow("Hotspot", hUrl, context, Modifier.testTag("access_url_hotspot"))
                }
                server.tailscaleAccessUrl?.let { tUrl ->
                  AccessUrlRow("Tailscale", tUrl, context, Modifier.testTag("access_url_tailscale"))
                }
                server.localhostAccessUrl?.let { lUrl ->
                  AccessUrlRow("Localhost", lUrl, context, Modifier.testTag("access_url_localhost"))
                }
                Text(
                  text = "REST API Base: $url/api/v1",
                  style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
            }
          } ?: run {
            KeyValueRow(
              "Detected Hotspot Interface",
              if (server.hotspotInterfaceIp != null) {
                "${server.hotspotInterfaceName ?: "swlan0"} -> ${server.hotspotInterfaceIp}"
              } else {
                "Not active (turn on Hotspot, All IPv4, or Localhost mode)"
              },
            )
          }

          Text(
            text = "Tailscale / VPN: ${server.tailscaleStatusNote}",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.testTag("tailscale_status_note"),
          )

          server.lastError?.let { err ->
            Surface(
              color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.7f),
              shape = RoundedCornerShape(8.dp),
              modifier = Modifier.fillMaxWidth().testTag("server_error_banner"),
            ) {
              Text(
                text = "Server error: $err",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onErrorContainer,
                modifier = Modifier.padding(10.dp),
              )
            }
          }

          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            Button(
              onClick = { if (isRunning) onStopServer() else onStartServer() },
              enabled = !isTransitioning && (isRunning || portValid),
              colors =
                if (isRunning) {
                  ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.error,
                    contentColor = MaterialTheme.colorScheme.onError,
                  )
                } else {
                  ButtonDefaults.buttonColors()
                },
              modifier = Modifier.weight(1f).testTag("server_toggle_button"),
            ) {
              Icon(
                imageVector = if (isRunning) Icons.Filled.Stop else Icons.Filled.PlayArrow,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
              )
              Spacer(Modifier.width(6.dp))
              Text(if (isRunning) "Stop Server" else "Start Server")
            }

            OutlinedButton(
              onClick = onRestartServer,
              enabled = isRunning && portValid && !isTransitioning,
              modifier = Modifier.weight(1f).testTag("server_restart_button"),
            ) {
              Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
              Spacer(Modifier.width(6.dp))
              Text("Restart")
            }
          }
        }
      }
    }

    // 2. Plaintext LAN HTTP Security Warning Banner
    item {
      Surface(
        color = MaterialTheme.colorScheme.tertiaryContainer.copy(alpha = 0.65f),
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.tertiary.copy(alpha = 0.45f)),
        modifier = Modifier.fillMaxWidth().testTag("lan_security_warning_banner"),
      ) {
        Row(
          modifier = Modifier.fillMaxWidth().padding(12.dp),
          horizontalArrangement = Arrangement.spacedBy(10.dp),
          verticalAlignment = Alignment.Top,
        ) {
          Icon(
            Icons.Filled.Warning,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.tertiary,
            modifier = Modifier.size(20.dp),
          )
          Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
              text = "Plaintext HTTP over Local Hotspot/LAN Only",
              style = MaterialTheme.typography.labelLarge,
              fontWeight = FontWeight.SemiBold,
              color = MaterialTheme.colorScheme.onTertiaryContainer,
            )
            Text(
              text =
                "The embedded Web UI requires explicit browser pairing here before accessing controls. Approved browsers use short-lived HttpOnly + SameSite=Strict cookies + X-CSRF-Token (no TLS transport encryption on HTTP).",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onTertiaryContainer,
            )
          }
        }
      }
    }

    // 2b. Browser Pairing Requests Card
    item {
      Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().testTag("browser_pairing_card"),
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
            ) {
              Icon(Icons.Filled.VerifiedUser, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
              Text("Browser Pairing Requests", style = MaterialTheme.typography.titleMedium)
            }
            StatusPill(
              text = "${server.pendingPairings.size} Pending",
              containerColor =
                if (server.pendingPairings.isNotEmpty()) MaterialTheme.colorScheme.primaryContainer
                else MaterialTheme.colorScheme.surfaceVariant,
              contentColor =
                if (server.pendingPairings.isNotEmpty()) MaterialTheme.colorScheme.onPrimaryContainer
                else MaterialTheme.colorScheme.onSurfaceVariant,
              modifier = Modifier.testTag("pending_pairings_pill"),
            )
          }

          Text(
            text = "Hotspot Wi-Fi clients cannot administer the hotspot unless explicitly paired & approved below.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )

          if (server.pendingPairings.isEmpty()) {
            Text(
              text = "No pending pairing requests.",
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          } else {
            server.pendingPairings.forEach { pending ->
              Surface(
                color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.5f),
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.6f)),
                modifier = Modifier.fillMaxWidth().testTag("pending_pairing_${pending.pairId}"),
              ) {
                Column(
                  modifier = Modifier.fillMaxWidth().padding(12.dp),
                  verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                  Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                  ) {
                    Column(modifier = Modifier.weight(1f)) {
                      Text(
                        text = pending.browserLabel,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                      )
                      Text(
                        text = "From ${pending.remoteIp} · ${pending.userAgentSummary}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                      )
                    }
                    Surface(
                      color = MaterialTheme.colorScheme.surface,
                      shape = RoundedCornerShape(8.dp),
                    ) {
                      Text(
                        text = pending.verificationCode,
                        style = MaterialTheme.typography.titleMedium.copy(fontFamily = FontFamily.Monospace),
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp).testTag("pairing_code_${pending.pairId}"),
                      )
                    }
                  }
                  Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                  ) {
                    Button(
                      onClick = { onApprovePairing(pending.pairId) },
                      modifier = Modifier.weight(1f).minimumInteractiveComponentSize().testTag("approve_pairing_${pending.pairId}"),
                    ) {
                      Text("Approve")
                    }
                    OutlinedButton(
                      onClick = { onDenyPairing(pending.pairId) },
                      modifier = Modifier.weight(1f).minimumInteractiveComponentSize().testTag("deny_pairing_${pending.pairId}"),
                    ) {
                      Text("Deny", color = MaterialTheme.colorScheme.error)
                    }
                  }
                }
              }
            }
          }
        }
      }
    }

    // 2b-alt. Option B: Administrator Master Password Card
    item {
      Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().testTag("master_password_card"),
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
            ) {
              Icon(Icons.Filled.Key, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
              Text("Option B: Master Password", style = MaterialTheme.typography.titleMedium)
            }
            StatusPill(
              text = if (server.masterPasswordConfigured) "Configured" else "Not Configured",
              containerColor =
                if (server.masterPasswordConfigured) MaterialTheme.colorScheme.secondaryContainer
                else MaterialTheme.colorScheme.surfaceVariant,
              contentColor =
                if (server.masterPasswordConfigured) MaterialTheme.colorScheme.onSecondaryContainer
                else MaterialTheme.colorScheme.onSurfaceVariant,
              modifier = Modifier.testTag("master_password_status_pill"),
            )
          }

          Text(
            text =
              "Optional administrator-defined password (salted PBKDF2-HMAC-SHA256) allowing remote browsers to sign in without in-app pairing. Brute-force attempts trigger temporary lockout.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )

          if (server.masterPasswordLockoutActive) {
            Surface(
              color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.7f),
              shape = RoundedCornerShape(8.dp),
            ) {
              Text(
                text = "Password login temporarily locked out due to failed attempts (~${server.masterPasswordRetryAfterSeconds}s remaining).",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onErrorContainer,
                modifier = Modifier.fillMaxWidth().padding(8.dp),
              )
            }
          }

          OutlinedTextField(
            value = masterPasswordInput,
            onValueChange = {
              masterPasswordInput = it.take(MasterPasswordManager.MAX_PASSWORD_LENGTH)
              masterPasswordError = null
            },
            label = {
              Text(
                if (server.masterPasswordConfigured) "New Administrator Password (min 8 chars)"
                else "Set Administrator Password (min 8 chars)",
              )
            },
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            isError = masterPasswordError != null,
            supportingText = {
              masterPasswordError?.let { Text(it) }
            },
            singleLine = true,
            modifier = Modifier.fillMaxWidth().testTag("master_password_input"),
          )

          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            Button(
              onClick = {
                val res = onSetMasterPassword(masterPasswordInput)
                if (res.isSuccess) {
                  masterPasswordInput = ""
                  masterPasswordError = null
                  Toast.makeText(context, "Master password updated", Toast.LENGTH_SHORT).show()
                } else {
                  masterPasswordError = res.exceptionOrNull()?.message ?: "Invalid password."
                }
              },
              enabled = masterPasswordInput.isNotEmpty(),
              modifier = Modifier.weight(1f).testTag("save_master_password_button"),
            ) {
              Text(if (server.masterPasswordConfigured) "Update Password" else "Set Password")
            }
            OutlinedButton(
              onClick = {
                masterPasswordInput = ""
                masterPasswordError = null
                onClearMasterPassword()
                Toast.makeText(context, "Master password cleared", Toast.LENGTH_SHORT).show()
              },
              enabled = server.masterPasswordConfigured,
              modifier = Modifier.weight(1f).testTag("clear_master_password_button"),
            ) {
              Text("Clear Password", color = MaterialTheme.colorScheme.error)
            }
          }
        }
      }
    }

    // 2c. Approved Browser Sessions Card
    item {
      Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().testTag("active_browser_sessions_card"),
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
            ) {
              Icon(Icons.Filled.Devices, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
              Text("Approved Web Browsers", style = MaterialTheme.typography.titleMedium)
            }
            StatusPill(
              text = "${server.activeBrowserSessions.size} Active",
              containerColor =
                if (server.activeBrowserSessions.isNotEmpty()) MaterialTheme.colorScheme.secondaryContainer
                else MaterialTheme.colorScheme.surfaceVariant,
              contentColor =
                if (server.activeBrowserSessions.isNotEmpty()) MaterialTheme.colorScheme.onSecondaryContainer
                else MaterialTheme.colorScheme.onSurfaceVariant,
              modifier = Modifier.testTag("active_sessions_pill"),
            )
          }

          if (server.activeBrowserSessions.isEmpty()) {
            Text(
              text = "No approved browser sessions active.",
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          } else {
            server.activeBrowserSessions.forEach { sess ->
              Surface(
                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth().testTag("active_session_${sess.sessionId}"),
              ) {
                Row(
                  modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                  horizontalArrangement = Arrangement.SpaceBetween,
                  verticalAlignment = Alignment.CenterVertically,
                ) {
                  Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                  ) {
                    Icon(Icons.Filled.Devices, contentDescription = null, modifier = Modifier.size(18.dp), tint = MaterialTheme.colorScheme.primary)
                    Column {
                      Text(
                        text = sess.browserLabel,
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold,
                      )
                      Text(
                        text = "${sess.remoteIp} · expires ${formatClock(sess.expiresAtMs)}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                      )
                    }
                  }
                  OutlinedButton(
                    onClick = { onRevokeSession(sess.sessionId) },
                    modifier = Modifier.minimumInteractiveComponentSize().testTag("revoke_session_${sess.sessionId}"),
                  ) {
                    Text("Revoke", color = MaterialTheme.colorScheme.error)
                  }
                }
              }
            }

            OutlinedButton(
              onClick = onRevokeAllSessions,
              modifier = Modifier.fillMaxWidth().minimumInteractiveComponentSize().testTag("revoke_all_sessions_button"),
            ) {
              Icon(Icons.Filled.Block, contentDescription = null, modifier = Modifier.size(16.dp))
              Spacer(Modifier.width(6.dp))
              Text("Revoke All Browser Sessions", color = MaterialTheme.colorScheme.error)
            }
          }
        }
      }
    }

    // 3. Port & Bind Interface Configuration Card
    item {
      ServerBindConfigCard(
        context = context,
        server = server,
        isRunning = isRunning,
        portText = portText,
        onPortTextChange = { portText = it },
        portValid = portValid,
        parsedPort = parsedPort,
        selectedMode = selectedMode,
        onSelectedModeChange = { selectedMode = it },
        selectedIface = selectedIface,
        onSelectedIfaceChange = { selectedIface = it },
        selectedAddresses = selectedAddresses,
        onSelectedAddressesChange = { selectedAddresses = it },
        customIpText = customIpText,
        onCustomIpTextChange = { customIpText = it },
        trimmedCustomIp = trimmedCustomIp,
        customIpFormatError = customIpFormatError,
        customIpValid = customIpValid,
        corsOriginsText = corsOriginsText,
        onCorsOriginsTextChange = { corsOriginsText = it },
        parsedCors = parsedCors,
        corsValid = corsValid,
        onSaveServerConfig = onSaveServerConfig,
      )
    }

    // 4. Bearer Token Security Card (Keystore AES-256-GCM)
    item {
      val meta = server.tokenMetadata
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
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
          ) {
            Row(
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              Icon(Icons.Filled.Key, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
              Text("Bearer Authentication", style = MaterialTheme.typography.titleMedium)
            }
            StatusPill(
              text = if (meta.keystoreBacked) "Keystore AES-GCM" else "Private Encrypted",
              containerColor = MaterialTheme.colorScheme.secondaryContainer,
              contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
            )
          }

          KeyValueRow("Active Token", meta.maskedPreview, modifier = Modifier.testTag("token_masked_preview"))
          KeyValueRow("SHA-256 Prefix", meta.sha256Prefix)
          KeyValueRow(
            "Status",
            if (meta.hasActiveToken) "Active (created ${formatClock(meta.createdAtMs)})" else "Revoked",
          )

          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            Button(
              onClick = {
                scope.launch {
                  val tok = onFetchActiveTokenForCopy()
                  if (tok.isNullOrBlank()) {
                    Toast.makeText(context, "No active token. Rotate to issue one.", Toast.LENGTH_SHORT).show()
                  } else {
                    copyToClipboard(context, "Hotspot API Bearer Token", tok)
                    Toast.makeText(context, context.getString(R.string.token_copied_toast), Toast.LENGTH_SHORT).show()
                  }
                }
              },
              enabled = meta.hasActiveToken,
              modifier = Modifier.weight(1f).testTag("copy_token_button"),
            ) {
              Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
              Spacer(Modifier.width(4.dp))
              Text("Copy Token")
            }

            OutlinedButton(
              onClick = {
                val baseUrl =
                  server.reachableUrl
                    ?: server.hotspotInterfaceIp?.let { "http://$it:${server.port}" }
                    ?: "http://127.0.0.1:${server.port}"
                val curl =
                  "curl -sS -H \"Authorization: Bearer \$HOTSPOT_TOKEN\" \"$baseUrl/api/v1/clients\""
                copyToClipboard(context, "Hotspot API cURL", curl)
                Toast.makeText(context, context.getString(R.string.curl_copied_toast), Toast.LENGTH_SHORT).show()
              },
              modifier = Modifier.weight(1f).testTag("copy_curl_button"),
            ) {
              Icon(Icons.Filled.Terminal, contentDescription = null, modifier = Modifier.size(16.dp))
              Spacer(Modifier.width(4.dp))
              Text("Copy cURL")
            }
          }

          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            OutlinedButton(
              onClick = onRotateToken,
              modifier = Modifier.weight(1f).testTag("rotate_token_button"),
            ) {
              Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
              Spacer(Modifier.width(4.dp))
              Text("Rotate Token")
            }
            OutlinedButton(
              onClick = onRevokeToken,
              enabled = meta.hasActiveToken,
              modifier = Modifier.weight(1f).testTag("revoke_token_button"),
            ) {
              Icon(Icons.Filled.Block, contentDescription = null, modifier = Modifier.size(16.dp))
              Spacer(Modifier.width(4.dp))
              Text("Revoke", color = MaterialTheme.colorScheme.error)
            }
          }
        }
      }
    }

    // 5. Request Telemetry & Recent API Audit Feed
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
          Text("Live API Traffic & Audit Log", style = MaterialTheme.typography.titleMedium)
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            Surface(
              color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
              shape = RoundedCornerShape(10.dp),
              modifier = Modifier.weight(1f),
            ) {
              Column(modifier = Modifier.padding(10.dp)) {
                Text("Requests", style = MaterialTheme.typography.labelSmall)
                Text(
                  text = server.totalRequests.toString(),
                  style = MaterialTheme.typography.titleMedium,
                  fontWeight = FontWeight.Bold,
                  modifier = Modifier.testTag("server_total_requests"),
                )
              }
            }
            Surface(
              color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
              shape = RoundedCornerShape(10.dp),
              modifier = Modifier.weight(1f),
            ) {
              Column(modifier = Modifier.padding(10.dp)) {
                Text("401 Auth Fail", style = MaterialTheme.typography.labelSmall)
                Text(
                  text = server.authFailures.toString(),
                  style = MaterialTheme.typography.titleMedium,
                  fontWeight = FontWeight.Bold,
                )
              }
            }
            Surface(
              color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
              shape = RoundedCornerShape(10.dp),
              modifier = Modifier.weight(1f),
            ) {
              Column(modifier = Modifier.padding(10.dp)) {
                Text("429 Limited", style = MaterialTheme.typography.labelSmall)
                Text(
                  text = server.rateLimitedCount.toString(),
                  style = MaterialTheme.typography.titleMedium,
                  fontWeight = FontWeight.Bold,
                )
              }
            }
          }

          HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.3f))

          if (server.recentRequests.isEmpty()) {
            Text(
              text = "No REST API v1 requests processed in this session yet.",
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
        }
      }
    }

    if (server.recentRequests.isNotEmpty()) {
      items(server.recentRequests.take(20), key = { it.id }) { req ->
        Surface(
          color = MaterialTheme.colorScheme.surface,
          shape = RoundedCornerShape(10.dp),
          border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.45f)),
          modifier = Modifier.fillMaxWidth().minimumInteractiveComponentSize(),
        ) {
          Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
          ) {
            Column(modifier = Modifier.weight(1f)) {
              Text(
                text = "${req.method} ${req.path}",
                style = MaterialTheme.typography.labelMedium.copy(fontFamily = FontFamily.Monospace),
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
              )
              Text(
                text = "${formatClock(req.timestampMs)} · from ${req.remoteIp} · ${req.durationMs}ms",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
              )
            }
            StatusPill(
              text = req.statusCode.toString(),
              containerColor =
                if (req.statusCode in 200..299) MaterialTheme.colorScheme.secondaryContainer
                else if (req.statusCode in 400..499) MaterialTheme.colorScheme.tertiaryContainer
                else MaterialTheme.colorScheme.errorContainer,
              contentColor =
                if (req.statusCode in 200..299) MaterialTheme.colorScheme.onSecondaryContainer
                else if (req.statusCode in 400..499) MaterialTheme.colorScheme.onTertiaryContainer
                else MaterialTheme.colorScheme.onErrorContainer,
            )
          }
        }
      }
    }

    // 6. Host Device, Uptimes & Health Cards
    item {
      val host = state?.hostDevice ?: HostDeviceDiagnostics()
      val rs = state?.restServer
      val nowWall = System.currentTimeMillis()
      val serverUptime =
        rs?.startedAtElapsedMs?.let {
          val el = runCatching { android.os.SystemClock.elapsedRealtime() }.getOrNull()
          if (el != null) (el - it).coerceAtLeast(0L) else null
        } ?: rs?.startedAtMs?.let { (nowWall - it).coerceAtLeast(0L) }
      val hotspotProvLabel =
        when (state?.hotspotUptimeProvenance) {
          "EXACT" -> "Session"
          "OBSERVED_FOR" -> "Observed for"
          "UNKNOWN" -> "Stale"
          else -> "Unavailable"
        }
      val fmtDur: (Long?) -> String = { ms ->
        if (ms == null || ms < 0L) "Unavailable"
        else {
          val totalSec = ms / 1000L
          val d = totalSec / 86_400L
          val h = (totalSec % 86_400L) / 3_600L
          val m = (totalSec % 3_600L) / 60L
          val s = totalSec % 60L
          when {
            d > 0 -> "${d}d ${h}h ${m}m"
            h > 0 -> "${h}h ${m}m"
            m > 0 -> "${m}m ${s}s"
            else -> "${s}s"
          }
        }
      }
      val fmtBytesPair: (Long?, Long?) -> String = { avail, total ->
        if (avail == null || total == null || total <= 0L) "Unavailable"
        else {
          val aGb = avail / (1024.0 * 1024.0 * 1024.0)
          val tGb = total / (1024.0 * 1024.0 * 1024.0)
          String.format(java.util.Locale.US, "%.1f / %.1f GB free", aGb, tGb)
        }
      }
      Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().testTag("host_device_card"),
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
            ) {
              Icon(Icons.Filled.BatteryChargingFull, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
              Text("Host Device & Uptimes", style = MaterialTheme.typography.titleMedium)
            }
            OutlinedButton(
              onClick = onRefreshHostDevice,
              modifier = Modifier.testTag("refresh_host_device_button"),
            ) {
              Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
              Spacer(Modifier.width(4.dp))
              Text("Refresh host")
            }
          }

          // Three independent monotonic uptimes first
          KeyValueRow("Device Uptime", fmtDur(host.deviceUptimeMs), modifier = Modifier.testTag("host_device_uptime_row"))
          KeyValueRow(
            "Hotspot Uptime ($hotspotProvLabel${if (state?.hotspotUptimeStale == true) " · stale" else ""})",
            fmtDur(state?.hotspotUptimeMs),
            modifier = Modifier.testTag("host_hotspot_uptime_row"),
          )
          KeyValueRow("Server Uptime", fmtDur(serverUptime), modifier = Modifier.testTag("host_server_uptime_row"))

          HorizontalDivider()

          // Active host alerts (deduplicated, non-blocking)
          if (state?.hostAlerts?.isNotEmpty() == true) {
            state.hostAlerts.forEach { alert ->
              Text(
                text = "${alert.title}: ${alert.message}",
                style = MaterialTheme.typography.labelSmall,
                color = if (alert.severity == "err") MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.tertiary,
              )
            }
            HorizontalDivider()
          }

          // Device summary
          val deviceLabel = listOfNotNull(host.manufacturer, host.model).joinToString(" ").ifBlank { "Unavailable" }
          val osLabel =
            buildString {
              if (!host.androidRelease.isNullOrBlank()) append("Android ${host.androidRelease}")
              if (host.androidApi != null) append(" (API ${host.androidApi})")
              if (!host.oneUiVersion.isNullOrBlank()) append(" · One UI ${host.oneUiVersion}")
            }.ifBlank { "Unavailable" }
          KeyValueRow("Device", deviceLabel)
          KeyValueRow("OS", osLabel)
          KeyValueRow("RAM", fmtBytesPair(host.ramAvailableBytes, host.ramTotalBytes))
          KeyValueRow("Data Storage", fmtBytesPair(host.storageAvailableBytes, host.storageTotalBytes))

          HorizontalDivider()

          // Power & thermal
          KeyValueRow("Battery Level", host.batteryPercentLabel, modifier = Modifier.testTag("host_battery_percent_row"))
          KeyValueRow("Charging State", host.chargingState, modifier = Modifier.testTag("host_charging_state_row"))
          KeyValueRow("Battery Temperature", host.batteryTemperatureLabel, modifier = Modifier.testTag("host_battery_temp_row"))
          KeyValueRow("Thermal Status", host.thermalStatusLabel)
          KeyValueRow("Power Saver", when (host.powerSaveMode) { true -> "On"; false -> "Off"; null -> "Unavailable" })
          KeyValueRow("Interactive", when (host.interactiveState) { true -> "Interactive"; false -> "Idle"; null -> "Unavailable" })

          HorizontalDivider()

          // Connectivity & Live traffic
          val connCount = state?.clients?.count { it.isCurrentlyAssociated } ?: 0
          val maxClients = state?.softApConfig?.maxClients?.toString() ?: "?"
          KeyValueRow("Upstream", state?.upstreamMode?.label ?: "Unknown")
          KeyValueRow("Interface", rs?.hotspotInterfaceName ?: "Unavailable")
          KeyValueRow("Clients", "$connCount / $maxClients")
          KeyValueRow("Band", state?.softApConfig?.bandSummary ?: "Unknown")
          val rate = state?.liveTrafficRate
          val rateLabel =
            when (rate?.status) {
              "LIVE" -> "↓ ${rate.rxBytesPerSec ?: 0} B/s · ↑ ${rate.txBytesPerSec ?: 0} B/s"
              "TOTAL_ONLY" -> "${rate.totalBytesPerSec ?: 0} B/s total"
              else -> "Unavailable"
            }
          KeyValueRow("Live Client Traffic", rateLabel)

          HorizontalDivider()

          // Server health
          val apiDay = rs?.apiDayStats
          val snapAge = state?.lastSnapshotAtMs?.let { "${((nowWall - it).coerceAtLeast(0L)) / 1000L}s ago" } ?: "Unavailable"
          KeyValueRow("Last Snapshot", snapAge)
          KeyValueRow("API Today", if (apiDay != null && apiDay.dayKey.isNotEmpty()) "${apiDay.requestsToday} (4xx: ${apiDay.errors4xxToday}, 5xx: ${apiDay.errors5xxToday})${if (apiDay.partialCoverage) " · partial" else ""}" else "0")
          KeyValueRow("API Lifetime", "${rs?.totalRequests ?: 0L}")

          Text(
            text = host.telemetryNote,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )
        }
      }
    }

    // 7. Shizuku Execution Summary (moved from Home/Settings to Server)
    if (state != null) {
      item {
        val shizukuColors =
          when (state.shizukuStatus) {
            ShizukuStatus.AUTHORIZED_CONNECTED ->
              MaterialTheme.colorScheme.secondaryContainer to
                MaterialTheme.colorScheme.onSecondaryContainer
            ShizukuStatus.PERMISSION_REQUIRED,
            ShizukuStatus.AUTHORIZED_BINDING ->
              MaterialTheme.colorScheme.tertiaryContainer to
                MaterialTheme.colorScheme.onTertiaryContainer
            else ->
              MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.onErrorContainer
          }
        Card(
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
          shape = RoundedCornerShape(16.dp),
          modifier = Modifier.fillMaxWidth().testTag("server_shizuku_card"),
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
              Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
              ) {
                Icon(Icons.Filled.Security, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Text(stringResource(R.string.section_environment), style = MaterialTheme.typography.titleMedium)
              }
              StatusPill(
                text = state.shizukuStatus.label,
                containerColor = shizukuColors.first,
                contentColor = shizukuColors.second,
                modifier = Modifier.testTag("shizuku_status_badge"),
              )
            }

            val diag = state.shizukuDiagnostics
            KeyValueRow("Execution Mode", "${state.shizukuModeLabel} (v${state.shizukuVersion ?: "-"})")
            KeyValueRow("UserService State", "${diag.userServiceState.label} · ${diag.executionPath}")
            KeyValueRow(
              "UID / Package",
              "uid=${diag.userServiceUid ?: state.environment.executionUid} · ${state.environment.executionPackage}",
            )
            KeyValueRow("Native Pause API", state.pauseInvestigation.preferredMethodLabel)

            if (
              state.shizukuStatus == ShizukuStatus.PERMISSION_REQUIRED ||
                state.shizukuStatus == ShizukuStatus.STOPPED_OR_UNAVAILABLE ||
                state.shizukuStatus == ShizukuStatus.NOT_INSTALLED ||
                state.shizukuStatus == ShizukuStatus.ERROR
            ) {
              Button(
                onClick = onRequestShizukuPermission,
                modifier = Modifier.fillMaxWidth().testTag("authorize_shizuku_button"),
              ) {
                Text(stringResource(R.string.action_authorize_shizuku))
              }
            }

            OutlinedButton(
              onClick = onOpenAdvancedDiagnostics,
              modifier = Modifier.fillMaxWidth().testTag("open_advanced_diagnostics_button"),
            ) {
              Icon(Icons.Filled.Build, contentDescription = null, modifier = Modifier.size(18.dp))
              Spacer(Modifier.width(8.dp))
              Text("Open Advanced Diagnostics (Scopes A/B/C & Logs)")
            }
          }
        }
      }
    }

    // 8. Shared About & Diagnostic Export (moved into Server)
    item {
      val about =
        state?.aboutInfo
          ?: AppAboutInfoProvider.snapshot(ShizukuStatus.STOPPED_OR_UNAVAILABLE, ShizukuDiagnostics())
      Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().testTag("about_card"),
      ) {
        Column(
          modifier = Modifier.fillMaxWidth().padding(16.dp),
          verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            Icon(Icons.Filled.Info, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
            Text(stringResource(R.string.about_section_title), style = MaterialTheme.typography.titleMedium)
          }
          KeyValueRow("Application", about.appName)
          KeyValueRow(
            "Version",
            "v${about.versionName} (build ${about.versionCode} · REST ${about.apiVersion})",
            modifier = Modifier.testTag("about_version_row"),
          )
          if (state != null) {
            KeyValueRow("Device", "${state.environment.manufacturer} ${state.environment.model}")
            KeyValueRow("One UI / Android", "${state.environment.oneUiVersion} · Android ${about.androidRelease} (SDK ${about.androidSdk})")
          } else {
            KeyValueRow("Android", "Android ${about.androidRelease} (SDK ${about.androidSdk})")
          }
          KeyValueRow("Shizuku Bridge", "${about.shizukuStatus} · ${about.shizukuVersionNote}")
          HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.35f))
          Text(
            text = "Open-Source Libraries",
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
          )
          about.openSourceNotices.forEach { notice ->
            Text(
              text = "• ${notice.name} (${notice.license}) — ${notice.purpose}",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
          OutlinedButton(
            onClick = {
              val report = onCopyReport()
              val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
              cm?.setPrimaryClip(ClipData.newPlainText("Hotspot POC Report", report))
              Toast.makeText(
                context,
                context.getString(R.string.report_copied_toast),
                Toast.LENGTH_SHORT,
              ).show()
            },
            modifier = Modifier.fillMaxWidth().testTag("settings_copy_report_button"),
          ) {
            Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("Copy Sanitized Diagnostic Report")
          }
        }
      }
    }
  }
}

@Composable
private fun AccessUrlRow(
  label: String,
  url: String,
  context: Context,
  modifier: Modifier = Modifier,
) {
  Row(
    modifier = modifier.fillMaxWidth(),
    horizontalArrangement = Arrangement.SpaceBetween,
    verticalAlignment = Alignment.CenterVertically,
  ) {
    Text(
      text = "$label: $url",
      style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
      color = MaterialTheme.colorScheme.onSurface,
      modifier = Modifier.weight(1f),
    )
    OutlinedButton(
      onClick = {
        copyToClipboard(context, "$label URL", url)
        Toast.makeText(context, "Copied $url", Toast.LENGTH_SHORT).show()
      },
      contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
    ) {
      Icon(Icons.Filled.ContentCopy, contentDescription = "Copy $label URL", modifier = Modifier.size(14.dp))
    }
  }
}

private fun copyToClipboard(context: Context, label: String, value: String) {
  val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
  cm?.setPrimaryClip(ClipData.newPlainText(label, value))
}
