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
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lan
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.model.RestBindMode
import com.example.model.RestServerStatus
import com.example.model.RestServerUiState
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
            "Effective Bind",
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
                  text = "Active Listeners",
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
                      text = "Primary Web Dashboard (${server.boundInterface ?: server.bindMode.name})",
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
            onValueChange = { portText = it.filter { ch -> ch.isDigit() }.take(5) },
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
                onClick = { selectedMode = mode },
                label = { Text(mode.label, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                modifier = Modifier.testTag("bind_mode_${mode.name}"),
              )
            }
          }

          if (selectedMode == RestBindMode.CUSTOM_ADDRESS) {
            OutlinedTextField(
              value = customIpText,
              onValueChange = { customIpText = it },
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
              text = "Detected Interfaces (cellular excluded from Hotspot/Custom bind):",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            server.availableInterfaces.forEach { iface ->
              val isChosen =
                selectedMode == RestBindMode.CUSTOM_ADDRESS &&
                  (trimmedCustomIp == iface.ipv4Address ||
                    (trimmedCustomIp.isEmpty() && selectedIface == iface.name))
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
                    .clickable(enabled = iface.isEligible) {
                      selectedMode = RestBindMode.CUSTOM_ADDRESS
                      selectedIface = iface.name
                      customIpText = iface.ipv4Address
                    },
              ) {
                Row(
                  modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
                  horizontalArrangement = Arrangement.SpaceBetween,
                  verticalAlignment = Alignment.CenterVertically,
                ) {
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
            onValueChange = { corsOriginsText = it },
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
              if (portValid && parsedPort != null && corsValid && customIpValid) {
                val saveCustomIp =
                  if (selectedMode == RestBindMode.CUSTOM_ADDRESS) {
                    trimmedCustomIp.takeIf { it.isNotEmpty() }
                  } else {
                    server.customBindIp
                  }
                onSaveServerConfig(
                  parsedPort,
                  selectedMode,
                  selectedIface,
                  parsedCors.validOrigins,
                  saveCustomIp,
                )
                Toast.makeText(
                  context,
                  if (isRunning) "Saved config (tap Restart above to apply port/bind changes)"
                  else "Server configuration saved",
                  Toast.LENGTH_SHORT,
                ).show()
              }
            },
            enabled = portValid && corsValid && customIpValid,
            modifier = Modifier.fillMaxWidth().testTag("save_server_config_button"),
          ) {
            Text("Save Server Configuration")
          }
        }
      }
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
