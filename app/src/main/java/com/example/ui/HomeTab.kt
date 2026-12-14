package com.example.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Api
import androidx.compose.material.icons.filled.DataUsage
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.WifiTethering
import androidx.compose.material.icons.filled.WifiTetheringOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.model.HotspotRuntimeState
import com.example.model.HotspotUiState
import com.example.model.RestServerStatus
import com.example.model.ShizukuStatus

@Composable
fun HomeTabContent(
  state: HotspotUiState,
  wifiPermissionGranted: Boolean,
  onRequestWifiPermission: () -> Unit,
  onRequestShizukuPermission: () -> Unit,
  onStartServer: () -> Unit,
  onStopServer: () -> Unit,
  onNavigateToClients: () -> Unit,
  onNavigateToServer: () -> Unit,
  onNavigateToSettings: () -> Unit,
) {
  val totalConsumedBytes =
    state.clients.sumOf { c -> c.policyRecord?.trackedUsageBytes ?: c.totalBytes ?: 0L }
  val connectedCount = state.clients.count { it.isCurrentlyAssociated }

  LazyColumn(
    modifier = Modifier.fillMaxSize().testTag("home_tab_list"),
    contentPadding = PaddingValues(16.dp),
    verticalArrangement = Arrangement.spacedBy(14.dp),
  ) {
    // Hero Hotspot Card with subtle RF gradient
    item {
      val isRunning = state.hotspotState == HotspotRuntimeState.RUNNING
      val heroGradient =
        Brush.linearGradient(
          colors =
            if (isRunning) {
              listOf(
                MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.65f),
                MaterialTheme.colorScheme.surface,
              )
            } else {
              listOf(
                MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
                MaterialTheme.colorScheme.surface,
              )
            }
        )
      Card(
        shape = RoundedCornerShape(18.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth().testTag("home_hotspot_hero_card"),
      ) {
        Box(
          modifier = Modifier.fillMaxWidth().background(heroGradient).padding(18.dp),
        ) {
          Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
              ) {
                Surface(
                  color =
                    if (isRunning) MaterialTheme.colorScheme.secondaryContainer
                    else MaterialTheme.colorScheme.surfaceVariant,
                  shape = RoundedCornerShape(12.dp),
                ) {
                  Icon(
                    imageVector =
                      if (isRunning) Icons.Filled.WifiTethering else Icons.Filled.WifiTetheringOff,
                    contentDescription = null,
                    tint =
                      if (isRunning) MaterialTheme.colorScheme.onSecondaryContainer
                      else MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(10.dp).size(24.dp),
                  )
                }
                Column {
                  Text(
                    text = "Samsung Mobile Hotspot",
                    style = MaterialTheme.typography.titleMedium,
                  )
                  Text(
                    text =
                      if (state.restServer.hotspotInterfaceIp != null) {
                        "${state.restServer.hotspotInterfaceName ?: "swlan0"} · ${state.restServer.hotspotInterfaceIp}"
                      } else {
                        "Downstream interface inactive"
                      },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary,
                  )
                }
              }
              StatusPill(
                text = state.hotspotState.label,
                containerColor =
                  if (isRunning) MaterialTheme.colorScheme.secondaryContainer
                  else MaterialTheme.colorScheme.surfaceVariant,
                contentColor =
                  if (isRunning) MaterialTheme.colorScheme.onSecondaryContainer
                  else MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.testTag("hotspot_state_badge"),
              )
            }

            if (state.isProbing) {
              LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }

            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              StatusPill(
                text = "Upstream: ${state.upstreamMode.label}",
                containerColor = MaterialTheme.colorScheme.surface,
                contentColor = MaterialTheme.colorScheme.onSurface,
              )
              if (state.softApConfig.bandSummary != "Unknown") {
                StatusPill(
                  text = state.softApConfig.bandSummary,
                  containerColor = MaterialTheme.colorScheme.surface,
                  contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
            }

            Text(
              text = state.phaseGateRecommendation,
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
              modifier = Modifier.testTag("phase_gate_text"),
            )
          }
        }
      }
    }

    if (!wifiPermissionGranted) {
      item {
        Card(
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.tertiaryContainer),
          shape = RoundedCornerShape(14.dp),
        ) {
          Row(
            modifier = Modifier.fillMaxWidth().padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
          ) {
            Text(
              text = "Grant nearby Wi-Fi permission to assist local state inspection.",
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.onTertiaryContainer,
              modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(10.dp))
            Button(
              onClick = onRequestWifiPermission,
              modifier = Modifier.testTag("grant_wifi_permission_button"),
            ) {
              Text(stringResource(R.string.grant_wifi_permission))
            }
          }
        }
      }
    }

    // Two-column KPI Metric Row (Per-client counters only; never hotspot-wide global counter)
    item {
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
      ) {
        Card(
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
          shape = RoundedCornerShape(16.dp),
          modifier =
            Modifier.weight(1f)
              .clickable { onNavigateToClients() }
              .testTag("home_clients_kpi_card"),
        ) {
          Column(
            modifier = Modifier.fillMaxWidth().padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            Row(
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
              Icon(
                Icons.Filled.Devices,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(18.dp),
              )
              Text("Clients", style = MaterialTheme.typography.labelLarge)
            }
            Text(
              text = "$connectedCount active",
              style = MaterialTheme.typography.headlineSmall,
            )
            Text(
              text = "${state.clients.size} tracked total",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
        }

        Card(
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
          shape = RoundedCornerShape(16.dp),
          modifier = Modifier.weight(1f).testTag("home_usage_kpi_card"),
        ) {
          Column(
            modifier = Modifier.fillMaxWidth().padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            Row(
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
              Icon(
                Icons.Filled.DataUsage,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.secondary,
                modifier = Modifier.size(18.dp),
              )
              Text("Client Traffic", style = MaterialTheme.typography.labelLarge)
            }
            Text(
              text = formatBytes(totalConsumedBytes),
              style = MaterialTheme.typography.headlineSmall,
            )
            Text(
              text = "Per-client counter sum",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
        }
      }
    }

    // REST Server Quick Control Card
    item {
      val srv = state.restServer
      val srvRunning = srv.status == RestServerStatus.RUNNING
      Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().testTag("home_server_quick_card"),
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
              Icon(Icons.Filled.Api, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
              Text("Embedded REST API v1", style = MaterialTheme.typography.titleMedium)
            }
            StatusPill(
              text = srv.status.label,
              containerColor =
                if (srvRunning) MaterialTheme.colorScheme.secondaryContainer
                else MaterialTheme.colorScheme.surfaceVariant,
              contentColor =
                if (srvRunning) MaterialTheme.colorScheme.onSecondaryContainer
                else MaterialTheme.colorScheme.onSurfaceVariant,
              modifier = Modifier.testTag("home_server_status_pill"),
            )
          }

          Text(
            text =
              if (srvRunning && (srv.dashboardUrl ?: srv.reachableUrl) != null) {
                val urlSummary = listOfNotNull(
                  srv.hotspotAccessUrl?.let { "Hotspot $it" },
                  srv.tailscaleAccessUrl?.let { "Tailscale $it" },
                  srv.localhostAccessUrl?.let { "Local $it" },
                ).joinToString(" · ").ifBlank { srv.dashboardUrl ?: srv.reachableUrl ?: "" }
                "$urlSummary (${srv.boundIp ?: "-"}:${srv.boundPort ?: srv.port}) · ${srv.totalRequests} requests"
              } else {
                "Disabled by default for safety. Start on ${srv.bindMode.label} (port ${srv.port})."
              },
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )

          if (srv.restartRequired) {
            Text(
              text = "Restart required on Server tab to apply updated binding configuration.",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.tertiary,
              fontWeight = FontWeight.SemiBold,
              modifier = Modifier.testTag("home_restart_required_note"),
            )
          }

          srv.lastError?.let { err ->
            Text(
              text = err,
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.error,
            )
          }

          if (srv.pendingPairings.isNotEmpty()) {
            Surface(
              color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.65f),
              shape = RoundedCornerShape(8.dp),
              modifier = Modifier.fillMaxWidth().testTag("home_pending_pairing_banner"),
            ) {
              Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
              ) {
                Text(
                  text = "${srv.pendingPairings.size} browser pairing request(s) · Code ${srv.pendingPairings.first().verificationCode}",
                  style = MaterialTheme.typography.labelSmall,
                  fontWeight = FontWeight.SemiBold,
                  color = MaterialTheme.colorScheme.onPrimaryContainer,
                  modifier = Modifier.weight(1f),
                )
                OutlinedButton(
                  onClick = onNavigateToServer,
                  modifier = Modifier.testTag("home_review_pairing_button"),
                ) {
                  Text("Review")
                }
              }
            }
          }

          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            if (srvRunning) {
              Button(
                onClick = onStopServer,
                colors =
                  ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.error,
                    contentColor = MaterialTheme.colorScheme.onError,
                  ),
                modifier = Modifier.weight(1f).testTag("home_stop_server_button"),
              ) {
                Icon(Icons.Filled.Stop, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Stop Server")
              }
            } else {
              Button(
                onClick = onStartServer,
                modifier = Modifier.weight(1f).testTag("home_start_server_button"),
              ) {
                Icon(Icons.Filled.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Start Server")
              }
            }
            OutlinedButton(
              onClick = onNavigateToServer,
              modifier = Modifier.weight(1f).testTag("home_open_server_tab_button"),
            ) {
              Text("Configure")
            }
          }
        }
      }
    }

    // Compact Shizuku Bridge Card
    item {
      val shizukuOk = state.shizukuStatus == ShizukuStatus.AUTHORIZED_CONNECTED
      Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().testTag("home_shizuku_summary_card"),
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
              Text("Privileged Bridge", style = MaterialTheme.typography.titleMedium)
            }
            StatusPill(
              text = state.shizukuStatus.label,
              containerColor =
                if (shizukuOk) MaterialTheme.colorScheme.secondaryContainer
                else MaterialTheme.colorScheme.errorContainer,
              contentColor =
                if (shizukuOk) MaterialTheme.colorScheme.onSecondaryContainer
                else MaterialTheme.colorScheme.onErrorContainer,
              modifier = Modifier.testTag("shizuku_status_badge"),
            )
          }
          val diag = state.shizukuDiagnostics
          Text(
            text =
              "UserService: ${diag.userServiceState.label} · Execution UID: ${diag.userServiceUid ?: state.environment.executionUid} (${diag.attributionPackage})",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )
          if (!shizukuOk) {
            Button(
              onClick = onRequestShizukuPermission,
              modifier = Modifier.fillMaxWidth().testTag("authorize_shizuku_button"),
            ) {
              Text(stringResource(R.string.action_authorize_shizuku))
            }
          } else {
            OutlinedButton(
              onClick = onNavigateToSettings,
              modifier = Modifier.fillMaxWidth(),
            ) {
              Text("Open Settings & Diagnostics")
            }
          }
        }
      }
    }

    // Curated Recent Events Feed (clean operational events, no noisy raw stack dumps)
    item {
      val importantCategories =
        setOf(
          "POLICY_INTENT",
          "CREDITS_GRANTED",
          "POLICY_PUT",
          "POLICY_EXPIRED",
          "PAUSE_VERIFY",
          "PAUSE_NATIVE",
          "POLICY_ENFORCE",
          "REST_SERVER",
          "REST_TOKEN",
          "REST_PAIR",
          "REST_AUTH_FAIL",
          "QUOTA_RESET",
          "SOFTAP",
        )
      val filteredEvents =
        state.logs
          .filter { entry -> importantCategories.any { cat -> entry.category.startsWith(cat) } }
          .ifEmpty { state.logs }
          .takeLast(8)
          .reversed()

      Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().testTag("home_recent_events_card"),
      ) {
        Column(
          modifier = Modifier.fillMaxWidth().padding(16.dp),
          verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          Text("Recent Events", style = MaterialTheme.typography.titleMedium)
          if (filteredEvents.isEmpty()) {
            Text(
              text = "No hotspot or REST events recorded yet.",
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          } else {
            filteredEvents.forEach { ev ->
              Surface(
                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                shape = RoundedCornerShape(8.dp),
              ) {
                Column(modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 6.dp)) {
                  Text(
                    text = "${formatClock(ev.timestampMs)} · ${ev.category}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.SemiBold,
                  )
                  Text(
                    text = ev.line,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurface,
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
