package com.example.policy

import com.example.model.EffectiveEnforcementPath
import com.example.model.LimitEnforcementMode
import com.example.model.LimitEnforcementResolution
import com.example.model.NativePauseInvestigationState
import com.example.model.TestClient
import com.example.model.UpstreamMode

/**
 * Evaluates configured [LimitEnforcementMode] against detected upstream transport,
 * Shizuku UID 2000 API capability discovery, and live per-client counter availability.
 */
object LimitEnforcementEvaluator {

  fun evaluate(
    configuredMode: LimitEnforcementMode,
    upstreamMode: UpstreamMode,
    pauseInvestigation: NativePauseInvestigationState,
    clients: List<TestClient>,
    nativeDataVerified: Boolean = false,
    nativeTimeVerified: Boolean = false,
  ): LimitEnforcementResolution {
    val nativeDataSupported = hasCallableLimitMethod(pauseInvestigation, "DataLimit")
    val nativeTimeSupported = hasCallableLimitMethod(pauseInvestigation, "TimeLimit")

    val associatedClients = clients.filter { it.isCurrentlyAssociated }
    val wifiSharingCountersMissing =
      upstreamMode == UpstreamMode.WIFI_SHARING &&
        associatedClients.isNotEmpty() &&
        associatedClients.none { it.totalBytes != null && !it.telemetrySource.equals("Unavailable", ignoreCase = true) }

    val effectiveDataMode: EffectiveEnforcementPath
    val effectiveTimeMode: EffectiveEnforcementPath
    val reason: String

    when (configuredMode) {
      LimitEnforcementMode.APP_MANAGED -> {
        effectiveDataMode =
          if (wifiSharingCountersMissing) EffectiveEnforcementPath.UNVERIFIED_TELEMETRY
          else EffectiveEnforcementPath.APP_MANAGED_PAUSE_SHARING
        effectiveTimeMode = EffectiveEnforcementPath.APP_MANAGED_PAUSE_SHARING
        reason =
          if (wifiSharingCountersMissing) {
            "App-Managed selected; time limits use Pause Sharing, while Wi-Fi Sharing does not expose per-client cellular byte counters."
          } else {
            "App-Managed selected; per-client data quotas and timers are tracked in-app and enforced via Samsung native Pause Sharing."
          }
      }

      LimitEnforcementMode.SAMSUNG_NATIVE -> {
        effectiveDataMode =
          when {
            upstreamMode == UpstreamMode.WIFI_SHARING && wifiSharingCountersMissing ->
              EffectiveEnforcementPath.UNVERIFIED_TELEMETRY
            upstreamMode == UpstreamMode.CELLULAR && nativeDataSupported ->
              EffectiveEnforcementPath.SAMSUNG_NATIVE_LIMIT
            else ->
              EffectiveEnforcementPath.APP_MANAGED_PAUSE_SHARING
          }
        effectiveTimeMode =
          if (nativeTimeSupported && upstreamMode != UpstreamMode.WIFI_SHARING) {
            EffectiveEnforcementPath.SAMSUNG_NATIVE_LIMIT
          } else {
            EffectiveEnforcementPath.APP_MANAGED_PAUSE_SHARING
          }
        reason =
          when {
            upstreamMode == UpstreamMode.WIFI_SHARING ->
              "Samsung Native requested, but active upstream is Wi-Fi Sharing (native mobile-data limits apply to cellular only); falling back safely."
            nativeDataSupported || nativeTimeSupported ->
              "Samsung Native selected (data=${effectiveDataMode.wireName}, time=${effectiveTimeMode.wireName}); native limit unit semantics remain pending on-device validation."
            else ->
              "Samsung Native selected, but native per-client limit APIs are not callable under current Shizuku state; using Pause Sharing fallback."
          }
      }

      LimitEnforcementMode.AUTO -> {
        val useNativeData =
          upstreamMode == UpstreamMode.CELLULAR && nativeDataSupported && nativeDataVerified
        val useNativeTime =
          upstreamMode == UpstreamMode.CELLULAR && nativeTimeSupported && nativeTimeVerified

        effectiveDataMode =
          when {
            wifiSharingCountersMissing -> EffectiveEnforcementPath.UNVERIFIED_TELEMETRY
            useNativeData -> EffectiveEnforcementPath.SAMSUNG_NATIVE_LIMIT
            else -> EffectiveEnforcementPath.APP_MANAGED_PAUSE_SHARING
          }
        effectiveTimeMode =
          if (useNativeTime) EffectiveEnforcementPath.SAMSUNG_NATIVE_LIMIT
          else EffectiveEnforcementPath.APP_MANAGED_PAUSE_SHARING

        reason =
          when {
            wifiSharingCountersMissing ->
              "Auto mode detected Wi-Fi Sharing without per-client byte counters; data usage is marked unavailable while timers use Pause Sharing."
            useNativeData && useNativeTime ->
              "Auto mode verified and activated Samsung native per-client data and time limits on cellular hotspot."
            upstreamMode == UpstreamMode.CELLULAR && (nativeDataSupported || nativeTimeSupported) ->
              "Auto mode detected native limit methods on cellular hotspot, but selected App-Managed Pause Sharing because native limit units require on-device confirmation."
            else ->
              "Auto mode selected App-Managed Pause Sharing using verified SemWifiManager.setWifiApClientDataPaused."
          }
      }
    }

    return LimitEnforcementResolution(
      configuredMode = configuredMode,
      effectiveDataMode = effectiveDataMode,
      effectiveTimeMode = effectiveTimeMode,
      modeSelectionReason = reason,
      nativeDataLimitSupported = nativeDataSupported,
      nativeTimeLimitSupported = nativeTimeSupported,
      nativeDataLimitVerified = nativeDataVerified,
      nativeTimeLimitVerified = nativeTimeVerified,
    )
  }

  private fun hasCallableLimitMethod(
    investigation: NativePauseInvestigationState,
    methodToken: String,
  ): Boolean {
    return investigation.methodCandidates.any { cand ->
      cand.signature.contains(methodToken, ignoreCase = true) &&
        (cand.authStatus.equals("CANDIDATE_CALLABLE", ignoreCase = true) ||
          cand.authStatus.contains("AUTHORIZED", ignoreCase = true)) &&
        !cand.authStatus.contains("DENIED", ignoreCase = true)
    }
  }
}
