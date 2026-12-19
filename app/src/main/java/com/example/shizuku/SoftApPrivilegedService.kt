package com.example.shizuku

import android.content.Context
import androidx.annotation.Keep
import kotlin.system.exitProcess
import org.json.JSONObject

/**
 * Shizuku UserService running inside the Shizuku execution UID (typically UID 2000 shell or UID 0 root).
 * Does not elevate beyond Shizuku's actual UID; all API calls report authentic permission outcomes.
 */
@Keep
class SoftApPrivilegedService : ISoftApPrivilegedService.Stub {

  private val inspector: SoftApReflectionInspector

  @Keep
  constructor(context: Context?) : super() {
    inspector = SoftApReflectionInspector(context)
  }

  @Keep
  constructor() : super() {
    inspector = SoftApReflectionInspector(null)
  }

  override fun getExecutionIdentity(): String =
    runCatching { inspector.getExecutionIdentityJson() }
      .getOrElse { t ->
        JSONObject()
          .put("ok", false)
          .put("error", "getExecutionIdentity threw ${t.javaClass.name}: ${t.message}")
          .put("stackTrace", android.util.Log.getStackTraceString(t))
          .toString()
      }

  override fun probeEnvironmentAndCapabilities(): String =
    runCatching { inspector.probeEnvironmentAndCapabilitiesJson() }
      .getOrElse { t ->
        JSONObject()
          .put("ok", false)
          .put("error", "UserService probe threw ${t.javaClass.name}: ${t.message}")
          .put("stackTrace", android.util.Log.getStackTraceString(t))
          .toString()
      }

  override fun getHotspotSnapshot(): String =
    runCatching { inspector.getHotspotSnapshotJson() }
      .getOrElse { t ->
        JSONObject()
          .put("ok", false)
          .put("error", "UserService snapshot threw ${t.javaClass.name}: ${t.message}")
          .put("stackTrace", android.util.Log.getStackTraceString(t))
          .toString()
      }

  override fun exportRawSoftApConfigBackup(): String =
    runCatching { inspector.exportRawSoftApConfigBackupJson() }
      .getOrElse { t ->
        JSONObject()
          .put("ok", false)
          .put("error", "UserService backup threw ${t.javaClass.name}: ${t.message}")
          .put("stackTrace", android.util.Log.getStackTraceString(t))
          .toString()
      }

  override fun applyClientPolicy(
    action: String,
    targetMac: String,
    desiredAllowedMacsJson: String,
    desiredBlockedMacsJson: String,
    enableClientControlByUser: Boolean,
  ): String =
    runCatching {
      inspector.applyClientPolicyJson(
        action = action,
        targetMac = targetMac,
        desiredAllowedMacsJson = desiredAllowedMacsJson,
        desiredBlockedMacsJson = desiredBlockedMacsJson,
        enableClientControlByUser = enableClientControlByUser,
      )
    }.getOrElse { t ->
      JSONObject()
        .put("ok", false)
        .put("action", action)
        .put("error", "UserService applyClientPolicy threw ${t.javaClass.name}: ${t.message}")
        .put("stackTrace", android.util.Log.getStackTraceString(t))
        .toString()
    }

  override fun restoreSoftApConfig(backupJson: String): String =
    runCatching { inspector.restoreSoftApConfigJson(backupJson) }
      .getOrElse { t ->
        JSONObject()
          .put("ok", false)
          .put("error", "UserService restore threw ${t.javaClass.name}: ${t.message}")
          .put("stackTrace", android.util.Log.getStackTraceString(t))
          .toString()
      }

  override fun inspectNativePauseCapabilities(): String =
    runCatching { inspector.inspectNativePauseCapabilitiesJson() }
      .getOrElse { t ->
        JSONObject()
          .put("verdict", "NO_USABLE_API_FOUND")
          .put("canInvokePauseResume", false)
          .put("summary", "inspectNativePauseCapabilities threw ${t.javaClass.name}: ${t.message}")
          .put("stackTrace", android.util.Log.getStackTraceString(t))
          .toString()
      }

  override fun capturePauseDiagnosticState(tag: String): String =
    runCatching { inspector.capturePauseDiagnosticStateJson(tag) }
      .getOrElse { t ->
        JSONObject()
          .put("ok", false)
          .put("tag", tag)
          .put("error", "capturePauseDiagnosticState threw ${t.javaClass.name}: ${t.message}")
          .put("stackTrace", android.util.Log.getStackTraceString(t))
          .toString()
      }

  override fun invokeNativePauseSharing(
    targetMac: String,
    pause: Boolean,
    overrideMethodSpecJson: String,
  ): String =
    runCatching { inspector.invokeNativePauseSharingJson(targetMac, pause, overrideMethodSpecJson) }
      .getOrElse { t ->
        JSONObject()
          .put("ok", false)
          .put("targetMac", targetMac)
          .put("error", "invokeNativePauseSharing threw ${t.javaClass.name}: ${t.message}")
          .put("stackTrace", android.util.Log.getStackTraceString(t))
          .toString()
      }

  override fun probePerClientNativeLimit(
    targetMac: String,
    limitType: String,
    rawValue: Long,
  ): String =
    runCatching { inspector.probePerClientNativeLimitJson(targetMac, limitType, rawValue) }
      .getOrElse { t ->
        JSONObject()
          .put("ok", false)
          .put("targetMac", targetMac)
          .put("limitType", limitType)
          .put("error", "probePerClientNativeLimit threw ${t.javaClass.name}: ${t.message}")
          .put("stackTrace", android.util.Log.getStackTraceString(t))
          .toString()
      }

  override fun probeGlobalHotspotQuota(
    action: String,
    rawLimitValue: Long,
  ): String =
    runCatching { inspector.probeGlobalHotspotQuotaJson(action, rawLimitValue) }
      .getOrElse { t ->
        JSONObject()
          .put("ok", false)
          .put("action", action)
          .put("error", "probeGlobalHotspotQuota threw ${t.javaClass.name}: ${t.message}")
          .put("stackTrace", android.util.Log.getStackTraceString(t))
          .toString()
      }

  override fun probeDomainDnsCapabilities(): String =
    runCatching { inspector.probeDomainDnsCapabilitiesJson() }
      .getOrElse { t ->
        JSONObject()
          .put("ok", false)
          .put("error", "probeDomainDnsCapabilities threw ${t.javaClass.name}: ${t.message}")
          .put("stackTrace", android.util.Log.getStackTraceString(t))
          .toString()
      }

  override fun setTestNetworkTetheringPreference(preferTestNetworks: Boolean): String =
    runCatching { inspector.setTestNetworkTetheringPreferenceJson(preferTestNetworks) }
      .getOrElse { t ->
        JSONObject()
          .put("ok", false)
          .put("preferTestNetworks", preferTestNetworks)
          .put("error", "setTestNetworkTetheringPreference threw ${t.javaClass.name}: ${t.message}")
          .put("stackTrace", android.util.Log.getStackTraceString(t))
          .toString()
      }

  override fun registerSoftApObservers() {
    runCatching { inspector.registerObservers() }
  }

  override fun unregisterSoftApObservers() {
    runCatching { inspector.unregisterObservers() }
  }

  override fun destroy() {
    runCatching { inspector.unregisterObservers() }
    exitProcess(0)
  }
}
