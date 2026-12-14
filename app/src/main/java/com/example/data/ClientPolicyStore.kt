package com.example.data

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.model.ClientPolicyMode
import com.example.model.ClientPolicyRecord
import com.example.model.SharingAuthState
import kotlinx.coroutines.flow.first
import org.json.JSONObject

private val Context.clientPolicyDataStore: DataStore<Preferences> by preferencesDataStore(
  name = "hotspot_client_policies"
)

/**
 * Durable DataStore persistence for per-client hotspot sharing authorization, policy limits,
 * additive credits, counter-reset-safe monotonic byte usage, expiration state, and `policyVersion`.
 */
class ClientPolicyStore(private val context: Context) {

  private val keyPoliciesJson = stringPreferencesKey("client_policies_json")

  suspend fun getAllPolicies(): Map<String, ClientPolicyRecord> {
    val prefs = context.clientPolicyDataStore.data.first()
    val raw = prefs[keyPoliciesJson] ?: return emptyMap()
    return parsePoliciesJson(raw)
  }

  suspend fun getPolicy(mac: String): ClientPolicyRecord? =
    getAllPolicies()[mac.trim().lowercase()]

  suspend fun upsertPolicy(record: ClientPolicyRecord) {
    val norm = record.mac.trim().lowercase()
    val cleanRecord = record.copy(mac = norm)
    context.clientPolicyDataStore.edit { prefs ->
      val current = parsePoliciesJson(prefs[keyPoliciesJson] ?: "{}").toMutableMap()
      current[norm] = cleanRecord
      prefs[keyPoliciesJson] = serializePoliciesJson(current)
    }
  }

  suspend fun savePolicies(policies: Map<String, ClientPolicyRecord>) {
    context.clientPolicyDataStore.edit { prefs ->
      val normalized =
        policies.entries.associate { (k, v) -> k.trim().lowercase() to v.copy(mac = k.trim().lowercase()) }
      prefs[keyPoliciesJson] = serializePoliciesJson(normalized)
    }
  }

  suspend fun removePolicy(mac: String) {
    val norm = mac.trim().lowercase()
    context.clientPolicyDataStore.edit { prefs ->
      val current = parsePoliciesJson(prefs[keyPoliciesJson] ?: "{}").toMutableMap()
      current.remove(norm)
      prefs[keyPoliciesJson] = serializePoliciesJson(current)
    }
  }

  suspend fun clearAll() {
    context.clientPolicyDataStore.edit { prefs ->
      prefs.remove(keyPoliciesJson)
    }
  }

  companion object {
    /**
     * Monotonic per-client raw counter observer. Handles counter resets (disconnect/reconnect/restart)
     * without double counting or losing pre-reset consumption. Never accepts hotspot-wide totals.
     */
    fun recordRawBytesObservation(
      record: ClientPolicyRecord,
      observedRawBytes: Long?,
      nowMs: Long = System.currentTimeMillis(),
    ): ClientPolicyRecord {
      if (observedRawBytes == null || observedRawBytes < 0L) return record
      val prevRaw = record.lastRawCounterBytes
      return when {
        record.quotaStartBytes == null && prevRaw == null ->
          record.copy(
            quotaStartBytes = observedRawBytes,
            lastRawCounterBytes = observedRawBytes,
            lastKnownTotalBytes = observedRawBytes,
            updatedAtMs = if (record.updatedAtMs == 0L) nowMs else record.updatedAtMs,
          )
        prevRaw != null && observedRawBytes < prevRaw -> {
          val baseline = record.quotaStartBytes ?: 0L
          val completedSegment = (prevRaw - baseline).coerceAtLeast(0L)
          record.copy(
            accumulatedBytesBeforeReset = record.accumulatedBytesBeforeReset + completedSegment,
            quotaStartBytes = 0L,
            lastRawCounterBytes = observedRawBytes,
            lastKnownTotalBytes = observedRawBytes,
            counterResetCount = record.counterResetCount + 1,
          )
        }
        else ->
          record.copy(
            lastRawCounterBytes = observedRawBytes,
            lastKnownTotalBytes = observedRawBytes,
          )
      }
    }

    fun evaluateExpiration(
      record: ClientPolicyRecord,
      nowMs: Long = System.currentTimeMillis(),
    ): ClientPolicyRecord {
      if (record.isExpired) {
        return if (record.desiredSharing != SharingAuthState.PAUSED || record.policyMode != ClientPolicyMode.PAUSED) {
          record.copy(
            desiredSharing = SharingAuthState.PAUSED,
            policyMode = ClientPolicyMode.PAUSED,
            desiredReason = record.expiredReason ?: "expired",
          )
        } else {
          record
        }
      }

      val timeExpired = record.expiresAtMs != null && nowMs >= record.expiresAtMs
      val quotaBytes = record.quotaBytes
      val usedBytes = record.trackedUsageBytes
      val quotaExpired = quotaBytes != null && usedBytes != null && usedBytes >= quotaBytes

      return when {
        timeExpired ->
          record.copy(
            isExpired = true,
            desiredSharing = SharingAuthState.PAUSED,
            policyMode = ClientPolicyMode.PAUSED,
            policyVersion = record.policyVersion + 1L,
            expiredReason = "Time credit expired",
            desiredReason = "time_expired",
            updatedAtMs = nowMs,
          )
        quotaExpired -> {
          val reason =
            "Data quota exhausted (${usedBytes / (1024L * 1024L)} MB / ${record.dataQuotaMb} MB)"
          record.copy(
            isExpired = true,
            desiredSharing = SharingAuthState.PAUSED,
            policyMode = ClientPolicyMode.PAUSED,
            policyVersion = record.policyVersion + 1L,
            expiredReason = reason,
            desiredReason = "quota_exhausted",
            updatedAtMs = nowMs,
          )
        }
        else -> record
      }
    }

    fun applyManualSharingIntent(
      existing: ClientPolicyRecord?,
      mac: String,
      label: String,
      pause: Boolean,
      reason: String = if (pause) "manual_pause" else "manual_resume",
      nowMs: Long = System.currentTimeMillis(),
    ): ClientPolicyRecord {
      val base = existing ?: ClientPolicyRecord(mac = mac.lowercase(), label = label, policyVersion = 0L)
      val nextVersion = base.policyVersion.coerceAtLeast(0L) + 1L
      return base.copy(
        label = label.ifBlank { base.label },
        desiredSharing = if (pause) SharingAuthState.PAUSED else SharingAuthState.ACTIVE,
        policyMode = if (pause) ClientPolicyMode.PAUSED else ClientPolicyMode.ALLOW,
        policyVersion = nextVersion,
        desiredReason = reason,
        isExpired = if (pause) base.isExpired else false,
        expiredReason = if (pause) base.expiredReason else null,
        updatedAtMs = nowMs,
      )
    }

    /**
     * Applies absolute policy limits (`PUT /api/v1/clients/{mac}/policy` or Policy Dialog).
     * - `quotaMb = 0` or `null` clears data quota (unlimited). `timeMinutes = 0` or `null` clears time limit.
     * - Preserves `quotaStartBytes` and `accumulatedBytesBeforeReset` so changing limits never wipes consumed usage.
     * - Preserves `bonusCreditMb` / `bonusCreditMinutes` so credits and base policies never overwrite each other.
     * - Immediately evaluates expiration when reducing a quota below already-consumed usage.
     */
    fun applyPutPolicy(
      existing: ClientPolicyRecord?,
      mac: String,
      label: String,
      quotaMb: Long?,
      timeMinutes: Int?,
      enabled: Boolean = true,
      currentTotalBytes: Long? = null,
      reason: String = "policy_put",
      nowMs: Long = System.currentTimeMillis(),
      enabledExplicitlySet: Boolean = false,
    ): ClientPolicyRecord {
      val cleanMinutes = timeMinutes?.takeIf { it > 0 }
      val cleanQuota = quotaMb?.takeIf { it > 0L }
      val base = existing ?: ClientPolicyRecord(mac = mac.lowercase(), label = label, policyVersion = 0L)
      val timeChanged = cleanMinutes != base.policyTimeMinutes

      val nextExpiresAt =
        when {
          !timeChanged && base.expiresAtMs != null -> base.expiresAtMs
          cleanMinutes != null -> nowMs + (cleanMinutes + base.bonusCreditMinutes.coerceAtLeast(0)) * 60_000L
          base.bonusCreditMinutes > 0 ->
            if (!base.isExpired && base.expiresAtMs != null && base.expiresAtMs > nowMs) base.expiresAtMs
            else nowMs + base.bonusCreditMinutes * 60_000L
          else -> null
        }

      val anchorBytes = currentTotalBytes ?: base.lastRawCounterBytes ?: base.lastKnownTotalBytes
      val nextStartBytes = base.quotaStartBytes ?: anchorBytes ?: 0L
      val nextAccumulated = base.accumulatedBytesBeforeReset

      val isUnrelatedManualPause =
        !enabledExplicitlySet &&
          base.desiredSharing == SharingAuthState.PAUSED &&
          !base.isExpired &&
          (base.desiredReason == "manual_pause" || base.desiredReason == "rest_pause")

      val targetPaused = !enabled || isUnrelatedManualPause
      val nextSharing = if (targetPaused) SharingAuthState.PAUSED else SharingAuthState.ACTIVE
      val nextMode = if (targetPaused) ClientPolicyMode.PAUSED else ClientPolicyMode.ALLOW
      val nextReason =
        when {
          !enabled -> reason
          isUnrelatedManualPause -> base.desiredReason
          else -> reason
        }

      val tentative =
        base.copy(
          label = label.ifBlank { base.label },
          desiredSharing = nextSharing,
          policyMode = nextMode,
          policyVersion = base.policyVersion.coerceAtLeast(0L) + 1L,
          desiredReason = nextReason,
          policyTimeMinutes = cleanMinutes,
          policyQuotaMb = cleanQuota,
          expiresAtMs = nextExpiresAt,
          quotaStartBytes = nextStartBytes,
          lastRawCounterBytes = currentTotalBytes ?: base.lastRawCounterBytes,
          lastKnownTotalBytes = currentTotalBytes ?: base.lastKnownTotalBytes,
          accumulatedBytesBeforeReset = nextAccumulated,
          isExpired = if (enabled) false else base.isExpired,
          expiredReason = if (enabled) null else base.expiredReason,
          updatedAtMs = nowMs,
        )

      return if (enabled) {
        evaluateExpiration(tentative, nowMs).let { evaluated ->
          if (isUnrelatedManualPause && !evaluated.isExpired) {
            evaluated.copy(
              desiredSharing = SharingAuthState.PAUSED,
              policyMode = ClientPolicyMode.PAUSED,
              desiredReason = base.desiredReason,
            )
          } else {
            evaluated
          }
        }
      } else {
        tentative
      }
    }

    fun applyResetUsageBaseline(
      existing: ClientPolicyRecord?,
      mac: String,
      label: String,
      currentTotalBytes: Long?,
      nowMs: Long = System.currentTimeMillis(),
    ): ClientPolicyRecord {
      val base = existing ?: ClientPolicyRecord(mac = mac.lowercase(), label = label, policyVersion = 0L)
      val anchorBytes = currentTotalBytes ?: base.lastRawCounterBytes ?: base.lastKnownTotalBytes ?: 0L
      val wasQuotaExpired = base.isExpired && base.desiredReason == "quota_exhausted"
      val clearedTentative =
        base.copy(
          label = label.ifBlank { base.label },
          policyVersion = base.policyVersion.coerceAtLeast(0L) + 1L,
          quotaStartBytes = anchorBytes,
          lastRawCounterBytes = currentTotalBytes ?: base.lastRawCounterBytes ?: anchorBytes,
          lastKnownTotalBytes = currentTotalBytes ?: base.lastKnownTotalBytes ?: anchorBytes,
          accumulatedBytesBeforeReset = 0L,
          counterResetCount = 0,
          isExpired = if (wasQuotaExpired) false else base.isExpired,
          expiredReason = if (wasQuotaExpired) null else base.expiredReason,
          desiredSharing = if (wasQuotaExpired) SharingAuthState.ACTIVE else base.desiredSharing,
          policyMode = if (wasQuotaExpired) ClientPolicyMode.ALLOW else base.policyMode,
          desiredReason = if (wasQuotaExpired) "baseline_reset" else base.desiredReason,
          updatedAtMs = nowMs,
        )
      return evaluateExpiration(clearedTentative, nowMs)
    }

    fun applyResetPolicy(
      existing: ClientPolicyRecord?,
      mac: String,
      label: String,
      currentTotalBytes: Long?,
      nowMs: Long = System.currentTimeMillis(),
    ): ClientPolicyRecord {
      val base = existing ?: ClientPolicyRecord(mac = mac.lowercase(), label = label, policyVersion = 0L)
      val keepManualPause =
        base.desiredSharing == SharingAuthState.PAUSED &&
          !base.isExpired &&
          (base.desiredReason == "manual_pause" || base.desiredReason == "rest_pause")
      val anchorBytes = currentTotalBytes ?: base.lastRawCounterBytes ?: base.lastKnownTotalBytes
      return base.copy(
        label = label.ifBlank { base.label },
        desiredSharing = if (keepManualPause) SharingAuthState.PAUSED else SharingAuthState.ACTIVE,
        policyMode = if (keepManualPause) ClientPolicyMode.PAUSED else ClientPolicyMode.DEFAULT,
        policyVersion = base.policyVersion.coerceAtLeast(0L) + 1L,
        desiredReason = if (keepManualPause) base.desiredReason else "policy_reset",
        policyTimeMinutes = null,
        policyQuotaMb = null,
        bonusCreditMinutes = 0,
        bonusCreditMb = 0L,
        expiresAtMs = null,
        quotaStartBytes = base.quotaStartBytes ?: anchorBytes,
        lastRawCounterBytes = currentTotalBytes ?: base.lastRawCounterBytes,
        lastKnownTotalBytes = currentTotalBytes ?: base.lastKnownTotalBytes,
        isExpired = false,
        expiredReason = null,
        updatedAtMs = nowMs,
      )
    }

    fun applyConfiguredLimits(
      existing: ClientPolicyRecord?,
      mac: String,
      label: String,
      timeLimitMinutes: Int?,
      dataQuotaMb: Long?,
      currentTotalBytes: Long?,
      nowMs: Long = System.currentTimeMillis(),
    ): ClientPolicyRecord =
      applyPutPolicy(
        existing = existing,
        mac = mac,
        label = label,
        quotaMb = dataQuotaMb,
        timeMinutes = timeLimitMinutes,
        enabled = true,
        currentTotalBytes = currentTotalBytes,
        reason = "limits_configured",
        nowMs = nowMs,
      )

    /**
     * Grants additive data/time credits (`POST /api/v1/clients/{mac}/credits` or `+ Credits`).
     * Never overwrites `policyQuotaMb` or `policyTimeMinutes`.
     */
    fun grantCredits(
      existing: ClientPolicyRecord?,
      mac: String,
      label: String,
      addDataMb: Long?,
      addTimeMinutes: Int?,
      currentTotalBytes: Long?,
      reason: String = "credits_granted",
      nowMs: Long = System.currentTimeMillis(),
    ): ClientPolicyRecord {
      val base = existing ?: ClientPolicyRecord(mac = mac.lowercase(), label = label, policyVersion = 0L)
      val cleanAddMin = addTimeMinutes?.takeIf { it > 0 } ?: 0
      val cleanAddMb = addDataMb?.takeIf { it > 0L } ?: 0L

      val nextBonusMin = base.bonusCreditMinutes.coerceAtLeast(0) + cleanAddMin
      val nextBonusMb = base.bonusCreditMb.coerceAtLeast(0L) + cleanAddMb

      val nextExpiresAt =
        if (cleanAddMin > 0) {
          val anchor =
            if (!base.isExpired && base.expiresAtMs != null && base.expiresAtMs > nowMs) {
              base.expiresAtMs
            } else {
              nowMs
            }
          anchor + cleanAddMin * 60_000L
        } else {
          if (base.isExpired) null else base.expiresAtMs
        }

      val anchorBytes = currentTotalBytes ?: base.lastRawCounterBytes ?: base.lastKnownTotalBytes
      val nextStartBytes = base.quotaStartBytes ?: anchorBytes ?: 0L

      return base.copy(
        label = label.ifBlank { base.label },
        desiredSharing = SharingAuthState.ACTIVE,
        policyMode = ClientPolicyMode.ALLOW,
        policyVersion = base.policyVersion.coerceAtLeast(0L) + 1L,
        desiredReason = reason,
        bonusCreditMinutes = nextBonusMin,
        bonusCreditMb = nextBonusMb,
        expiresAtMs = nextExpiresAt,
        quotaStartBytes = nextStartBytes,
        lastRawCounterBytes = currentTotalBytes ?: base.lastRawCounterBytes,
        lastKnownTotalBytes = currentTotalBytes ?: base.lastKnownTotalBytes,
        isExpired = false,
        expiredReason = null,
        creditRenewalCount = base.creditRenewalCount + 1,
        updatedAtMs = nowMs,
      )
    }

    fun renewCredits(
      existing: ClientPolicyRecord?,
      mac: String,
      label: String,
      addMinutes: Int?,
      addQuotaMb: Long?,
      currentTotalBytes: Long?,
      nowMs: Long = System.currentTimeMillis(),
    ): ClientPolicyRecord =
      grantCredits(
        existing = existing,
        mac = mac,
        label = label,
        addDataMb = addQuotaMb,
        addTimeMinutes = addMinutes,
        currentTotalBytes = currentTotalBytes,
        reason = "credits_renewed",
        nowMs = nowMs,
      )

    internal fun parsePoliciesJson(raw: String): Map<String, ClientPolicyRecord> {
      val obj = runCatching { JSONObject(raw) }.getOrNull() ?: return emptyMap()
      val map = LinkedHashMap<String, ClientPolicyRecord>()
      obj.keys().forEach { key ->
        val item = obj.optJSONObject(key) ?: return@forEach
        val norm = key.trim().lowercase()
        val modeName = item.optString("policyMode", ClientPolicyMode.DEFAULT.name)
        val rawMode = ClientPolicyMode.entries.firstOrNull { it.name == modeName } ?: ClientPolicyMode.DEFAULT
        val migratedMode = if (rawMode == ClientPolicyMode.BLOCKED) ClientPolicyMode.DEFAULT else rawMode
        val sharingName = item.optString("desiredSharing", "")
        val sharing =
          SharingAuthState.entries.firstOrNull { it.name == sharingName }
            ?: if (migratedMode == ClientPolicyMode.PAUSED) SharingAuthState.PAUSED else SharingAuthState.ACTIVE
        val version = item.optLong("policyVersion", 1L).coerceAtLeast(1L)
        val reason = item.optString("desiredReason", "default").ifBlank { "default" }

        // Support migrating legacy `timeLimitMinutes` / `dataQuotaMb` keys
        val pTime =
          when {
            !item.isNull("policyTimeMinutes") -> item.optInt("policyTimeMinutes")
            !item.isNull("timeLimitMinutes") -> item.optInt("timeLimitMinutes")
            else -> null
          }
        val pQuota =
          when {
            !item.isNull("policyQuotaMb") -> item.optLong("policyQuotaMb")
            !item.isNull("dataQuotaMb") -> item.optLong("dataQuotaMb")
            else -> null
          }

        map[norm] =
          ClientPolicyRecord(
            mac = norm,
            label = item.optString("label", ""),
            detectedName = item.optString("detectedName", "").takeIf { it.isNotBlank() && it != "null" },
            desiredSharing = sharing,
            policyVersion = version,
            desiredReason = reason,
            policyMode = migratedMode,
            policyTimeMinutes = pTime,
            policyQuotaMb = pQuota,
            bonusCreditMinutes = item.optInt("bonusCreditMinutes", 0).coerceAtLeast(0),
            bonusCreditMb = item.optLong("bonusCreditMb", 0L).coerceAtLeast(0L),
            expiresAtMs = if (item.isNull("expiresAtMs")) null else item.optLong("expiresAtMs"),
            quotaStartBytes = if (item.isNull("quotaStartBytes")) null else item.optLong("quotaStartBytes"),
            lastKnownTotalBytes = if (item.isNull("lastKnownTotalBytes")) null else item.optLong("lastKnownTotalBytes"),
            accumulatedBytesBeforeReset = item.optLong("accumulatedBytesBeforeReset", 0L).coerceAtLeast(0L),
            lastRawCounterBytes = if (item.isNull("lastRawCounterBytes")) null else item.optLong("lastRawCounterBytes"),
            counterResetCount = item.optInt("counterResetCount", 0).coerceAtLeast(0),
            isExpired = item.optBoolean("isExpired", false),
            expiredReason = item.optString("expiredReason", "").takeIf { it.isNotBlank() && it != "null" },
            creditRenewalCount = item.optInt("creditRenewalCount", 0),
            updatedAtMs = item.optLong("updatedAtMs", 0L),
          )
      }
      return map
    }

    internal fun serializePoliciesJson(map: Map<String, ClientPolicyRecord>): String {
      val root = JSONObject()
      map.forEach { (mac, rec) ->
        root.put(
          mac,
          JSONObject()
            .put("mac", rec.mac)
            .put("label", rec.label)
            .put("detectedName", rec.detectedName ?: JSONObject.NULL)
            .put("desiredSharing", rec.desiredSharing.name)
            .put("policyVersion", rec.policyVersion)
            .put("desiredReason", rec.desiredReason)
            .put("policyMode", rec.policyMode.name)
            .put("policyTimeMinutes", rec.policyTimeMinutes ?: JSONObject.NULL)
            .put("policyQuotaMb", rec.policyQuotaMb ?: JSONObject.NULL)
            .put("bonusCreditMinutes", rec.bonusCreditMinutes)
            .put("bonusCreditMb", rec.bonusCreditMb)
            .put("expiresAtMs", rec.expiresAtMs ?: JSONObject.NULL)
            .put("quotaStartBytes", rec.quotaStartBytes ?: JSONObject.NULL)
            .put("lastKnownTotalBytes", rec.lastKnownTotalBytes ?: JSONObject.NULL)
            .put("accumulatedBytesBeforeReset", rec.accumulatedBytesBeforeReset)
            .put("lastRawCounterBytes", rec.lastRawCounterBytes ?: JSONObject.NULL)
            .put("counterResetCount", rec.counterResetCount)
            .put("isExpired", rec.isExpired)
            .put("expiredReason", rec.expiredReason ?: JSONObject.NULL)
            .put("creditRenewalCount", rec.creditRenewalCount)
            .put("updatedAtMs", rec.updatedAtMs),
        )
      }
      return root.toString()
    }
  }
}
