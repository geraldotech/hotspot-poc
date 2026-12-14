package com.example.data

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.first
import org.json.JSONObject

private val Context.hotspotPocDataStore: DataStore<Preferences> by preferencesDataStore(
  name = "hotspot_poc_store"
)

data class StoredConfigBackup(
  val rawJson: String,
  val configHash: String,
  val savedAtMs: Long,
)

class ConfigBackupStore(private val context: Context) {

  private val keyBackupJson = stringPreferencesKey("softap_backup_json")
  private val keyBackupHash = stringPreferencesKey("softap_backup_hash")
  private val keyBackupTs = longPreferencesKey("softap_backup_ts")
  private val keyClientLabels = stringPreferencesKey("client_labels_json")
  private val keyGlobalQuotaRaw = longPreferencesKey("global_quota_original_raw")

  suspend fun getBackup(): StoredConfigBackup? {
    val prefs = context.hotspotPocDataStore.data.first()
    val raw = prefs[keyBackupJson] ?: return null
    val hash = prefs[keyBackupHash] ?: "unknown"
    val ts = prefs[keyBackupTs] ?: 0L
    return StoredConfigBackup(raw, hash, ts)
  }

  suspend fun saveBackupIfAbsent(rawJson: String, configHash: String): StoredConfigBackup {
    val existing = getBackup()
    if (existing != null) return existing
    val now = System.currentTimeMillis()
    context.hotspotPocDataStore.edit { prefs ->
      prefs[keyBackupJson] = rawJson
      prefs[keyBackupHash] = configHash
      prefs[keyBackupTs] = now
    }
    return StoredConfigBackup(rawJson, configHash, now)
  }

  suspend fun overwriteBackup(rawJson: String, configHash: String): StoredConfigBackup {
    val now = System.currentTimeMillis()
    context.hotspotPocDataStore.edit { prefs ->
      prefs[keyBackupJson] = rawJson
      prefs[keyBackupHash] = configHash
      prefs[keyBackupTs] = now
    }
    return StoredConfigBackup(rawJson, configHash, now)
  }

  suspend fun clearBackup() {
    context.hotspotPocDataStore.edit { prefs ->
      prefs.remove(keyBackupJson)
      prefs.remove(keyBackupHash)
      prefs.remove(keyBackupTs)
    }
  }

  suspend fun getOriginalGlobalQuotaRaw(): Long? {
    val prefs = context.hotspotPocDataStore.data.first()
    return prefs[keyGlobalQuotaRaw]
  }

  suspend fun saveOriginalGlobalQuotaIfAbsent(raw: Long): Long {
    val existing = getOriginalGlobalQuotaRaw()
    if (existing != null) return existing
    context.hotspotPocDataStore.edit { prefs ->
      prefs[keyGlobalQuotaRaw] = raw
    }
    return raw
  }

  suspend fun clearGlobalQuotaBackup() {
    context.hotspotPocDataStore.edit { prefs ->
      prefs.remove(keyGlobalQuotaRaw)
    }
  }

  suspend fun getClientLabels(): Map<String, String> {
    val prefs = context.hotspotPocDataStore.data.first()
    val jsonStr = prefs[keyClientLabels] ?: return emptyMap()
    val obj = runCatching { JSONObject(jsonStr) }.getOrNull() ?: return emptyMap()
    val out = mutableMapOf<String, String>()
    obj.keys().forEach { key ->
      out[key.lowercase()] = obj.optString(key, "")
    }
    return out
  }

  suspend fun saveClientLabel(mac: String, label: String) {
    val normalizedMac = mac.trim().lowercase()
    context.hotspotPocDataStore.edit { prefs ->
      val current =
        runCatching { JSONObject(prefs[keyClientLabels] ?: "{}") }.getOrElse { JSONObject() }
      if (label.isBlank()) {
        current.remove(normalizedMac)
      } else {
        current.put(normalizedMac, label.trim().take(64))
      }
      prefs[keyClientLabels] = current.toString()
    }
  }
}
