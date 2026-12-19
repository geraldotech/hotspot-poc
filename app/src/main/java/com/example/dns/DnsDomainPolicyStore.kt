package com.example.dns

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.first
import org.json.JSONArray
import org.json.JSONObject

private val Context.dnsDomainDataStore: DataStore<Preferences> by preferencesDataStore(name = "dns_domain_prefs")

data class PersistedDnsDomainState(
  val schemaVersion: Int = 1,
  val dnsSettings: DnsSettings = DnsSettings(),
  val globalBlockingEnabled: Boolean = false,
  val rules: List<DomainRule> = emptyList(),
  val enforcementMode: DomainEnforcementMode = DomainEnforcementMode.CONFIG_ONLY,
  val testTunOptInConfirmed: Boolean = false,
  val eventLoggingOptIn: Boolean = false,
  val rollbackPending: Boolean = false,
  val previousPreferTestNetworks: Boolean? = null,
)

class DnsDomainPolicyStore(private val context: Context) {

  private object Keys {
    val SCHEMA_VERSION = longPreferencesKey("schema_version")
    val DNS_PRESET = stringPreferencesKey("dns_preset")
    val CUSTOM_PRIMARY_IPV4 = stringPreferencesKey("custom_primary_ipv4")
    val CUSTOM_SECONDARY_IPV4 = stringPreferencesKey("custom_secondary_ipv4")
    val CUSTOM_PRIMARY_IPV6 = stringPreferencesKey("custom_primary_ipv6")
    val CUSTOM_SECONDARY_IPV6 = stringPreferencesKey("custom_secondary_ipv6")
    val DNS_UPDATED_AT_MS = longPreferencesKey("dns_updated_at_ms")
    val GLOBAL_BLOCKING_ENABLED = booleanPreferencesKey("global_blocking_enabled")
    val RULES_JSON = stringPreferencesKey("rules_json")
    val ENFORCEMENT_MODE = stringPreferencesKey("enforcement_mode")
    val TEST_TUN_OPT_IN = booleanPreferencesKey("test_tun_opt_in")
    val EVENT_LOGGING_OPT_IN = booleanPreferencesKey("event_logging_opt_in")
    val ROLLBACK_PENDING = booleanPreferencesKey("rollback_pending")
    val PREV_PREFER_TEST_NET = stringPreferencesKey("prev_prefer_test_net")
  }

  suspend fun loadState(): PersistedDnsDomainState {
    val prefs = context.dnsDomainDataStore.data.first()
    val preset = DnsPreset.fromWire(prefs[Keys.DNS_PRESET]) ?: DnsPreset.SYSTEM
    val dnsSettings =
      DnsSettings(
        preset = preset,
        customPrimaryIpv4 = prefs[Keys.CUSTOM_PRIMARY_IPV4].orEmpty(),
        customSecondaryIpv4 = prefs[Keys.CUSTOM_SECONDARY_IPV4].orEmpty(),
        customPrimaryIpv6 = prefs[Keys.CUSTOM_PRIMARY_IPV6].orEmpty(),
        customSecondaryIpv6 = prefs[Keys.CUSTOM_SECONDARY_IPV6].orEmpty(),
        updatedAtMs = prefs[Keys.DNS_UPDATED_AT_MS] ?: 0L,
      )
    val rules = deserializeRules(prefs[Keys.RULES_JSON])
    val mode = DomainEnforcementMode.fromWire(prefs[Keys.ENFORCEMENT_MODE]) ?: DomainEnforcementMode.CONFIG_ONLY
    val prevPrefer =
      when (prefs[Keys.PREV_PREFER_TEST_NET]) {
        "true" -> true
        "false" -> false
        else -> null
      }
    return PersistedDnsDomainState(
      schemaVersion = (prefs[Keys.SCHEMA_VERSION] ?: 1L).toInt(),
      dnsSettings = dnsSettings,
      globalBlockingEnabled = prefs[Keys.GLOBAL_BLOCKING_ENABLED] ?: false,
      rules = rules,
      enforcementMode = mode,
      testTunOptInConfirmed = prefs[Keys.TEST_TUN_OPT_IN] ?: false,
      eventLoggingOptIn = prefs[Keys.EVENT_LOGGING_OPT_IN] ?: false,
      rollbackPending = prefs[Keys.ROLLBACK_PENDING] ?: false,
      previousPreferTestNetworks = prevPrefer,
    )
  }

  suspend fun saveDnsSettings(settings: DnsSettings) {
    context.dnsDomainDataStore.edit { prefs ->
      prefs[Keys.SCHEMA_VERSION] = 1L
      prefs[Keys.DNS_PRESET] = settings.preset.wireName
      prefs[Keys.CUSTOM_PRIMARY_IPV4] = settings.customPrimaryIpv4
      prefs[Keys.CUSTOM_SECONDARY_IPV4] = settings.customSecondaryIpv4
      prefs[Keys.CUSTOM_PRIMARY_IPV6] = settings.customPrimaryIpv6
      prefs[Keys.CUSTOM_SECONDARY_IPV6] = settings.customSecondaryIpv6
      prefs[Keys.DNS_UPDATED_AT_MS] = settings.updatedAtMs
    }
  }

  suspend fun saveDomainSnapshot(globalEnabled: Boolean, rules: List<DomainRule>) {
    val serialized = serializeRules(rules)
    context.dnsDomainDataStore.edit { prefs ->
      prefs[Keys.SCHEMA_VERSION] = 1L
      prefs[Keys.GLOBAL_BLOCKING_ENABLED] = globalEnabled
      prefs[Keys.RULES_JSON] = serialized
    }
  }

  suspend fun saveEnforcementPreferences(
    mode: DomainEnforcementMode,
    testTunOptInConfirmed: Boolean,
    eventLoggingOptIn: Boolean,
  ) {
    context.dnsDomainDataStore.edit { prefs ->
      prefs[Keys.ENFORCEMENT_MODE] = mode.wireName
      prefs[Keys.TEST_TUN_OPT_IN] = testTunOptInConfirmed
      prefs[Keys.EVENT_LOGGING_OPT_IN] = eventLoggingOptIn
    }
  }

  suspend fun saveRollbackJournal(pending: Boolean, previousPreferTestNetworks: Boolean?) {
    context.dnsDomainDataStore.edit { prefs ->
      prefs[Keys.ROLLBACK_PENDING] = pending
      if (previousPreferTestNetworks == null) {
        prefs.remove(Keys.PREV_PREFER_TEST_NET)
      } else {
        prefs[Keys.PREV_PREFER_TEST_NET] = previousPreferTestNetworks.toString()
      }
    }
  }

  companion object {
    fun serializeRules(rules: List<DomainRule>): String {
      val arr = JSONArray()
      rules.forEach { r ->
        arr.put(
          JSONObject()
            .put("id", r.id)
            .put("normalized_domain", r.normalizedDomain)
            .put("display_domain", r.displayDomain)
            .put("match_mode", r.matchMode.wireName)
            .put("scope", r.scope.wireName)
            .put("client_mac", r.clientMac ?: JSONObject.NULL)
            .put("enabled", r.enabled)
            .put("created_at_ms", r.createdAtMs)
            .put("updated_at_ms", r.updatedAtMs)
            .put("last_matched_at_ms", r.lastMatchedAtMs ?: JSONObject.NULL)
            .put("last_match_outcome", r.lastMatchOutcome ?: JSONObject.NULL),
        )
      }
      return arr.toString()
    }

    fun deserializeRules(rawJson: String?): List<DomainRule> {
      if (rawJson.isNullOrBlank()) return emptyList()
      return runCatching {
        val arr = JSONArray(rawJson)
        buildList {
          for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            val norm = obj.optString("normalized_domain", "").trim()
            if (norm.isEmpty()) continue
            val mode = DomainMatchMode.fromWire(obj.optString("match_mode")) ?: DomainMatchMode.INCLUDE_SUBDOMAINS
            val scope = DomainRuleScope.fromWire(obj.optString("scope")) ?: DomainRuleScope.GLOBAL
            val mac = obj.optString("client_mac", "").takeIf { it.isNotBlank() && it != "null" }
            val id =
              obj.optString("id", "").takeIf { it.isNotBlank() }
                ?: DomainNormalizer.stableRuleId(norm, mode, scope, mac)
            add(
              DomainRule(
                id = id,
                normalizedDomain = norm,
                displayDomain = obj.optString("display_domain", norm).ifBlank { norm },
                matchMode = mode,
                scope = scope,
                clientMac = mac,
                enabled = obj.optBoolean("enabled", true),
                createdAtMs = obj.optLong("created_at_ms", 0L),
                updatedAtMs = obj.optLong("updated_at_ms", 0L),
                lastMatchedAtMs = if (obj.isNull("last_matched_at_ms")) null else obj.optLong("last_matched_at_ms"),
                lastMatchOutcome = obj.optString("last_match_outcome", "").takeIf { it.isNotBlank() && it != "null" },
              ),
            )
          }
        }
      }.getOrDefault(emptyList())
    }
  }
}
