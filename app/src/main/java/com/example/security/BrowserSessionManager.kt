package com.example.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.model.ApprovedBrowserSession
import com.example.model.PairingStatus
import com.example.model.PendingBrowserPairing
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject

private val Context.browserSessionDataStore: DataStore<Preferences> by preferencesDataStore(
  name = "hotspot_browser_session_store"
)

interface SessionStorageCipher {
  fun encrypt(plain: String): Pair<String, String>?
  fun decrypt(encB64: String, ivB64: String): String?
}

class AndroidKeystoreSessionCipher : SessionStorageCipher {
  private fun getOrCreateKeystoreSecretKey(): SecretKey? =
    runCatching {
      val ks = KeyStore.getInstance("AndroidKeyStore")
      ks.load(null)
      val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
      if (existing != null) return@runCatching existing
      val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
      keyGen.init(
        KeyGenParameterSpec.Builder(
          KEY_ALIAS,
          KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
          .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
          .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
          .setKeySize(256)
          .build(),
      )
      keyGen.generateKey()
    }.getOrNull()

  override fun encrypt(plain: String): Pair<String, String>? =
    runCatching {
      val key = getOrCreateKeystoreSecretKey() ?: return@runCatching null
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.ENCRYPT_MODE, key)
      val cipherBytes = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
      val encB64 = Base64.encodeToString(cipherBytes, Base64.NO_WRAP)
      val ivB64 = Base64.encodeToString(cipher.iv, Base64.NO_WRAP)
      encB64 to ivB64
    }.getOrNull()

  override fun decrypt(encB64: String, ivB64: String): String? =
    runCatching {
      val key = getOrCreateKeystoreSecretKey() ?: return@runCatching null
      val cipherBytes = Base64.decode(encB64, Base64.NO_WRAP)
      val iv = Base64.decode(ivB64, Base64.NO_WRAP)
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
      String(cipher.doFinal(cipherBytes), Charsets.UTF_8)
    }.getOrNull()

  companion object {
    private const val KEY_ALIAS = "HotspotBrowserSessionAesKey"
  }
}

data class BrowserSessionUiSnapshot(
  val pendingPairings: List<PendingBrowserPairing> = emptyList(),
  val activeSessions: List<ApprovedBrowserSession> = emptyList(),
  val sessionPersistenceMode: String = BrowserSessionManager.MODE_KEYSTORE,
)

data class PairingRequestCreated(
  val pairId: String,
  val pairSecret: String,
  val verificationCode: String,
  val browserLabel: String,
  val expiresAtMs: Long,
)

sealed interface PairingClaimOutcome {
  data class Pending(val expiresAtMs: Long, val remainingSeconds: Long) : PairingClaimOutcome
  data object Denied : PairingClaimOutcome
  data object ExpiredOrUnknown : PairingClaimOutcome
  data object UnauthorizedClaim : PairingClaimOutcome
  data class ApprovedIssued(
    val sessionId: String,
    val rawCookieToken: String,
    val csrfToken: String,
    val browserLabel: String,
    val expiresAtMs: Long,
    val ttlSeconds: Long,
  ) : PairingClaimOutcome
}

data class VerifiedBrowserSession(
  val sessionId: String,
  val browserLabel: String,
  val remoteIp: String,
  val csrfToken: String,
  val createdAtMs: Long,
  val expiresAtMs: Long,
)

/**
 * Manages explicit user-approved browser pairing and short-lived revocable browser sessions.
 *
 * Security design:
 * - Hotspot/LAN association NEVER grants automatic authorization.
 * - `pairSecret` protects pairing completion so another LAN observer knowing only `pairId`
 *   cannot hijack an approved pairing before the originating browser claims it.
 * - Session cookies (`ghs_...`, 256-bit random) are verified via SHA-256 + `MessageDigest.isEqual`;
 *   only SHA-256 hashes and per-session CSRF tokens are persisted when encrypted by Android Keystore
 *   AES-256-GCM. If Keystore is unavailable, persistence fails closed to process-memory only and
 *   never writes plaintext/Base64 session secrets to disk.
 */
class BrowserSessionManager(
  private val context: Context,
  private val sessionTtlMs: Long = DEFAULT_SESSION_TTL_MS,
  private val pairingTtlMs: Long = DEFAULT_PAIRING_TTL_MS,
  private val clockMs: () -> Long = { System.currentTimeMillis() },
  private val storageCipher: SessionStorageCipher = AndroidKeystoreSessionCipher(),
) {

  private data class InternalPairing(
    val pairId: String,
    val pairSecretHashBytes: ByteArray,
    val verificationCode: String,
    val browserLabel: String,
    val remoteIp: String,
    val userAgentSummary: String,
    val createdAtMs: Long,
    val expiresAtMs: Long,
    var status: PairingStatus = PairingStatus.PENDING,
  )

  private data class InternalSession(
    val sessionId: String,
    val cookieHashBytes: ByteArray,
    val csrfToken: String,
    val browserLabel: String,
    val remoteIp: String,
    val userAgentSummary: String,
    val createdAtMs: Long,
    val expiresAtMs: Long,
    var lastSeenAtMs: Long,
  )

  private val mutex = Mutex()
  private val random = SecureRandom()

  private val keyEncryptedBlob = stringPreferencesKey("enc_sessions_b64")
  private val keyIvB64 = stringPreferencesKey("enc_sessions_iv_b64")
  private val keyLegacyPlainFallbackB64 = stringPreferencesKey("fallback_sessions_b64")
  private val keyKeystoreBacked = booleanPreferencesKey("sessions_keystore_backed")

  private val pairings = LinkedHashMap<String, InternalPairing>()
  private val sessions = LinkedHashMap<String, InternalSession>()
  private var loaded = false
  private var lastPersistLastSeenMs = 0L

  @Volatile
  var isKeystoreBacked: Boolean = false
    private set

  val sessionPersistenceMode: String
    get() = if (isKeystoreBacked) MODE_KEYSTORE else MODE_IN_MEMORY_ONLY

  private val _uiSnapshot = MutableStateFlow(BrowserSessionUiSnapshot())
  val uiSnapshot: StateFlow<BrowserSessionUiSnapshot> = _uiSnapshot.asStateFlow()

  suspend fun ensureLoaded(): BrowserSessionUiSnapshot = mutex.withLock {
    loadIfNeededLocked()
    pruneExpiredLocked(persistIfChanged = true)
    publishSnapshotLocked()
  }

  suspend fun requestPairing(
    remoteIp: String,
    userAgent: String?,
    requestedLabel: String?,
  ): PairingRequestCreated = mutex.withLock {
    loadIfNeededLocked()
    val now = clockMs()
    pruneExpiredLocked(persistIfChanged = false, now = now)

    while (pairings.size >= MAX_PENDING_PAIRINGS) {
      val oldestKey = pairings.keys.firstOrNull() ?: break
      pairings.remove(oldestKey)
    }

    val uaSummary = summarizeUserAgent(userAgent)
    val cleanLabel =
      requestedLabel
        ?.replace(Regex("[\\r\\n\\t]+"), " ")
        ?.trim()
        ?.take(48)
        ?.takeIf { it.isNotEmpty() }
        ?: uaSummary

    val pairId = "pair_" + randomHex(8)
    val pairSecret = "ghp_" + randomBase64Url(24)
    val codeInt = random.nextInt(1_000_000)
    val verificationCode = "%06d".format(codeInt)
    val expiresAt = now + pairingTtlMs

    pairings[pairId] =
      InternalPairing(
        pairId = pairId,
        pairSecretHashBytes = sha256(pairSecret),
        verificationCode = verificationCode,
        browserLabel = cleanLabel,
        remoteIp = remoteIp,
        userAgentSummary = uaSummary,
        createdAtMs = now,
        expiresAtMs = expiresAt,
        status = PairingStatus.PENDING,
      )
    publishSnapshotLocked()

    PairingRequestCreated(
      pairId = pairId,
      pairSecret = pairSecret,
      verificationCode = verificationCode,
      browserLabel = cleanLabel,
      expiresAtMs = expiresAt,
    )
  }

  suspend fun approvePairing(pairId: String): ApprovedBrowserSession? {
    // Marks the pairing as APPROVED; session is minted atomically when browser claims with pairSecret.
    return mutex.withLock {
      loadIfNeededLocked()
      val now = clockMs()
      pruneExpiredLocked(persistIfChanged = false, now = now)
      val rec = pairings[pairId] ?: return@withLock null
      if (now >= rec.expiresAtMs) {
        pairings.remove(pairId)
        publishSnapshotLocked()
        return@withLock null
      }
      rec.status = PairingStatus.APPROVED
      publishSnapshotLocked()
      ApprovedBrowserSession(
        sessionId = rec.pairId,
        browserLabel = rec.browserLabel,
        remoteIp = rec.remoteIp,
        userAgentSummary = rec.userAgentSummary,
        createdAtMs = now,
        expiresAtMs = now + sessionTtlMs,
        lastSeenAtMs = now,
      )
    }
  }

  suspend fun denyPairing(pairId: String): Boolean = mutex.withLock {
    loadIfNeededLocked()
    val rec = pairings[pairId] ?: return@withLock false
    rec.status = PairingStatus.DENIED
    publishSnapshotLocked()
    true
  }

  suspend fun claimPairing(
    pairId: String,
    pairSecret: String,
    remoteIp: String,
  ): PairingClaimOutcome = mutex.withLock {
    loadIfNeededLocked()
    val now = clockMs()
    val rec = pairings[pairId] ?: return@withLock PairingClaimOutcome.ExpiredOrUnknown
    if (now >= rec.expiresAtMs) {
      pairings.remove(pairId)
      publishSnapshotLocked()
      return@withLock PairingClaimOutcome.ExpiredOrUnknown
    }

    val presentedHash = sha256(pairSecret)
    if (!MessageDigest.isEqual(rec.pairSecretHashBytes, presentedHash) || rec.remoteIp != remoteIp) {
      return@withLock PairingClaimOutcome.UnauthorizedClaim
    }

    when (rec.status) {
      PairingStatus.PENDING -> {
        val remSec = ((rec.expiresAtMs - now) / 1000L).coerceAtLeast(1L)
        PairingClaimOutcome.Pending(rec.expiresAtMs, remSec)
      }
      PairingStatus.DENIED -> {
        pairings.remove(pairId)
        publishSnapshotLocked()
        PairingClaimOutcome.Denied
      }
      PairingStatus.EXPIRED -> {
        pairings.remove(pairId)
        publishSnapshotLocked()
        PairingClaimOutcome.ExpiredOrUnknown
      }
      PairingStatus.APPROVED -> {
        pairings.remove(pairId)
        while (sessions.size >= MAX_ACTIVE_SESSIONS) {
          val oldest = sessions.keys.firstOrNull() ?: break
          sessions.remove(oldest)
        }
        val sessionId = "sess_" + randomHex(6)
        val rawCookie = "ghs_" + randomBase64Url(32)
        val csrfToken = "ghc_" + randomBase64Url(24)
        val expiresAt = now + sessionTtlMs
        val sess =
          InternalSession(
            sessionId = sessionId,
            cookieHashBytes = sha256(rawCookie),
            csrfToken = csrfToken,
            browserLabel = rec.browserLabel,
            remoteIp = rec.remoteIp,
            userAgentSummary = rec.userAgentSummary,
            createdAtMs = now,
            expiresAtMs = expiresAt,
            lastSeenAtMs = now,
          )
        sessions[sessionId] = sess
        persistSessionsLocked()
        publishSnapshotLocked()
        PairingClaimOutcome.ApprovedIssued(
          sessionId = sessionId,
          rawCookieToken = rawCookie,
          csrfToken = csrfToken,
          browserLabel = rec.browserLabel,
          expiresAtMs = expiresAt,
          ttlSeconds = (sessionTtlMs / 1000L).coerceAtLeast(60L),
        )
      }
    }
  }

  suspend fun issueDirectSession(
    remoteIp: String,
    userAgent: String?,
    requestedLabel: String?,
  ): PairingClaimOutcome.ApprovedIssued = mutex.withLock {
    loadIfNeededLocked()
    val now = clockMs()
    pruneExpiredLocked(persistIfChanged = false, now = now)
    while (sessions.size >= MAX_ACTIVE_SESSIONS) {
      val oldest = sessions.keys.firstOrNull() ?: break
      sessions.remove(oldest)
    }
    val uaSummary = summarizeUserAgent(userAgent)
    val cleanLabel =
      requestedLabel
        ?.replace(Regex("[\\r\\n\\t]+"), " ")
        ?.trim()
        ?.take(48)
        ?.takeIf { it.isNotEmpty() }
        ?: uaSummary
    val sessionId = "sess_" + randomHex(6)
    val rawCookie = "ghs_" + randomBase64Url(32)
    val csrfToken = "ghc_" + randomBase64Url(24)
    val expiresAt = now + sessionTtlMs
    val sess =
      InternalSession(
        sessionId = sessionId,
        cookieHashBytes = sha256(rawCookie),
        csrfToken = csrfToken,
        browserLabel = cleanLabel,
        remoteIp = remoteIp,
        userAgentSummary = uaSummary,
        createdAtMs = now,
        expiresAtMs = expiresAt,
        lastSeenAtMs = now,
      )
    sessions[sessionId] = sess
    persistSessionsLocked()
    publishSnapshotLocked()
    PairingClaimOutcome.ApprovedIssued(
      sessionId = sessionId,
      rawCookieToken = rawCookie,
      csrfToken = csrfToken,
      browserLabel = cleanLabel,
      expiresAtMs = expiresAt,
      ttlSeconds = (sessionTtlMs / 1000L).coerceAtLeast(60L),
    )
  }

  suspend fun verifySessionCookie(rawCookieToken: String?): VerifiedBrowserSession? {
    if (rawCookieToken.isNullOrBlank()) return null
    val presentedHash = sha256(rawCookieToken.trim())
    return mutex.withLock {
      loadIfNeededLocked()
      val now = clockMs()
      var changed = pruneExpiredLocked(persistIfChanged = false, now = now)
      val matched =
        sessions.values.firstOrNull { MessageDigest.isEqual(it.cookieHashBytes, presentedHash) }
      if (matched == null) {
        if (changed) {
          persistSessionsLocked()
          publishSnapshotLocked()
        }
        return@withLock null
      }
      if (now >= matched.expiresAtMs) {
        sessions.remove(matched.sessionId)
        persistSessionsLocked()
        publishSnapshotLocked()
        return@withLock null
      }
      matched.lastSeenAtMs = now
      if (changed || now - lastPersistLastSeenMs > 30_000L) {
        lastPersistLastSeenMs = now
        persistSessionsLocked()
      }
      publishSnapshotLocked()
      VerifiedBrowserSession(
        sessionId = matched.sessionId,
        browserLabel = matched.browserLabel,
        remoteIp = matched.remoteIp,
        csrfToken = matched.csrfToken,
        createdAtMs = matched.createdAtMs,
        expiresAtMs = matched.expiresAtMs,
      )
    }
  }

  fun verifyCsrfToken(session: VerifiedBrowserSession, presentedCsrf: String?): Boolean {
    if (presentedCsrf.isNullOrBlank()) return false
    val a = sha256(session.csrfToken)
    val b = sha256(presentedCsrf.trim())
    return MessageDigest.isEqual(a, b)
  }

  suspend fun revokeSession(sessionId: String): Boolean = mutex.withLock {
    loadIfNeededLocked()
    val removed = sessions.remove(sessionId) != null
    if (removed) {
      persistSessionsLocked()
      publishSnapshotLocked()
    }
    removed
  }

  suspend fun revokeAllSessions(): Int = mutex.withLock {
    loadIfNeededLocked()
    val count = sessions.size + pairings.size
    sessions.clear()
    pairings.clear()
    persistSessionsLocked()
    publishSnapshotLocked()
    count
  }

  suspend fun resetForTests() = mutex.withLock {
    sessions.clear()
    pairings.clear()
    loaded = false
    context.browserSessionDataStore.edit { it.clear() }
    isKeystoreBacked = storageCipher.encrypt("[]") != null
    publishSnapshotLocked()
  }

  internal suspend fun inspectPersistedPreferenceEntriesForTest(): Map<String, String> {
    val prefs = context.browserSessionDataStore.data.first()
    return prefs.asMap().entries.associate { (k, v) -> k.name to v.toString() }
  }

  internal suspend fun seedLegacyFallbackForTest(rawLegacyBase64: String) = mutex.withLock {
    sessions.clear()
    pairings.clear()
    loaded = false
    context.browserSessionDataStore.edit { prefs ->
      prefs.clear()
      prefs[keyLegacyPlainFallbackB64] = rawLegacyBase64
      prefs[keyKeystoreBacked] = false
    }
  }

  private fun pruneExpiredLocked(persistIfChanged: Boolean, now: Long = clockMs()): Boolean {
    val expiredPairings = pairings.entries.filter { now >= it.value.expiresAtMs }.map { it.key }
    expiredPairings.forEach { pairings.remove(it) }

    val expiredSessions = sessions.entries.filter { now >= it.value.expiresAtMs }.map { it.key }
    expiredSessions.forEach { sessions.remove(it) }
    val changed = expiredSessions.isNotEmpty()
    if (changed && persistIfChanged) {
      // Caller handles persistence when appropriate
    }
    return changed
  }

  private fun publishSnapshotLocked(): BrowserSessionUiSnapshot {
    val snap =
      BrowserSessionUiSnapshot(
        pendingPairings =
          pairings.values
            .filter { it.status == PairingStatus.PENDING }
            .map {
              PendingBrowserPairing(
                pairId = it.pairId,
                verificationCode = it.verificationCode,
                browserLabel = it.browserLabel,
                remoteIp = it.remoteIp,
                userAgentSummary = it.userAgentSummary,
                createdAtMs = it.createdAtMs,
                expiresAtMs = it.expiresAtMs,
              )
            },
        activeSessions =
          sessions.values.map {
            ApprovedBrowserSession(
              sessionId = it.sessionId,
              browserLabel = it.browserLabel,
              remoteIp = it.remoteIp,
              userAgentSummary = it.userAgentSummary,
              createdAtMs = it.createdAtMs,
              expiresAtMs = it.expiresAtMs,
              lastSeenAtMs = it.lastSeenAtMs,
            )
          },
        sessionPersistenceMode = sessionPersistenceMode,
      )
    _uiSnapshot.value = snap
    return snap
  }

  private suspend fun loadIfNeededLocked() {
    if (loaded) return
    loaded = true
    val prefs = context.browserSessionDataStore.data.first()
    val enc = prefs[keyEncryptedBlob]
    val iv = prefs[keyIvB64]
    val legacyFallback = prefs[keyLegacyPlainFallbackB64]

    if (enc != null && iv != null) {
      val decrypted = storageCipher.decrypt(enc, iv)
      if (decrypted != null) {
        isKeystoreBacked = true
        parseAndPopulateSessionsLocked(decrypted)
        if (legacyFallback != null) {
          context.browserSessionDataStore.edit { it.remove(keyLegacyPlainFallbackB64) }
        }
        return
      } else {
        // Encrypted blob unreadable/Keystore unavailable: wipe any legacy plaintext and fail closed
        isKeystoreBacked = storageCipher.encrypt("[]") != null
        context.browserSessionDataStore.edit { editPrefs ->
          editPrefs.remove(keyEncryptedBlob)
          editPrefs.remove(keyIvB64)
          editPrefs.remove(keyLegacyPlainFallbackB64)
          editPrefs[keyKeystoreBacked] = isKeystoreBacked
        }
        return
      }
    }

    val cipherAvailable = storageCipher.encrypt("[]") != null
    isKeystoreBacked = cipherAvailable

    if (legacyFallback != null) {
      if (cipherAvailable) {
        val decodedLegacy =
          runCatching { String(Base64.decode(legacyFallback, Base64.NO_WRAP), Charsets.UTF_8) }.getOrNull()
        if (decodedLegacy != null) {
          parseAndPopulateSessionsLocked(decodedLegacy)
        }
        persistSessionsLocked() // Re-encrypts valid sessions & removes fallback_sessions_b64
      } else {
        // Fail closed when Keystore unavailable: wipe legacy plaintext fallback from DataStore
        context.browserSessionDataStore.edit { editPrefs ->
          editPrefs.remove(keyLegacyPlainFallbackB64)
          editPrefs.remove(keyEncryptedBlob)
          editPrefs.remove(keyIvB64)
          editPrefs[keyKeystoreBacked] = false
        }
      }
      return
    }
  }

  private fun parseAndPopulateSessionsLocked(jsonStr: String) {
    val arr = runCatching { JSONArray(jsonStr) }.getOrNull() ?: return
    val now = clockMs()
    for (i in 0 until arr.length()) {
      val obj = arr.optJSONObject(i) ?: continue
      val sid = obj.optString("sessionId", "").takeIf { it.isNotBlank() } ?: continue
      val hashB64 = obj.optString("cookieHashB64", "").takeIf { it.isNotBlank() } ?: continue
      val csrf = obj.optString("csrfToken", "").takeIf { it.isNotBlank() } ?: continue
      val exp = obj.optLong("expiresAtMs", 0L)
      if (now >= exp) continue
      val hashBytes = runCatching { Base64.decode(hashB64, Base64.NO_WRAP) }.getOrNull() ?: continue
      sessions[sid] =
        InternalSession(
          sessionId = sid,
          cookieHashBytes = hashBytes,
          csrfToken = csrf,
          browserLabel = obj.optString("browserLabel", "Browser"),
          remoteIp = obj.optString("remoteIp", "unknown"),
          userAgentSummary = obj.optString("userAgentSummary", "Browser"),
          createdAtMs = obj.optLong("createdAtMs", now),
          expiresAtMs = exp,
          lastSeenAtMs = obj.optLong("lastSeenAtMs", now),
        )
    }
  }

  private suspend fun persistSessionsLocked() {
    val arr = JSONArray()
    sessions.values.forEach { s ->
      arr.put(
        JSONObject()
          .put("sessionId", s.sessionId)
          .put("cookieHashB64", Base64.encodeToString(s.cookieHashBytes, Base64.NO_WRAP))
          .put("csrfToken", s.csrfToken)
          .put("browserLabel", s.browserLabel)
          .put("remoteIp", s.remoteIp)
          .put("userAgentSummary", s.userAgentSummary)
          .put("createdAtMs", s.createdAtMs)
          .put("expiresAtMs", s.expiresAtMs)
          .put("lastSeenAtMs", s.lastSeenAtMs),
      )
    }
    val rawJson = arr.toString()
    val encrypted = storageCipher.encrypt(rawJson)
    isKeystoreBacked = encrypted != null
    context.browserSessionDataStore.edit { prefs ->
      prefs.remove(keyLegacyPlainFallbackB64)
      if (encrypted != null) {
        prefs[keyEncryptedBlob] = encrypted.first
        prefs[keyIvB64] = encrypted.second
        prefs[keyKeystoreBacked] = true
      } else {
        prefs.remove(keyEncryptedBlob)
        prefs.remove(keyIvB64)
        prefs[keyKeystoreBacked] = false
      }
    }
  }

  private fun randomBase64Url(numBytes: Int): String {
    val b = ByteArray(numBytes)
    random.nextBytes(b)
    return Base64.encodeToString(b, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
  }

  private fun randomHex(numBytes: Int): String {
    val b = ByteArray(numBytes)
    random.nextBytes(b)
    return b.joinToString("") { "%02x".format(it) }
  }

  private fun sha256(input: String): ByteArray =
    MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))

  companion object {
    const val SESSION_COOKIE_NAME = "ghm_session"
    const val CSRF_HEADER_NAME = "X-CSRF-Token"
    const val DEFAULT_SESSION_TTL_MS = 2 * 60 * 60 * 1000L // 2 hours
    const val DEFAULT_PAIRING_TTL_MS = 3 * 60 * 1000L // 3 minutes
    const val MAX_PENDING_PAIRINGS = 12
    const val MAX_ACTIVE_SESSIONS = 16
    const val MODE_KEYSTORE = "Keystore AES-256-GCM"
    const val MODE_IN_MEMORY_ONLY = "In-Memory Only (Keystore Unavailable)"

    fun parseCookieValue(cookieHeader: String?, targetName: String = SESSION_COOKIE_NAME): String? {
      if (cookieHeader.isNullOrBlank()) return null
      return cookieHeader
        .split(';')
        .map { it.trim() }
        .firstNotNullOfOrNull { pair ->
          val idx = pair.indexOf('=')
          if (idx <= 0) return@firstNotNullOfOrNull null
          val name = pair.substring(0, idx).trim()
          val value = pair.substring(idx + 1).trim()
          if (name == targetName && value.isNotEmpty()) value else null
        }
    }

    fun summarizeUserAgent(ua: String?): String {
      if (ua.isNullOrBlank()) return "Navegador"
      val browser =
        when {
          ua.contains("Edg/", ignoreCase = true) -> "Edge"
          ua.contains("Firefox/", ignoreCase = true) -> "Firefox"
          ua.contains("SamsungBrowser/", ignoreCase = true) -> "Samsung Internet"
          ua.contains("Chrome/", ignoreCase = true) || ua.contains("CriOS/", ignoreCase = true) -> "Chrome"
          ua.contains("Safari/", ignoreCase = true) -> "Safari"
          ua.contains("curl/", ignoreCase = true) -> "cURL"
          else -> "Navegador"
        }
      val os =
        when {
          ua.contains("Windows", ignoreCase = true) -> "Windows"
          ua.contains("Android", ignoreCase = true) -> "Android"
          ua.contains("iPhone", ignoreCase = true) || ua.contains("iPad", ignoreCase = true) -> "iOS"
          ua.contains("Macintosh", ignoreCase = true) -> "macOS"
          ua.contains("Linux", ignoreCase = true) -> "Linux"
          else -> ""
        }
      return if (os.isNotEmpty()) "$browser · $os" else browser
    }
  }
}
