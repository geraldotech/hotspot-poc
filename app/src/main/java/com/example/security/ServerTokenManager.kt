package com.example.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.model.TokenMetadata
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

private val Context.tokenSecurityDataStore: DataStore<Preferences> by preferencesDataStore(
  name = "hotspot_rest_token_store"
)

/**
 * Cryptographic Bearer token manager backed by Android Keystore AES-256-GCM encryption
 * stored in DataStore, with constant-time comparison (`MessageDigest.isEqual`),
 * rotation, and revocation.
 */
class ServerTokenManager(private val context: Context) {

  private val mutex = Mutex()
  private val random = SecureRandom()

  private val keyEncryptedBlob = stringPreferencesKey("enc_bearer_token_b64")
  private val keyIvB64 = stringPreferencesKey("enc_bearer_iv_b64")
  private val keyPlainFallbackB64 = stringPreferencesKey("fallback_token_b64")
  private val keyKeystoreBacked = booleanPreferencesKey("keystore_backed")
  private val keyCreatedAtMs = longPreferencesKey("token_created_at_ms")
  private val keyRevoked = booleanPreferencesKey("token_revoked")

  @Volatile private var cachedToken: String? = null
  @Volatile private var cachedMeta: TokenMetadata? = null

  suspend fun ensureTokenInitialized(): TokenMetadata = mutex.withLock {
    loadLocked()
    val prefs = context.tokenSecurityDataStore.data.first()
    val revoked = prefs[keyRevoked] ?: false
    if (cachedToken == null && !revoked) {
      generateAndPersistLocked()
    }
    cachedMeta ?: buildMetadata(cachedToken, prefs[keyCreatedAtMs] ?: 0L, prefs[keyKeystoreBacked] ?: false, revoked)
  }

  suspend fun rotateToken(): TokenMetadata = mutex.withLock {
    generateAndPersistLocked()
    cachedMeta ?: TokenMetadata()
  }

  suspend fun revokeToken(): TokenMetadata = mutex.withLock {
    context.tokenSecurityDataStore.edit { prefs ->
      prefs.remove(keyEncryptedBlob)
      prefs.remove(keyIvB64)
      prefs.remove(keyPlainFallbackB64)
      prefs[keyRevoked] = true
      prefs[keyCreatedAtMs] = 0L
    }
    cachedToken = null
    val meta = TokenMetadata(hasActiveToken = false, revoked = true)
    cachedMeta = meta
    meta
  }

  suspend fun getActiveTokenOrNull(): String? = mutex.withLock {
    loadLocked()
    cachedToken
  }

  suspend fun getMetadata(): TokenMetadata = mutex.withLock {
    loadLocked()
    cachedMeta ?: TokenMetadata()
  }

  /**
   * Constant-time Bearer token verification (`MessageDigest.isEqual`).
   * Fails closed when token is null, blank, or revoked.
   */
  suspend fun verifyBearerHeader(authHeader: String?): Boolean {
    if (authHeader.isNullOrBlank()) return false
    val parts = authHeader.trim().split(' ', limit = 2)
    if (parts.size != 2 || !parts[0].equals("Bearer", ignoreCase = true)) return false
    val presented = parts[1].trim()
    if (presented.isEmpty()) return false
    return verifyRawToken(presented)
  }

  suspend fun verifyRawToken(presented: String?): Boolean {
    if (presented.isNullOrBlank()) return false
    val active = getActiveTokenOrNull() ?: return false
    val a = MessageDigest.getInstance("SHA-256").digest(active.toByteArray(Charsets.UTF_8))
    val b = MessageDigest.getInstance("SHA-256").digest(presented.toByteArray(Charsets.UTF_8))
    return MessageDigest.isEqual(a, b)
  }

  private suspend fun loadLocked() {
    if (cachedMeta != null) return
    val prefs = context.tokenSecurityDataStore.data.first()
    val revoked = prefs[keyRevoked] ?: false
    val created = prefs[keyCreatedAtMs] ?: 0L
    if (revoked) {
      cachedToken = null
      cachedMeta = TokenMetadata(hasActiveToken = false, revoked = true, createdAtMs = 0L)
      return
    }
    val encB64 = prefs[keyEncryptedBlob]
    val ivB64 = prefs[keyIvB64]
    val fallbackB64 = prefs[keyPlainFallbackB64]
    val ksBacked = prefs[keyKeystoreBacked] ?: false

    val decrypted =
      when {
        encB64 != null && ivB64 != null -> decryptWithKeystore(encB64, ivB64)
        fallbackB64 != null ->
          runCatching { String(Base64.decode(fallbackB64, Base64.NO_WRAP), Charsets.UTF_8) }.getOrNull()
        else -> null
      }
    cachedToken = decrypted
    cachedMeta = buildMetadata(decrypted, created, ksBacked, revoked = false)
  }

  private suspend fun generateAndPersistLocked() {
    val bytes = ByteArray(32)
    random.nextBytes(bytes)
    val rawSecret = "ghm_" + Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    val now = System.currentTimeMillis()
    val encrypted = encryptWithKeystore(rawSecret)
    val keystoreBacked = encrypted != null

    context.tokenSecurityDataStore.edit { prefs ->
      if (encrypted != null) {
        prefs[keyEncryptedBlob] = encrypted.first
        prefs[keyIvB64] = encrypted.second
        prefs.remove(keyPlainFallbackB64)
      } else {
        prefs.remove(keyEncryptedBlob)
        prefs.remove(keyIvB64)
        prefs[keyPlainFallbackB64] =
          Base64.encodeToString(rawSecret.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
      }
      prefs[keyKeystoreBacked] = keystoreBacked
      prefs[keyCreatedAtMs] = now
      prefs[keyRevoked] = false
    }

    cachedToken = rawSecret
    cachedMeta = buildMetadata(rawSecret, now, keystoreBacked, revoked = false)
  }

  private fun buildMetadata(
    token: String?,
    createdAtMs: Long,
    keystoreBacked: Boolean,
    revoked: Boolean,
  ): TokenMetadata {
    if (token.isNullOrBlank()) {
      return TokenMetadata(
        hasActiveToken = false,
        maskedPreview = if (revoked) "Revoked" else "Not generated",
        sha256Prefix = "-",
        createdAtMs = 0L,
        keystoreBacked = keystoreBacked,
        revoked = revoked,
      )
    }
    val digest = MessageDigest.getInstance("SHA-256").digest(token.toByteArray(Charsets.UTF_8))
    val hexPrefix = digest.take(6).joinToString("") { "%02x".format(it) }
    val masked = "ghm_••••${token.takeLast(4)}"
    return TokenMetadata(
      hasActiveToken = true,
      maskedPreview = masked,
      sha256Prefix = hexPrefix,
      createdAtMs = createdAtMs,
      keystoreBacked = keystoreBacked,
      revoked = false,
    )
  }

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
          .build()
      )
      keyGen.generateKey()
    }.getOrNull()

  private fun encryptWithKeystore(plain: String): Pair<String, String>? =
    runCatching {
      val key = getOrCreateKeystoreSecretKey() ?: return@runCatching null
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.ENCRYPT_MODE, key)
      val cipherBytes = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
      val encB64 = Base64.encodeToString(cipherBytes, Base64.NO_WRAP)
      val ivB64 = Base64.encodeToString(cipher.iv, Base64.NO_WRAP)
      encB64 to ivB64
    }.getOrNull()

  private fun decryptWithKeystore(encB64: String, ivB64: String): String? =
    runCatching {
      val key = getOrCreateKeystoreSecretKey() ?: return@runCatching null
      val cipherBytes = Base64.decode(encB64, Base64.NO_WRAP)
      val iv = Base64.decode(ivB64, Base64.NO_WRAP)
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
      String(cipher.doFinal(cipherBytes), Charsets.UTF_8)
    }.getOrNull()

  companion object {
    private const val KEY_ALIAS = "HotspotRestBearerAesKey"
  }
}
