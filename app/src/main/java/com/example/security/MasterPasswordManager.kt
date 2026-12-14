package com.example.security

import android.content.Context
import android.util.Base64
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStoreFile
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking

sealed class MasterPasswordAuthResult {
  data object Verified : MasterPasswordAuthResult()
  data object NotConfigured : MasterPasswordAuthResult()
  data object InvalidPassword : MasterPasswordAuthResult()
  data class RateLimited(val retryAfterSeconds: Int) : MasterPasswordAuthResult()
}

data class MasterPasswordStatus(
  val configured: Boolean,
  val updatedAtMs: Long? = null,
  val lockoutActive: Boolean = false,
  val retryAfterSeconds: Int = 0,
)

class MasterPasswordManager(
  private val dataStore: DataStore<Preferences>,
  private val iterations: Int = DEFAULT_ITERATIONS,
) {
  constructor(context: Context) : this(getSharedDataStore(context.applicationContext))

  private val random = SecureRandom()
  private val lock = Any()
  private val ipFailures = ConcurrentHashMap<String, FailureBucket>()
  private var globalFailures = FailureBucket()

  private data class FailureBucket(
    val failedTimestampsMs: MutableList<Long> = mutableListOf(),
    var lockedUntilMs: Long = 0L,
  )

  fun isConfigured(): Boolean = runBlocking {
    val prefs = dataStore.data.first()
    !prefs[KEY_HASH_B64].isNullOrBlank() && !prefs[KEY_SALT_B64].isNullOrBlank()
  }

  fun getStatus(remoteIp: String? = null, nowMs: Long = System.currentTimeMillis()): MasterPasswordStatus {
    val prefs = runBlocking { dataStore.data.first() }
    val configured = !prefs[KEY_HASH_B64].isNullOrBlank() && !prefs[KEY_SALT_B64].isNullOrBlank()
    val updatedAt = prefs[KEY_UPDATED_AT_MS]
    val retrySec = currentLockoutSeconds(remoteIp, nowMs)
    return MasterPasswordStatus(
      configured = configured,
      updatedAtMs = updatedAt,
      lockoutActive = retrySec > 0,
      retryAfterSeconds = retrySec,
    )
  }

  fun setPassword(passwordChars: CharArray, nowMs: Long = System.currentTimeMillis()): Result<Unit> {
    if (passwordChars.size < MIN_PASSWORD_LENGTH) {
      return Result.failure(
        IllegalArgumentException("Master password must be at least $MIN_PASSWORD_LENGTH characters.")
      )
    }
    if (passwordChars.size > MAX_PASSWORD_LENGTH) {
      return Result.failure(
        IllegalArgumentException("Master password must not exceed $MAX_PASSWORD_LENGTH characters.")
      )
    }
    val salt = ByteArray(SALT_BYTES).also { random.nextBytes(it) }
    val derived = pbkdf2(passwordChars, salt, iterations)
    val saltB64 = Base64.encodeToString(salt, Base64.NO_WRAP)
    val hashB64 = Base64.encodeToString(derived, Base64.NO_WRAP)
    derived.fill(0)

    runBlocking {
      dataStore.edit { prefs ->
        prefs[KEY_SALT_B64] = saltB64
        prefs[KEY_HASH_B64] = hashB64
        prefs[KEY_ITERATIONS] = iterations
        prefs[KEY_UPDATED_AT_MS] = nowMs
      }
    }
    synchronized(lock) {
      ipFailures.clear()
      globalFailures = FailureBucket()
    }
    return Result.success(Unit)
  }

  fun setPassword(password: String, nowMs: Long = System.currentTimeMillis()): Result<Unit> {
    val chars = password.toCharArray()
    return try {
      setPassword(chars, nowMs)
    } finally {
      chars.fill('\u0000')
    }
  }

  fun clearPassword() {
    runBlocking {
      dataStore.edit { prefs ->
        prefs.remove(KEY_SALT_B64)
        prefs.remove(KEY_HASH_B64)
        prefs.remove(KEY_ITERATIONS)
        prefs.remove(KEY_UPDATED_AT_MS)
      }
    }
    synchronized(lock) {
      ipFailures.clear()
      globalFailures = FailureBucket()
    }
  }

  fun verifyAndAuthenticate(
    remoteIp: String,
    passwordChars: CharArray,
    nowMs: Long = System.currentTimeMillis(),
  ): MasterPasswordAuthResult {
    synchronized(lock) {
      val blockedSec = currentLockoutSecondsLocked(remoteIp, nowMs)
      if (blockedSec > 0) {
        return MasterPasswordAuthResult.RateLimited(blockedSec)
      }
    }

    val prefs = runBlocking { dataStore.data.first() }
    val saltB64 = prefs[KEY_SALT_B64]
    val hashB64 = prefs[KEY_HASH_B64]
    val storedIterations = prefs[KEY_ITERATIONS] ?: DEFAULT_ITERATIONS
    if (saltB64.isNullOrBlank() || hashB64.isNullOrBlank()) {
      return MasterPasswordAuthResult.NotConfigured
    }

    val salt = runCatching { Base64.decode(saltB64, Base64.NO_WRAP) }.getOrNull()
    val expectedHash = runCatching { Base64.decode(hashB64, Base64.NO_WRAP) }.getOrNull()
    if (salt == null || expectedHash == null) {
      return MasterPasswordAuthResult.NotConfigured
    }

    val candidate = pbkdf2(passwordChars, salt, storedIterations)
    val matches = MessageDigest.isEqual(candidate, expectedHash)
    candidate.fill(0)

    synchronized(lock) {
      if (matches) {
        ipFailures.remove(remoteIp)
        globalFailures.failedTimestampsMs.clear()
        globalFailures.lockedUntilMs = 0L
        return MasterPasswordAuthResult.Verified
      }
      val lockoutSec = recordFailureLocked(remoteIp, nowMs)
      if (lockoutSec > 0) {
        return MasterPasswordAuthResult.RateLimited(lockoutSec)
      }
      return MasterPasswordAuthResult.InvalidPassword
    }
  }

  fun verifyAndAuthenticate(
    remoteIp: String,
    password: String,
    nowMs: Long = System.currentTimeMillis(),
  ): MasterPasswordAuthResult {
    val chars = password.toCharArray()
    return try {
      verifyAndAuthenticate(remoteIp, chars, nowMs)
    } finally {
      chars.fill('\u0000')
    }
  }

  private fun currentLockoutSeconds(remoteIp: String?, nowMs: Long): Int =
    synchronized(lock) { currentLockoutSecondsLocked(remoteIp, nowMs) }

  private fun currentLockoutSecondsLocked(remoteIp: String?, nowMs: Long): Int {
    val ipUntil = remoteIp?.let { ipFailures[it]?.lockedUntilMs } ?: 0L
    val maxUntil = maxOf(ipUntil, globalFailures.lockedUntilMs)
    if (maxUntil <= nowMs) return 0
    return (((maxUntil - nowMs) + 999L) / 1000L).toInt().coerceAtLeast(1)
  }

  private fun recordFailureLocked(remoteIp: String, nowMs: Long): Int {
    val ipBucket = ipFailures.getOrPut(remoteIp) { FailureBucket() }
    pruneAndAdd(ipBucket, nowMs)
    pruneAndAdd(globalFailures, nowMs)

    if (ipBucket.failedTimestampsMs.size >= MAX_IP_FAILURES) {
      val multiplier = (ipBucket.failedTimestampsMs.size - MAX_IP_FAILURES + 1).coerceAtMost(5)
      ipBucket.lockedUntilMs = nowMs + BASE_LOCKOUT_MS * multiplier
    }
    if (globalFailures.failedTimestampsMs.size >= MAX_GLOBAL_FAILURES) {
      globalFailures.lockedUntilMs = maxOf(globalFailures.lockedUntilMs, nowMs + BASE_LOCKOUT_MS * 2)
    }
    return currentLockoutSecondsLocked(remoteIp, nowMs)
  }

  private fun pruneAndAdd(bucket: FailureBucket, nowMs: Long) {
    bucket.failedTimestampsMs.removeAll { it < nowMs - FAILURE_WINDOW_MS }
    bucket.failedTimestampsMs.add(nowMs)
  }

  private fun pbkdf2(passwordChars: CharArray, salt: ByteArray, iter: Int): ByteArray {
    val spec = PBEKeySpec(passwordChars, salt, iter, KEY_BITS)
    return try {
      SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
    } finally {
      spec.clearPassword()
    }
  }

  companion object {
    const val MIN_PASSWORD_LENGTH = 8
    const val MAX_PASSWORD_LENGTH = 128
    const val DEFAULT_ITERATIONS = 120_000
    private const val SALT_BYTES = 16
    private const val KEY_BITS = 256
    private const val MAX_IP_FAILURES = 5
    private const val MAX_GLOBAL_FAILURES = 15
    private const val FAILURE_WINDOW_MS = 5 * 60_000L
    private const val BASE_LOCKOUT_MS = 60_000L

    private val KEY_SALT_B64 = stringPreferencesKey("salt_b64")
    private val KEY_HASH_B64 = stringPreferencesKey("hash_b64")
    private val KEY_ITERATIONS = intPreferencesKey("iterations")
    private val KEY_UPDATED_AT_MS = longPreferencesKey("updated_at_ms")

    @Volatile private var sharedStore: DataStore<Preferences>? = null

    private fun getSharedDataStore(context: Context): DataStore<Preferences> =
      sharedStore
        ?: synchronized(this) {
          sharedStore
            ?: PreferenceDataStoreFactory.create(
                produceFile = { context.preferencesDataStoreFile("master_password_prefs") }
              )
              .also { sharedStore = it }
        }

    fun createForTest(file: File, iterations: Int = 10_000): MasterPasswordManager {
      val ds = PreferenceDataStoreFactory.create(produceFile = { file })
      return MasterPasswordManager(ds, iterations = iterations)
    }
  }
}
