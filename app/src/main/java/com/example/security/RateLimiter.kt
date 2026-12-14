package com.example.security

import java.util.concurrent.ConcurrentHashMap

data class RateLimitDecision(
  val allowed: Boolean,
  val remaining: Int,
  val retryAfterSeconds: Int,
)

/**
 * Thread-safe sliding-window per-IP rate limiter protecting the embedded REST API from request floods.
 */
class RateLimiter(
  private val maxRequestsPerWindow: Int = 60,
  private val windowMs: Long = 60_000L,
  private val clock: () -> Long = System::currentTimeMillis,
) {
  private val buckets = ConcurrentHashMap<String, ArrayDeque<Long>>()

  fun checkAndRecord(remoteIp: String): RateLimitDecision {
    val key = remoteIp.ifBlank { "unknown" }
    val now = clock()
    val cutoff = now - windowMs
    val deque = buckets.computeIfAbsent(key) { ArrayDeque() }
    synchronized(deque) {
      while (deque.isNotEmpty() && deque.first() <= cutoff) {
        deque.removeFirst()
      }
      if (deque.size >= maxRequestsPerWindow) {
        val oldest = deque.firstOrNull() ?: now
        val retryAfterSec = (((oldest + windowMs) - now) / 1000L).coerceAtLeast(1L).toInt()
        return RateLimitDecision(
          allowed = false,
          remaining = 0,
          retryAfterSeconds = retryAfterSec,
        )
      }
      deque.addLast(now)
      val remaining = (maxRequestsPerWindow - deque.size).coerceAtLeast(0)
      return RateLimitDecision(
        allowed = true,
        remaining = remaining,
        retryAfterSeconds = 0,
      )
    }
  }

  fun clear() {
    buckets.clear()
  }
}
