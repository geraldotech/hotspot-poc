package com.example.dns

import org.json.JSONArray
import org.json.JSONObject
import java.net.IDN
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

enum class DomainMatchMode(val wireName: String, val label: String) {
  INCLUDE_SUBDOMAINS("INCLUDE_SUBDOMAINS", "Domain + Subdomains"),
  EXACT_HOSTNAME("EXACT_HOSTNAME", "Exact Hostname Only");

  companion object {
    fun fromWire(value: String?): DomainMatchMode? =
      entries.firstOrNull { it.wireName.equals(value?.trim(), ignoreCase = true) }
  }
}

enum class DomainRuleScope(val wireName: String, val label: String) {
  GLOBAL("GLOBAL", "All Hotspot Clients"),
  CLIENT("CLIENT", "Specific Client MAC");

  companion object {
    fun fromWire(value: String?): DomainRuleScope? =
      entries.firstOrNull { it.wireName.equals(value?.trim(), ignoreCase = true) }
  }
}

enum class DomainDropOrSkipReason(val code: String) {
  NONE("NONE"),
  DOMAIN_BLOCK_GLOBAL_DNS("DOMAIN_BLOCK_GLOBAL_DNS"),
  DOMAIN_BLOCK_CLIENT_DNS("DOMAIN_BLOCK_CLIENT_DNS"),
  DOMAIN_BLOCK_GLOBAL_HOSTNAME("DOMAIN_BLOCK_GLOBAL_HOSTNAME"),
  DOMAIN_BLOCK_CLIENT_HOSTNAME("DOMAIN_BLOCK_CLIENT_HOSTNAME"),
  DOMAIN_CLIENT_OWNER_UNKNOWN("DOMAIN_CLIENT_OWNER_UNKNOWN"),
  DOMAIN_CLIENT_OWNER_MISMATCH("DOMAIN_CLIENT_OWNER_MISMATCH"),
  DOMAIN_HOST_TRAFFIC_EXCLUDED("DOMAIN_HOST_TRAFFIC_EXCLUDED"),
  DNS_PARSE_ERROR("DNS_PARSE_ERROR"),
  DNS_RESPONSE_GEN_ERROR("DNS_RESPONSE_GEN_ERROR"),
}

data class DomainValidationResult(
  val isValid: Boolean,
  val normalizedDomain: String = "",
  val displayDomain: String = "",
  val effectiveMatchMode: DomainMatchMode = DomainMatchMode.INCLUDE_SUBDOMAINS,
  val hadLeadingWildcard: Boolean = false,
  val errorReason: String? = null,
) {
  val errorMessage: String? get() = errorReason
}

/**
 * Pure RFC 1035 / IDNA hostname validator and normalizer adapted from Shizzy Luna 2 (`DomainNormalizer`).
 */
object DomainNormalizer {
  private val IPV4_LITERAL_REGEX = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
  private val LABEL_CHARS_REGEX = Regex("""^[a-z0-9-]+$""")
  private val MAC_REGEX = Regex("""^[0-9a-f]{2}(:[0-9a-f]{2}){5}$""")

  fun normalizeMac(rawMac: String?): String? {
    val normalized = rawMac?.trim()?.lowercase(Locale.ROOT) ?: return null
    return if (MAC_REGEX.matches(normalized)) normalized else null
  }

  fun validateAndNormalize(
    rawInput: String?,
    requestedMatchMode: DomainMatchMode = DomainMatchMode.INCLUDE_SUBDOMAINS,
  ): DomainValidationResult {
    if (rawInput == null) {
      return DomainValidationResult(false, errorReason = "Domain cannot be empty")
    }
    var trimmed = rawInput.trim()
    if (trimmed.isEmpty()) {
      return DomainValidationResult(false, errorReason = "Domain cannot be empty")
    }
    if (
      trimmed.contains("://") ||
      trimmed.startsWith("http:", ignoreCase = true) ||
      trimmed.startsWith("https:", ignoreCase = true)
    ) {
      return DomainValidationResult(
        false,
        errorReason = "Enter a domain name only, not a URL with scheme (http:// or https://)",
      )
    }
    if (trimmed.contains('/') || trimmed.contains('?') || trimmed.contains('#') || trimmed.contains('@')) {
      return DomainValidationResult(
        false,
        errorReason = "Enter a domain name only without URL paths, query strings, or credentials",
      )
    }
    if (trimmed.any { it.isWhitespace() }) {
      return DomainValidationResult(false, errorReason = "Domain cannot contain spaces")
    }
    if (trimmed.startsWith("[") || trimmed.endsWith("]") || trimmed.contains(':')) {
      return DomainValidationResult(false, errorReason = "Ports and IPv6 literals are not valid domain names")
    }
    var hadWildcard = false
    var effectiveMode = requestedMatchMode
    if (trimmed.startsWith("*.")) {
      hadWildcard = true
      effectiveMode = DomainMatchMode.INCLUDE_SUBDOMAINS
      trimmed = trimmed.substring(2)
    }
    if (trimmed.contains('*')) {
      return DomainValidationResult(false, errorReason = "Only a leading '*.' wildcard prefix is supported")
    }
    while (trimmed.endsWith(".")) {
      trimmed = trimmed.dropLast(1)
    }
    if (trimmed.isEmpty() || trimmed.startsWith(".")) {
      return DomainValidationResult(false, errorReason = "Domain contains an empty leading label")
    }
    if (trimmed.contains("..")) {
      return DomainValidationResult(false, errorReason = "Domain contains empty consecutive labels ('..')")
    }
    val asciiDomain =
      try {
        IDN.toASCII(trimmed, IDN.USE_STD3_ASCII_RULES)
          .lowercase(Locale.ROOT)
          .trimEnd('.')
      } catch (e: Exception) {
        return DomainValidationResult(
          false,
          errorReason = "Invalid domain or internationalized label: ${e.message ?: "IDN error"}",
        )
      }
    if (asciiDomain.isEmpty()) {
      return DomainValidationResult(false, errorReason = "Normalized domain is empty")
    }
    if (asciiDomain.length > 253) {
      return DomainValidationResult(false, errorReason = "Domain exceeds maximum length of 253 characters")
    }
    if (IPV4_LITERAL_REGEX.matches(asciiDomain)) {
      return DomainValidationResult(false, errorReason = "IPv4 addresses are not domain names")
    }
    val labels = asciiDomain.split('.')
    if (labels.size < 2) {
      return DomainValidationResult(
        false,
        errorReason = "Enter a fully qualified domain with at least two labels (e.g. example.com)",
      )
    }
    for (label in labels) {
      if (label.isEmpty()) {
        return DomainValidationResult(false, errorReason = "Domain cannot contain empty labels")
      }
      if (label.length > 63) {
        return DomainValidationResult(false, errorReason = "Domain label '$label' exceeds 63 characters")
      }
      if (label.startsWith('-') || label.endsWith('-')) {
        return DomainValidationResult(false, errorReason = "Domain label '$label' cannot start or end with a hyphen")
      }
      if (!LABEL_CHARS_REGEX.matches(label)) {
        return DomainValidationResult(false, errorReason = "Domain label '$label' contains invalid characters")
      }
    }
    val tld = labels.last()
    if (tld.all { it.isDigit() }) {
      return DomainValidationResult(false, errorReason = "Top-level domain cannot be all numeric")
    }
    val display =
      try {
        IDN.toUnicode(asciiDomain).lowercase(Locale.ROOT)
      } catch (_: Exception) {
        asciiDomain
      }
    return DomainValidationResult(
      isValid = true,
      normalizedDomain = asciiDomain,
      displayDomain = display,
      effectiveMatchMode = effectiveMode,
      hadLeadingWildcard = hadWildcard,
      errorReason = null,
    )
  }

  fun normalizeWireHostname(rawHostname: String?): String? {
    if (rawHostname.isNullOrBlank()) return null
    val s = rawHostname.trim().trimEnd('.')
    if (s.isEmpty() || s.length > 253) return null
    val ascii =
      try {
        if (s.all { it.code in 0x20..0x7E }) {
          s.lowercase(Locale.ROOT)
        } else {
          IDN.toASCII(s).lowercase(Locale.ROOT).trimEnd('.')
        }
      } catch (_: Exception) {
        return null
      }
    if (ascii.isEmpty() || ascii.length > 253) return null
    var prevDot = true
    var labelLen = 0
    for (i in ascii.indices) {
      val c = ascii[i]
      if (c == '.') {
        if (prevDot || labelLen == 0 || labelLen > 63) return null
        prevDot = true
        labelLen = 0
      } else if ((c in 'a'..'z') || (c in '0'..'9') || c == '-' || c == '_') {
        prevDot = false
        labelLen++
        if (labelLen > 63) return null
      } else {
        return null
      }
    }
    if (prevDot || labelLen == 0) return null
    return ascii
  }

  fun matchesDomain(
    candidateHostname: String,
    ruleNormalizedDomain: String,
    matchMode: DomainMatchMode,
  ): Boolean {
    val candidate = candidateHostname.lowercase(Locale.ROOT).trimEnd('.')
    val rule = ruleNormalizedDomain.lowercase(Locale.ROOT).trimEnd('.')
    if (candidate.isEmpty() || rule.isEmpty()) return false
    return when (matchMode) {
      DomainMatchMode.EXACT_HOSTNAME -> candidate == rule
      DomainMatchMode.INCLUDE_SUBDOMAINS -> candidate == rule || candidate.endsWith(".$rule")
    }
  }

  fun stableRuleId(
    normalizedDomain: String,
    matchMode: DomainMatchMode,
    scope: DomainRuleScope,
    clientMac: String?,
  ): String {
    val key = "${scope.wireName}|${clientMac.orEmpty()}|${matchMode.wireName}|$normalizedDomain"
    val digest = MessageDigest.getInstance("SHA-256").digest(key.toByteArray(StandardCharsets.UTF_8))
    return digest.take(8).joinToString("") { "%02x".format(it) }
  }

  fun redactDomainForEvent(normalizedDomain: String): String {
    val labels = normalizedDomain.split('.')
    if (labels.size <= 1) return "***"
    val first = labels.first()
    val maskedFirst =
      if (first.length <= 2) "${first.take(1)}*"
      else "${first.take(2)}***"
    return (listOf(maskedFirst) + labels.drop(1)).joinToString(".")
  }
}

data class DomainRule(
  val id: String,
  val normalizedDomain: String,
  val displayDomain: String = normalizedDomain,
  val matchMode: DomainMatchMode = DomainMatchMode.INCLUDE_SUBDOMAINS,
  val scope: DomainRuleScope = DomainRuleScope.GLOBAL,
  val clientMac: String? = null,
  val enabled: Boolean = true,
  val createdAtMs: Long = 0L,
  val updatedAtMs: Long = 0L,
  val lastMatchedAtMs: Long? = null,
  val lastMatchOutcome: String? = null,
)

data class DomainRuleSnapshot(
  val generationId: Long,
  val globalEnabled: Boolean,
  val rules: List<DomainRule>,
)

data class DomainPacketDecision(
  val allowed: Boolean,
  val matchedRule: DomainRule? = null,
  val reason: DomainDropOrSkipReason = DomainDropOrSkipReason.NONE,
  val generationId: Long = 0L,
  val normalizedHostname: String = "",
)

data class DomainAuditEvent(
  val id: String,
  val timestampMs: Long,
  val ruleId: String?,
  val redactedDomain: String,
  val scopeLabel: String,
  val protocol: String,
  val outcome: String,
  val engine: String,
)

data class ParsedDnsQuery(
  val ipVersion: Int,
  val protocol: Int,
  val ipHeaderOffset: Int,
  val ipHeaderLength: Int,
  val transportHeaderOffset: Int,
  val dnsPayloadOffset: Int,
  val dnsPayloadLength: Int,
  val srcPort: Int,
  val dstPort: Int,
  val transactionId: Int,
  val flags: Int,
  val qdCount: Int,
  val normalizedQName: String,
  val rawQName: String,
  val qType: Int,
  val qClass: Int,
  val questionSectionEndOffset: Int,
  val hasEdnsOpt: Boolean = false,
)

data class DnsParseResult(
  val isDnsCandidate: Boolean,
  val query: ParsedDnsQuery? = null,
  val parseErrorReason: String? = null,
)

/**
 * Bounded IPv4/IPv6 UDP/53 and single-packet TCP/53 DNS parser adapted from Shizzy Luna 2.
 */
object DnsWirePacketParser {
  private const val PROTO_TCP = 6
  private const val PROTO_UDP = 17
  private const val MAX_COMPRESSION_JUMPS = 16

  fun parseIpPacket(packet: ByteArray, length: Int = packet.size): DnsParseResult {
    if (length < 20 || length > packet.size) return DnsParseResult(false)
    val version = (packet[0].toInt() ushr 4) and 0x0F
    return when (version) {
      4 -> parseIpv4Packet(packet, length)
      6 -> parseIpv6Packet(packet, length)
      else -> DnsParseResult(false)
    }
  }

  private fun parseIpv4Packet(packet: ByteArray, length: Int): DnsParseResult {
    if (length < 20) return DnsParseResult(false)
    val ihlBytes = (packet[0].toInt() and 0x0F) * 4
    if (ihlBytes < 20 || length < ihlBytes) {
      return DnsParseResult(false, parseErrorReason = "Malformed IPv4 header length ($ihlBytes)")
    }
    val totalLength = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
    val effectiveLength = if (totalLength in ihlBytes..length) totalLength else length
    val fragField = ((packet[6].toInt() and 0xFF) shl 8) or (packet[7].toInt() and 0xFF)
    val fragOffset = fragField and 0x1FFF
    if (fragOffset != 0) {
      return DnsParseResult(false, parseErrorReason = "Non-initial IPv4 fragment")
    }
    val protocol = packet[9].toInt() and 0xFF
    return parseTransport(packet, 4, protocol, ihlBytes, effectiveLength)
  }

  private fun parseIpv6Packet(packet: ByteArray, length: Int): DnsParseResult {
    if (length < 40) return DnsParseResult(false)
    val payloadLen = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
    val effectiveLength = (40 + payloadLen).coerceAtMost(length)
    var nextHeader = packet[6].toInt() and 0xFF
    var offset = 40
    var extHops = 0
    while (offset < effectiveLength && extHops < 8) {
      when (nextHeader) {
        0, 43, 60 -> {
          if (offset + 2 > effectiveLength) return DnsParseResult(false)
          val nh = packet[offset].toInt() and 0xFF
          val extLen = ((packet[offset + 1].toInt() and 0xFF) + 1) * 8
          if (extLen <= 0 || offset + extLen > effectiveLength) return DnsParseResult(false)
          offset += extLen
          nextHeader = nh
          extHops++
        }
        44 -> {
          if (offset + 8 > effectiveLength) return DnsParseResult(false)
          val fragOff = (((packet[offset + 2].toInt() and 0xFF) shl 8) or (packet[offset + 3].toInt() and 0xFF)) and 0xFFF8
          if (fragOff != 0) return DnsParseResult(false, parseErrorReason = "Non-initial IPv6 fragment")
          nextHeader = packet[offset].toInt() and 0xFF
          offset += 8
          extHops++
        }
        PROTO_UDP, PROTO_TCP -> break
        else -> return DnsParseResult(false)
      }
    }
    return parseTransport(packet, 6, nextHeader, offset, effectiveLength)
  }

  private fun parseTransport(
    packet: ByteArray,
    version: Int,
    protocol: Int,
    transportOffset: Int,
    effectiveLength: Int,
  ): DnsParseResult {
    if (protocol != PROTO_UDP && protocol != PROTO_TCP) return DnsParseResult(false)
    val minTransportLen = if (protocol == PROTO_UDP) 8 else 20
    if (transportOffset + minTransportLen > effectiveLength) return DnsParseResult(false)
    val srcPort = ((packet[transportOffset].toInt() and 0xFF) shl 8) or (packet[transportOffset + 1].toInt() and 0xFF)
    val dstPort = ((packet[transportOffset + 2].toInt() and 0xFF) shl 8) or (packet[transportOffset + 3].toInt() and 0xFF)
    if (dstPort != 53) return DnsParseResult(false)

    val dnsPayloadOffset: Int
    val dnsPayloadLength: Int
    if (protocol == PROTO_UDP) {
      val udpLength = ((packet[transportOffset + 4].toInt() and 0xFF) shl 8) or (packet[transportOffset + 5].toInt() and 0xFF)
      if (udpLength < 8 || transportOffset + udpLength > effectiveLength) {
        return DnsParseResult(true, parseErrorReason = "Invalid UDP DNS length ($udpLength)")
      }
      dnsPayloadOffset = transportOffset + 8
      dnsPayloadLength = udpLength - 8
    } else {
      val dataOffsetWords = (packet[transportOffset + 12].toInt() ushr 4) and 0x0F
      val tcpHeaderLen = dataOffsetWords * 4
      if (tcpHeaderLen < 20 || transportOffset + tcpHeaderLen > effectiveLength) {
        return DnsParseResult(true, parseErrorReason = "Malformed TCP header length ($tcpHeaderLen)")
      }
      val payloadStart = transportOffset + tcpHeaderLen
      val remainingTcpBytes = effectiveLength - payloadStart
      if (remainingTcpBytes < 2) {
        // TCP handshake / empty ACK on port 53
        return DnsParseResult(false)
      }
      val tcpDnsLen = ((packet[payloadStart].toInt() and 0xFF) shl 8) or (packet[payloadStart + 1].toInt() and 0xFF)
      if (tcpDnsLen < 12 || payloadStart + 2 + tcpDnsLen > effectiveLength) {
        return DnsParseResult(true, parseErrorReason = "Truncated or malformed TCP/53 DNS frame ($tcpDnsLen)")
      }
      dnsPayloadOffset = payloadStart + 2
      dnsPayloadLength = tcpDnsLen
    }

    return parseDnsPayload(
      packet = packet,
      ipVersion = version,
      protocol = protocol,
      ipHeaderOffset = 0,
      ipHeaderLength = transportOffset,
      transportHeaderOffset = transportOffset,
      dnsPayloadOffset = dnsPayloadOffset,
      dnsPayloadLength = dnsPayloadLength,
      srcPort = srcPort,
      dstPort = dstPort,
    )
  }

  private fun parseDnsPayload(
    packet: ByteArray,
    ipVersion: Int,
    protocol: Int,
    ipHeaderOffset: Int,
    ipHeaderLength: Int,
    transportHeaderOffset: Int,
    dnsPayloadOffset: Int,
    dnsPayloadLength: Int,
    srcPort: Int,
    dstPort: Int,
  ): DnsParseResult {
    if (dnsPayloadLength < 12) {
      return DnsParseResult(true, parseErrorReason = "DNS header shorter than 12 bytes ($dnsPayloadLength)")
    }
    val dnsEnd = dnsPayloadOffset + dnsPayloadLength
    if (dnsEnd > packet.size) {
      return DnsParseResult(true, parseErrorReason = "DNS payload exceeds packet bounds")
    }
    val txId = ((packet[dnsPayloadOffset].toInt() and 0xFF) shl 8) or (packet[dnsPayloadOffset + 1].toInt() and 0xFF)
    val flags = ((packet[dnsPayloadOffset + 2].toInt() and 0xFF) shl 8) or (packet[dnsPayloadOffset + 3].toInt() and 0xFF)
    if ((flags and 0x8000) != 0) return DnsParseResult(false)
    val qdCount = ((packet[dnsPayloadOffset + 4].toInt() and 0xFF) shl 8) or (packet[dnsPayloadOffset + 5].toInt() and 0xFF)
    val anCount = ((packet[dnsPayloadOffset + 6].toInt() and 0xFF) shl 8) or (packet[dnsPayloadOffset + 7].toInt() and 0xFF)
    val nsCount = ((packet[dnsPayloadOffset + 8].toInt() and 0xFF) shl 8) or (packet[dnsPayloadOffset + 9].toInt() and 0xFF)
    val arCount = ((packet[dnsPayloadOffset + 10].toInt() and 0xFF) shl 8) or (packet[dnsPayloadOffset + 11].toInt() and 0xFF)
    if (qdCount <= 0 || qdCount > 64) {
      return DnsParseResult(true, parseErrorReason = "Invalid DNS QDCOUNT ($qdCount)")
    }
    val qnameResult =
      readDnsName(packet, dnsPayloadOffset, dnsEnd, dnsPayloadOffset + 12)
        ?: return DnsParseResult(true, parseErrorReason = "Malformed QNAME or compression pointer loop")
    val afterQNameOffset = qnameResult.second
    if (afterQNameOffset + 4 > dnsEnd) {
      return DnsParseResult(true, parseErrorReason = "Truncated DNS Question QTYPE/QCLASS")
    }
    val qType = ((packet[afterQNameOffset].toInt() and 0xFF) shl 8) or (packet[afterQNameOffset + 1].toInt() and 0xFF)
    val qClass = ((packet[afterQNameOffset + 2].toInt() and 0xFF) shl 8) or (packet[afterQNameOffset + 3].toInt() and 0xFF)
    val firstQuestionEnd = afterQNameOffset + 4
    val normalizedQName =
      DomainNormalizer.normalizeWireHostname(qnameResult.first)
        ?: return DnsParseResult(true, parseErrorReason = "Invalid DNS QNAME '${qnameResult.first.take(64)}'")

    var hasEdns = false
    if (arCount in 1..16 && qdCount == 1 && anCount == 0 && nsCount == 0) {
      var cursor = firstQuestionEnd
      for (i in 0 until arCount) {
        val rrName = readDnsName(packet, dnsPayloadOffset, dnsEnd, cursor) ?: break
        cursor = rrName.second
        if (cursor + 10 > dnsEnd) break
        val rrType = ((packet[cursor].toInt() and 0xFF) shl 8) or (packet[cursor + 1].toInt() and 0xFF)
        val rdLen = ((packet[cursor + 8].toInt() and 0xFF) shl 8) or (packet[cursor + 9].toInt() and 0xFF)
        if (rrType == 41) hasEdns = true
        cursor += 10 + rdLen
        if (cursor > dnsEnd) break
      }
    }

    return DnsParseResult(
      isDnsCandidate = true,
      query =
        ParsedDnsQuery(
          ipVersion = ipVersion,
          protocol = protocol,
          ipHeaderOffset = ipHeaderOffset,
          ipHeaderLength = ipHeaderLength,
          transportHeaderOffset = transportHeaderOffset,
          dnsPayloadOffset = dnsPayloadOffset,
          dnsPayloadLength = dnsPayloadLength,
          srcPort = srcPort,
          dstPort = dstPort,
          transactionId = txId,
          flags = flags,
          qdCount = qdCount,
          normalizedQName = normalizedQName,
          rawQName = qnameResult.first,
          qType = qType,
          qClass = qClass,
          questionSectionEndOffset = firstQuestionEnd,
          hasEdnsOpt = hasEdns,
        ),
    )
  }

  private fun readDnsName(
    packet: ByteArray,
    dnsStart: Int,
    dnsEnd: Int,
    startOffset: Int,
  ): Pair<String, Int>? {
    if (startOffset < dnsStart || startOffset >= dnsEnd) return null
    val sb = StringBuilder()
    var currentOffset = startOffset
    var nextOffsetAfterName = -1
    var jumps = 0
    var totalChars = 0
    while (true) {
      if (currentOffset < dnsStart || currentOffset >= dnsEnd) return null
      val lenOrPtr = packet[currentOffset].toInt() and 0xFF
      if (lenOrPtr == 0) {
        if (nextOffsetAfterName == -1) nextOffsetAfterName = currentOffset + 1
        break
      }
      val topBits = lenOrPtr and 0xC0
      if (topBits == 0xC0) {
        if (currentOffset + 1 >= dnsEnd) return null
        val ptrOffset = ((lenOrPtr and 0x3F) shl 8) or (packet[currentOffset + 1].toInt() and 0xFF)
        val targetPos = dnsStart + ptrOffset
        if (targetPos < dnsStart + 12 || targetPos >= currentOffset || targetPos >= dnsEnd) return null
        if (nextOffsetAfterName == -1) nextOffsetAfterName = currentOffset + 2
        jumps++
        if (jumps > MAX_COMPRESSION_JUMPS) return null
        currentOffset = targetPos
      } else if (topBits == 0x00) {
        val labelLen = lenOrPtr
        if (labelLen > 63 || currentOffset + 1 + labelLen > dnsEnd) return null
        if (sb.isNotEmpty()) {
          sb.append('.')
          totalChars++
        }
        totalChars += labelLen
        if (totalChars > 253) return null
        for (i in 0 until labelLen) {
          val b = packet[currentOffset + 1 + i].toInt() and 0xFF
          if (b <= 0x20 || b >= 0x7F) return null
          sb.append(b.toChar())
        }
        currentOffset += 1 + labelLen
      } else {
        return null
      }
    }
    if (nextOffsetAfterName == -1 || nextOffsetAfterName > dnsEnd) return null
    return sb.toString() to nextOffsetAfterName
  }
}

/**
 * Builds valid IPv4/IPv6 UDP/53 DNS REFUSED (RCODE=5) packets with recomputed IP/UDP checksums.
 */
object DnsRefusedResponseBuilder {
  private const val PROTO_UDP = 17
  private const val RCODE_REFUSED = 5

  fun buildRefusedResponse(
    requestPacket: ByteArray,
    requestLength: Int,
    parsed: ParsedDnsQuery,
  ): ByteArray? {
    if (parsed.protocol != PROTO_UDP) return null
    if (parsed.dstPort != 53 || parsed.srcPort == 53) return null
    if ((parsed.flags and 0x8000) != 0) return null
    if (requestLength > requestPacket.size) return null

    val questionSectionLen = parsed.questionSectionEndOffset - (parsed.dnsPayloadOffset + 12)
    if (questionSectionLen <= 0 || parsed.dnsPayloadOffset + 12 + questionSectionLen > requestLength) {
      return null
    }

    val dnsRespLen = 12 + questionSectionLen
    val udpLen = 8 + dnsRespLen
    val ipHdrLen = if (parsed.ipVersion == 4) 20 else 40
    val out = ByteArray(ipHdrLen + udpLen)

    if (parsed.ipVersion == 4) {
      if (requestLength < 20) return null
      out[0] = 0x45
      out[1] = 0x00
      val totalLen = out.size
      out[2] = ((totalLen ushr 8) and 0xFF).toByte()
      out[3] = (totalLen and 0xFF).toByte()
      out[4] = requestPacket[4]
      out[5] = requestPacket[5]
      out[6] = 0x40
      out[7] = 0x00
      out[8] = 64
      out[9] = PROTO_UDP.toByte()
      // Swap src/dst IPv4 addresses
      System.arraycopy(requestPacket, 16, out, 12, 4)
      System.arraycopy(requestPacket, 12, out, 16, 4)
      val ipSum = onesComplementChecksum(out, 0, 20)
      out[10] = ((ipSum ushr 8) and 0xFF).toByte()
      out[11] = (ipSum and 0xFF).toByte()
    } else if (parsed.ipVersion == 6) {
      if (requestLength < 40) return null
      out[0] = 0x60
      out[1] = 0x00
      out[2] = 0x00
      out[3] = 0x00
      out[4] = ((udpLen ushr 8) and 0xFF).toByte()
      out[5] = (udpLen and 0xFF).toByte()
      out[6] = PROTO_UDP.toByte()
      out[7] = 64
      // Swap src/dst IPv6 addresses
      System.arraycopy(requestPacket, 24, out, 8, 16)
      System.arraycopy(requestPacket, 8, out, 24, 16)
    } else {
      return null
    }

    val udpOff = ipHdrLen
    // Swap ports: src=53, dst=query.srcPort
    out[udpOff] = 0x00
    out[udpOff + 1] = 53
    out[udpOff + 2] = ((parsed.srcPort ushr 8) and 0xFF).toByte()
    out[udpOff + 3] = (parsed.srcPort and 0xFF).toByte()
    out[udpOff + 4] = ((udpLen ushr 8) and 0xFF).toByte()
    out[udpOff + 5] = (udpLen and 0xFF).toByte()
    out[udpOff + 6] = 0
    out[udpOff + 7] = 0

    val dnsOff = udpOff + 8
    out[dnsOff] = ((parsed.transactionId ushr 8) and 0xFF).toByte()
    out[dnsOff + 1] = (parsed.transactionId and 0xFF).toByte()
    val rd = parsed.flags and 0x0100
    val cd = parsed.flags and 0x0010
    val respFlags = 0x8000 or 0x0080 or rd or cd or RCODE_REFUSED
    out[dnsOff + 2] = ((respFlags ushr 8) and 0xFF).toByte()
    out[dnsOff + 3] = (respFlags and 0xFF).toByte()
    out[dnsOff + 4] = 0x00
    out[dnsOff + 5] = 0x01 // QDCOUNT = 1
    // ANCOUNT, NSCOUNT, ARCOUNT = 0
    System.arraycopy(requestPacket, parsed.dnsPayloadOffset + 12, out, dnsOff + 12, questionSectionLen)

    val udpChecksum =
      if (parsed.ipVersion == 4) {
        udpChecksumIpv4(out, 12, 16, udpOff, udpLen)
      } else {
        udpChecksumIpv6(out, 8, 24, udpOff, udpLen)
      }
    out[udpOff + 6] = ((udpChecksum ushr 8) and 0xFF).toByte()
    out[udpOff + 7] = (udpChecksum and 0xFF).toByte()
    return out
  }

  private fun onesComplementChecksum(buf: ByteArray, offset: Int, length: Int): Int {
    var sum = 0L
    var i = offset
    val end = offset + length
    while (i + 1 < end) {
      sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
      i += 2
    }
    if (i < end) {
      sum += (buf[i].toInt() and 0xFF) shl 8
    }
    while ((sum ushr 16) != 0L) {
      sum = (sum and 0xFFFFL) + (sum ushr 16)
    }
    return (sum.inv() and 0xFFFFL).toInt()
  }

  private fun udpChecksumIpv4(
    buf: ByteArray,
    srcOff: Int,
    dstOff: Int,
    udpOff: Int,
    udpLen: Int,
  ): Int {
    var sum = 0L
    sum += sumWords(buf, srcOff, 4)
    sum += sumWords(buf, dstOff, 4)
    sum += PROTO_UDP.toLong()
    sum += udpLen.toLong()
    sum += sumWords(buf, udpOff, udpLen)
    while ((sum ushr 16) != 0L) {
      sum = (sum and 0xFFFFL) + (sum ushr 16)
    }
    val res = (sum.inv() and 0xFFFFL).toInt()
    return if (res == 0) 0xFFFF else res
  }

  private fun udpChecksumIpv6(
    buf: ByteArray,
    srcOff: Int,
    dstOff: Int,
    udpOff: Int,
    udpLen: Int,
  ): Int {
    var sum = 0L
    sum += sumWords(buf, srcOff, 16)
    sum += sumWords(buf, dstOff, 16)
    sum += (udpLen ushr 16).toLong()
    sum += (udpLen and 0xFFFF).toLong()
    sum += PROTO_UDP.toLong()
    sum += sumWords(buf, udpOff, udpLen)
    while ((sum ushr 16) != 0L) {
      sum = (sum and 0xFFFFL) + (sum ushr 16)
    }
    val res = (sum.inv() and 0xFFFFL).toInt()
    return if (res == 0) 0xFFFF else res
  }

  private fun sumWords(buf: ByteArray, offset: Int, length: Int): Long {
    var sum = 0L
    var i = offset
    val end = offset + length
    while (i + 1 < end) {
      sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
      i += 2
    }
    if (i < end) {
      sum += (buf[i].toInt() and 0xFF) shl 8
    }
    return sum
  }
}

enum class HostnameExtractionSource {
  TLS_SNI,
  HTTP_HOST,
}

data class ExtractedConnectionHostname(
  val source: HostnameExtractionSource,
  val normalizedHostname: String,
)

/**
 * Bounded plaintext TLS ClientHello SNI and HTTP Host header classifier.
 */
object ConnectionHostnameClassifier {
  private val HTTP_HOST_REGEX = Regex("""(?im)^Host:\s*([^\r\n\s:]+)(?::\d+)?\s*$""")

  fun extractHostname(payload: ByteArray, length: Int = payload.size): ExtractedConnectionHostname? {
    val effectiveLen = length.coerceAtMost(payload.size)
    if (effectiveLen <= 0) return null
    extractTlsSni(payload, effectiveLen)?.let { sni ->
      return ExtractedConnectionHostname(HostnameExtractionSource.TLS_SNI, sni)
    }
    extractHttpHost(payload, effectiveLen)?.let { host ->
      return ExtractedConnectionHostname(HostnameExtractionSource.HTTP_HOST, host)
    }
    return null
  }

  fun extractTlsSni(payload: ByteArray, length: Int = payload.size): String? {
    if (length < 43) return null
    // TLS record: ContentType=0x16 (Handshake), Version 0x0300..0x0304
    if ((payload[0].toInt() and 0xFF) != 0x16) return null
    if ((payload[1].toInt() and 0xFF) != 0x03) return null
    val recordLen = ((payload[3].toInt() and 0xFF) shl 8) or (payload[4].toInt() and 0xFF)
    val recordEnd = (5 + recordLen).coerceAtMost(length)
    var pos = 5
    if (pos + 4 > recordEnd) return null
    if ((payload[pos].toInt() and 0xFF) != 0x01) return null // ClientHello
    pos += 4 // handshake type + length
    if (pos + 2 + 32 + 1 > recordEnd) return null
    pos += 2 + 32 // legacy_version + random
    val sessionIdLen = payload[pos].toInt() and 0xFF
    pos += 1 + sessionIdLen
    if (pos + 2 > recordEnd) return null
    val cipherSuitesLen = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
    pos += 2 + cipherSuitesLen
    if (pos + 1 > recordEnd) return null
    val compLen = payload[pos].toInt() and 0xFF
    pos += 1 + compLen
    if (pos + 2 > recordEnd) return null
    val extsLen = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
    pos += 2
    val extsEnd = (pos + extsLen).coerceAtMost(recordEnd)
    while (pos + 4 <= extsEnd) {
      val extType = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
      val extLen = ((payload[pos + 2].toInt() and 0xFF) shl 8) or (payload[pos + 3].toInt() and 0xFF)
      pos += 4
      if (pos + extLen > extsEnd) break
      if (extType == 0 && extLen >= 5) {
        val listLen = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
        var sniCursor = pos + 2
        val sniEnd = (sniCursor + listLen).coerceAtMost(pos + extLen)
        while (sniCursor + 3 <= sniEnd) {
          val nameType = payload[sniCursor].toInt() and 0xFF
          val nameLen = ((payload[sniCursor + 1].toInt() and 0xFF) shl 8) or (payload[sniCursor + 2].toInt() and 0xFF)
          sniCursor += 3
          if (sniCursor + nameLen > sniEnd) break
          if (nameType == 0 && nameLen in 1..253) {
            val raw = String(payload, sniCursor, nameLen, StandardCharsets.US_ASCII)
            return DomainNormalizer.normalizeWireHostname(raw)
          }
          sniCursor += nameLen
        }
      }
      pos += extLen
    }
    return null
  }

  fun extractHttpHost(payload: ByteArray, length: Int = payload.size): String? {
    val inspectLen = length.coerceAtMost(2048)
    if (inspectLen < 12) return null
    val text = String(payload, 0, inspectLen, StandardCharsets.ISO_8859_1)
    val looksLikeHttp =
      text.startsWith("GET ") ||
        text.startsWith("POST ") ||
        text.startsWith("HEAD ") ||
        text.startsWith("PUT ") ||
        text.startsWith("CONNECT ") ||
        text.startsWith("OPTIONS ")
    if (!looksLikeHttp) return null
    val match = HTTP_HOST_REGEX.find(text) ?: return null
    val rawHost = match.groupValues[1].trim()
    return DomainNormalizer.normalizeWireHostname(rawHost)
  }
}

/**
 * Atomic, immutable snapshot domain rule engine shared by UI, REST API v1, and packet filtering backends.
 */
class DomainFilterEngine(
  initialGlobalEnabled: Boolean = false,
  initialRules: List<DomainRule> = emptyList(),
  private val maxRules: Int = DEFAULT_MAX_RULES,
  private val maxEvents: Int = DEFAULT_MAX_EVENTS,
) {
  companion object {
    const val DEFAULT_MAX_RULES = 500
    const val DEFAULT_MAX_EVENTS = 200
  }

  private val generationCounter = AtomicLong(if (initialRules.isEmpty() && !initialGlobalEnabled) 0L else 1L)
  private val snapshotRef =
    AtomicReference(
      DomainRuleSnapshot(
        generationId = generationCounter.get(),
        globalEnabled = initialGlobalEnabled,
        rules = initialRules.toList(),
      )
    )
  private val eventsLock = Any()
  private val eventsRing = ArrayDeque<DomainAuditEvent>(maxEvents)
  @Volatile
  var eventLoggingOptIn: Boolean = false

  fun currentSnapshot(): DomainRuleSnapshot = snapshotRef.get()

  fun generationId(): Long = snapshotRef.get().generationId

  fun isGlobalEnabled(): Boolean = snapshotRef.get().globalEnabled

  fun setGlobalEnabled(enabled: Boolean): DomainRuleSnapshot {
    while (true) {
      val current = snapshotRef.get()
      val next =
        DomainRuleSnapshot(
          generationId = generationCounter.incrementAndGet(),
          globalEnabled = enabled,
          rules = current.rules,
        )
      if (snapshotRef.compareAndSet(current, next)) {
        return next
      }
    }
  }

  fun replaceAllRules(globalEnabled: Boolean, rules: List<DomainRule>): DomainRuleSnapshot {
    val sanitized = rules.take(maxRules).toList()
    val next =
      DomainRuleSnapshot(
        generationId = generationCounter.incrementAndGet(),
        globalEnabled = globalEnabled,
        rules = sanitized,
      )
    snapshotRef.set(next)
    return next
  }

  fun addRule(
    rawDomain: String,
    matchMode: DomainMatchMode = DomainMatchMode.INCLUDE_SUBDOMAINS,
    scope: DomainRuleScope = DomainRuleScope.GLOBAL,
    clientMac: String? = null,
    enabled: Boolean = true,
    nowMs: Long = System.currentTimeMillis(),
  ): Result<DomainRule> {
    val validation = DomainNormalizer.validateAndNormalize(rawDomain, matchMode)
    if (!validation.isValid) {
      return Result.failure(IllegalArgumentException(validation.errorReason ?: "Invalid domain"))
    }
    val normalizedMac =
      if (scope == DomainRuleScope.CLIENT) {
        DomainNormalizer.normalizeMac(clientMac)
          ?: return Result.failure(IllegalArgumentException("Valid MAC address required for CLIENT scope"))
      } else {
        null
      }

    while (true) {
      val current = snapshotRef.get()
      if (current.rules.size >= maxRules) {
        return Result.failure(IllegalStateException("Rule limit reached ($maxRules max rules)"))
      }
      val duplicate =
        current.rules.any { existing ->
          existing.normalizedDomain == validation.normalizedDomain &&
            existing.scope == scope &&
            existing.clientMac == normalizedMac
        }
      if (duplicate) {
        return Result.failure(
          IllegalArgumentException(
            "Rule already exists for '${validation.normalizedDomain}' (${scope.wireName}${normalizedMac?.let { ":$it" }.orEmpty()})",
          ),
        )
      }
      val ruleId =
        DomainNormalizer.stableRuleId(
          normalizedDomain = validation.normalizedDomain,
          matchMode = validation.effectiveMatchMode,
          scope = scope,
          clientMac = normalizedMac,
        )
      val newRule =
        DomainRule(
          id = ruleId,
          normalizedDomain = validation.normalizedDomain,
          displayDomain = validation.displayDomain,
          matchMode = validation.effectiveMatchMode,
          scope = scope,
          clientMac = normalizedMac,
          enabled = enabled,
          createdAtMs = nowMs,
          updatedAtMs = nowMs,
        )
      val next =
        DomainRuleSnapshot(
          generationId = generationCounter.incrementAndGet(),
          globalEnabled = current.globalEnabled,
          rules = current.rules + newRule,
        )
      if (snapshotRef.compareAndSet(current, next)) {
        return Result.success(newRule)
      }
    }
  }

  fun updateRule(
    ruleId: String,
    rawDomain: String? = null,
    matchMode: DomainMatchMode? = null,
    enabled: Boolean? = null,
    scope: DomainRuleScope? = null,
    clientMac: String? = null,
    nowMs: Long = System.currentTimeMillis(),
  ): Result<DomainRule> {
    while (true) {
      val current = snapshotRef.get()
      val existing =
        current.rules.firstOrNull { it.id == ruleId }
          ?: return Result.failure(NoSuchElementException("Rule '$ruleId' not found"))
      val targetScope = scope ?: existing.scope
      val targetMode = matchMode ?: existing.matchMode
      val validation =
        if (rawDomain != null) {
          val v = DomainNormalizer.validateAndNormalize(rawDomain, targetMode)
          if (!v.isValid) {
            return Result.failure(IllegalArgumentException(v.errorReason ?: "Invalid domain"))
          }
          v
        } else {
          DomainValidationResult(
            isValid = true,
            normalizedDomain = existing.normalizedDomain,
            displayDomain = existing.displayDomain,
            effectiveMatchMode = targetMode,
          )
      }
      val normalizedMac =
        if (targetScope == DomainRuleScope.CLIENT) {
          DomainNormalizer.normalizeMac(clientMac ?: existing.clientMac)
            ?: return Result.failure(IllegalArgumentException("Valid MAC address required for CLIENT scope"))
        } else {
          null
        }
      val duplicate =
        current.rules.any {
          it.id != ruleId &&
            it.normalizedDomain == validation.normalizedDomain &&
            it.scope == targetScope &&
            it.clientMac == normalizedMac
        }
      if (duplicate) {
        return Result.failure(
          IllegalArgumentException("Duplicate rule for '${validation.normalizedDomain}' in ${targetScope.wireName}"),
        )
      }
      val updated =
        existing.copy(
          normalizedDomain = validation.normalizedDomain,
          displayDomain = validation.displayDomain,
          matchMode = validation.effectiveMatchMode,
          scope = targetScope,
          clientMac = normalizedMac,
          enabled = enabled ?: existing.enabled,
          updatedAtMs = nowMs,
        )
      val next =
        DomainRuleSnapshot(
          generationId = generationCounter.incrementAndGet(),
          globalEnabled = current.globalEnabled,
          rules = current.rules.map { if (it.id == ruleId) updated else it },
        )
      if (snapshotRef.compareAndSet(current, next)) {
        return Result.success(updated)
      }
    }
  }

  fun deleteRule(ruleId: String): Boolean {
    while (true) {
      val current = snapshotRef.get()
      val remaining = current.rules.filterNot { it.id == ruleId }
      if (remaining.size == current.rules.size) return false
      val next =
        DomainRuleSnapshot(
          generationId = generationCounter.incrementAndGet(),
          globalEnabled = current.globalEnabled,
          rules = remaining,
        )
      if (snapshotRef.compareAndSet(current, next)) {
        return true
      }
    }
  }

  fun evaluateDnsQuery(
    hostname: String,
    isHotspotClientTraffic: Boolean,
    clientMac: String?,
  ): DomainPacketDecision =
    evaluateCandidate(
      hostname = hostname,
      isHotspotClientTraffic = isHotspotClientTraffic,
      clientMac = clientMac,
      isDnsPath = true,
    )

  fun evaluateHostname(
    hostname: String,
    isHotspotClientTraffic: Boolean,
    clientMac: String?,
  ): DomainPacketDecision =
    evaluateCandidate(
      hostname = hostname,
      isHotspotClientTraffic = isHotspotClientTraffic,
      clientMac = clientMac,
      isDnsPath = false,
    )

  private fun evaluateCandidate(
    hostname: String,
    isHotspotClientTraffic: Boolean,
    clientMac: String?,
    isDnsPath: Boolean,
  ): DomainPacketDecision {
    val snap = snapshotRef.get()
    val normalized = DomainNormalizer.normalizeWireHostname(hostname)
      ?: return DomainPacketDecision(allowed = true, generationId = snap.generationId)

    if (!isHotspotClientTraffic) {
      return DomainPacketDecision(
        allowed = true,
        reason = DomainDropOrSkipReason.DOMAIN_HOST_TRAFFIC_EXCLUDED,
        generationId = snap.generationId,
        normalizedHostname = normalized,
      )
    }

    val normalizedMac = DomainNormalizer.normalizeMac(clientMac)
    var sawClientRuleWithUnknownOwner = false

    for (rule in snap.rules) {
      if (!rule.enabled) continue
      if (!DomainNormalizer.matchesDomain(normalized, rule.normalizedDomain, rule.matchMode)) continue
      when (rule.scope) {
        DomainRuleScope.GLOBAL -> {
          if (snap.globalEnabled) {
            return DomainPacketDecision(
              allowed = false,
              matchedRule = rule,
              reason =
                if (isDnsPath) DomainDropOrSkipReason.DOMAIN_BLOCK_GLOBAL_DNS
                else DomainDropOrSkipReason.DOMAIN_BLOCK_GLOBAL_HOSTNAME,
              generationId = snap.generationId,
              normalizedHostname = normalized,
            )
          }
        }
        DomainRuleScope.CLIENT -> {
          if (normalizedMac == null) {
            sawClientRuleWithUnknownOwner = true
          } else if (rule.clientMac == normalizedMac) {
            return DomainPacketDecision(
              allowed = false,
              matchedRule = rule,
              reason =
                if (isDnsPath) DomainDropOrSkipReason.DOMAIN_BLOCK_CLIENT_DNS
                else DomainDropOrSkipReason.DOMAIN_BLOCK_CLIENT_HOSTNAME,
              generationId = snap.generationId,
              normalizedHostname = normalized,
            )
          }
        }
      }
    }

    return DomainPacketDecision(
      allowed = true,
      reason =
        if (sawClientRuleWithUnknownOwner) DomainDropOrSkipReason.DOMAIN_CLIENT_OWNER_UNKNOWN
        else DomainDropOrSkipReason.NONE,
      generationId = snap.generationId,
      normalizedHostname = normalized,
    )
  }

  fun recordEventIfOptedIn(
    ruleId: String?,
    normalizedDomain: String,
    scopeLabel: String,
    protocol: String,
    outcome: String,
    engine: String,
    timestampMs: Long = System.currentTimeMillis(),
    forceConfigAudit: Boolean = false,
  ) {
    if (!eventLoggingOptIn && !forceConfigAudit) return
    val event =
      DomainAuditEvent(
        id = "${timestampMs}-${eventsRing.size}",
        timestampMs = timestampMs,
        ruleId = ruleId,
        redactedDomain =
          if (forceConfigAudit) normalizedDomain
          else DomainNormalizer.redactDomainForEvent(normalizedDomain),
        scopeLabel = scopeLabel,
        protocol = protocol,
        outcome = outcome,
        engine = engine,
      )
    synchronized(eventsLock) {
      while (eventsRing.size >= maxEvents) {
        eventsRing.removeFirst()
      }
      eventsRing.addLast(event)
    }
  }

  fun recentEvents(limit: Int = 50): List<DomainAuditEvent> =
    synchronized(eventsLock) {
      val clamped = limit.coerceIn(1, maxEvents)
      eventsRing.toList().takeLast(clamped).asReversed()
    }

  fun clearEvents() {
    synchronized(eventsLock) {
      eventsRing.clear()
    }
  }

  fun exportEventsJson(limit: Int = maxEvents): String =
    JSONArray().apply {
      recentEvents(limit).forEach { ev ->
        put(
          JSONObject()
            .put("id", ev.id)
            .put("timestamp_ms", ev.timestampMs)
            .put("rule_id", ev.ruleId ?: JSONObject.NULL)
            .put("redacted_domain", ev.redactedDomain)
            .put("scope", ev.scopeLabel)
            .put("protocol", ev.protocol)
            .put("outcome", ev.outcome)
            .put("engine", ev.engine),
        )
      }
    }.toString(2)

  fun exportRulesJson(): String {
    val snap = currentSnapshot()
    return JSONObject()
      .put("schema_version", 1)
      .put("global_enabled", snap.globalEnabled)
      .put("generation_id", snap.generationId)
      .put(
        "rules",
        JSONArray().apply {
          snap.rules.forEach { r ->
            put(
              JSONObject()
                .put("id", r.id)
                .put("domain", r.normalizedDomain)
                .put("display_domain", r.displayDomain)
                .put("match_mode", r.matchMode.wireName)
                .put("scope", r.scope.wireName)
                .put("client_mac", r.clientMac ?: JSONObject.NULL)
                .put("enabled", r.enabled)
                .put("created_at_ms", r.createdAtMs)
                .put("updated_at_ms", r.updatedAtMs),
            )
          }
        },
      )
      .toString()
  }

  fun importRulesJson(rawJson: String, nowMs: Long = System.currentTimeMillis()): Result<Int> {
    if (rawJson.length > 256 * 1024) {
      return Result.failure(IllegalArgumentException("Import JSON exceeds 256 KB limit."))
    }
    return runCatching {
      val root = JSONObject(rawJson)
      val arr = root.optJSONArray("rules") ?: throw IllegalArgumentException("Missing 'rules' array.")
      if (arr.length() > maxRules) {
        throw IllegalArgumentException("Import contains ${arr.length()} rules (max $maxRules).")
      }
      val globalEnabled = root.optBoolean("global_enabled", currentSnapshot().globalEnabled)
      val imported = mutableListOf<DomainRule>()
      val dedupKeys = HashSet<String>()
      for (i in 0 until arr.length()) {
        val obj = arr.optJSONObject(i) ?: continue
        val domainRaw = obj.optString("domain", "")
        val mode = DomainMatchMode.fromWire(obj.optString("match_mode")) ?: DomainMatchMode.INCLUDE_SUBDOMAINS
        val scope = DomainRuleScope.fromWire(obj.optString("scope")) ?: DomainRuleScope.GLOBAL
        val macRaw = obj.optString("client_mac", "").takeIf { it.isNotBlank() && it != "null" }
        val validation = DomainNormalizer.validateAndNormalize(domainRaw, mode)
        if (!validation.isValid) {
          throw IllegalArgumentException("Rule #$i: ${validation.errorReason}")
        }
        val normalizedMac =
          if (scope == DomainRuleScope.CLIENT) {
            DomainNormalizer.normalizeMac(macRaw)
              ?: throw IllegalArgumentException("Rule #$i: Invalid CLIENT MAC.")
          } else {
            null
          }
        val key = "${scope.wireName}|${normalizedMac.orEmpty()}|${validation.normalizedDomain}"
        if (!dedupKeys.add(key)) continue
        val ruleId = DomainNormalizer.stableRuleId(validation.normalizedDomain, validation.effectiveMatchMode, scope, normalizedMac)
        imported.add(
          DomainRule(
            id = ruleId,
            normalizedDomain = validation.normalizedDomain,
            displayDomain = validation.displayDomain,
            matchMode = validation.effectiveMatchMode,
            scope = scope,
            clientMac = normalizedMac,
            enabled = obj.optBoolean("enabled", true),
            createdAtMs = obj.optLong("created_at_ms", nowMs),
            updatedAtMs = nowMs,
          ),
        )
      }
      replaceAllRules(globalEnabled, imported)
      imported.size
    }
  }
}
