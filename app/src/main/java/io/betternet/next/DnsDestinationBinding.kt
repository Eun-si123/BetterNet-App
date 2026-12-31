package io.betternet.next

import java.io.ByteArrayInputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocketFactory

/**
 * One short-lived A/AAAA mapping for a restricted test destination. This is
 * NOT a DNS resolver or proof of upstream authenticity: the caller must obtain
 * the reply from the independently verified DNS-over-TLS CONNECT path and
 * correlate it to the original selected-app TUN query before invoking this.
 * The permitted test IPs must come from an independent owner-approved allowlist,
 * NEVER from the same untrusted DNS answer being checked.
 *
 * A host such as example.com normally answers with several A records. Each
 * answer must be an A/AAAA record for the exact question name (pointer to the
 * question, no CNAME); answers outside the allowlist are removed from the
 * reply the app receives, so the app can only pick an approved, routed IP.
 * No authority records; at most one EDNS(0) OPT pseudo-record, only when the
 * query carried one. Unsupported DNS answers fail closed rather than silently
 * authorizing an unrelated TCP destination.
 */
internal class DnsDestinationBinding private constructor(
    val hostname: String,
    /** Approved answers in resolver order; never empty. */
    val addresses: Set<InetAddress>,
    private val createdAtMillis: Long,
    private val ttlMillis: Long,
    /** The correlated reply reduced to approved answers: this, not the raw
     * upstream message, is the only DNS answer written to the TUN. */
    internal val deliveredResponse: ByteArray,
) {
    /** First approved answer (resolver order). */
    val address: InetAddress get() = addresses.first()

    internal fun isFreshAt(nowMillis: Long): Boolean =
        nowMillis >= createdAtMillis && nowMillis - createdAtMillis < ttlMillis

    fun allows(syn: TunIngressResult.Packet, nowMillis: Long): Boolean {
        val header = parseTunPacketHeader(syn.bytes, syn.bytes.size) ?: return false
        if (header.protocol != 6 || header.destinationPort != 443 ||
            header.destination !in addresses || !isFreshAt(nowMillis)) return false
        val offset = header.transportOffset
        return (syn.bytes[offset + 13].toInt() and 0xff) == 0x02
    }

    companion object {
        /** Upper bound on answers inspected; matches the app's IP allowlist size. */
        const val MAX_ANSWERS = 8

        fun fromCorrelatedResponse(
            query: ByteArray, response: ByteArray, expectedHost: String,
            allowedTestAddress: InetAddress, nowMillis: Long,
        ): DnsDestinationBinding? = fromCorrelatedResponse(
            query, response, expectedHost, listOf(allowedTestAddress), nowMillis
        )

        fun fromCorrelatedResponse(
            query: ByteArray, response: ByteArray, expectedHost: String,
            allowedTestAddresses: Collection<InetAddress>, nowMillis: Long,
        ): DnsDestinationBinding? {
            if (!isValidGatewayName(expectedHost) || nowMillis < 0 ||
                allowedTestAddresses.isEmpty() ||
                !isSupportedDnsQueryMessage(query) || response.size !in 17..1232 ||
                !hasMatchingDnsQuestion(query, 0, query.size, response)) return null
            fun u16(bytes: ByteArray, offset: Int): Int =
                ((bytes[offset].toInt() and 255) shl 8) or (bytes[offset + 1].toInt() and 255)
            val answerCount = u16(response, 6)
            val additionalCount = u16(response, 10)
            if (answerCount !in 1..MAX_ANSWERS || u16(response, 8) != 0 ||
                additionalCount !in 0..1 ||
                (response[3].toInt() and 0x0f) != 0) return null
            var at = 12
            val labels = mutableListOf<String>()
            while (at < query.size) {
                val size = query[at++].toInt() and 255
                if (size == 0) break
                if (size !in 1..63 || at + size > query.size) return null
                val label = query.copyOfRange(at, at + size).toString(Charsets.US_ASCII)
                if (!label.all { it in 'a'..'z' || it in 'A'..'Z' ||
                    it in '0'..'9' || it == '-' }) return null
                labels.add(label)
                at += size
            }
            val questionNameEnd = at
            if (labels.joinToString(".").lowercase() != expectedHost.lowercase() ||
                at + 4 > query.size) return null
            val type = u16(query, at)
            if (type != 1 && type != 28) return null
            at += 4
            val questionEnd = at
            val addressLength = if (type == 1) 4 else 16
            val allowed = allowedTestAddresses.toSet()
            // Approved address -> (TTL, record bytes), in resolver order.
            val approved = LinkedHashMap<InetAddress, Pair<Long, ByteArray>>()
            repeat(answerCount) {
                // Only an answer pointing to the exact question name is supported.
                if (at + 12 > response.size || u16(response, at) != 0xc00c ||
                    u16(response, at + 2) != type || u16(response, at + 4) != 1) return null
                val ttl = ((response[at + 6].toLong() and 255) shl 24) or
                    ((response[at + 7].toLong() and 255) shl 16) or
                    ((response[at + 8].toLong() and 255) shl 8) or
                    (response[at + 9].toLong() and 255)
                if (u16(response, at + 10) != addressLength ||
                    at + 12 + addressLength > response.size) return null
                val recordEnd = at + 12 + addressLength
                // A compromised or misconfigured resolver must not turn the test
                // gateway into an arbitrary destination or private-network proxy.
                val resolved = InetAddress.getByAddress(response.copyOfRange(at + 12, recordEnd))
                if (ttl > 0L && resolved in allowed && resolved !in approved) {
                    approved[resolved] = ttl to response.copyOfRange(at, recordEnd)
                }
                at = recordEnd
            }
            val answerEnd = at
            if (additionalCount == 0) {
                if (answerEnd != response.size) return null
            } else {
                // Normal EDNS-aware resolvers append an OPT pseudo-record.
                // It is not an address grant: reject unrequested OPT, EDNS
                // errors/versions/flags, malformed options and trailing bytes.
                if (u16(query, 10) != 1 || response.size - answerEnd < 11 ||
                    response[answerEnd] != 0.toByte() ||
                    u16(response, answerEnd + 1) != 41 ||
                    u16(response, answerEnd + 3) !in 512..4096 ||
                    u16(response, answerEnd + 5) != 0 ||
                    (u16(response, answerEnd + 7) and 0x7fff) != 0 ||
                    answerEnd + 11 + u16(response, answerEnd + 9) != response.size) return null
                var option = answerEnd + 11
                while (option < response.size) {
                    if (option + 4 > response.size) return null
                    option += 4 + u16(response, option + 2)
                }
                if (option != response.size) return null
            }
            // The correlated question was uncompressed with byte-exact
            // QTYPE/QCLASS; only DNS QNAME ASCII case may differ (RFC 4343).
            if (questionNameEnd < 13 || approved.isEmpty()) return null
            val delivered = if (approved.size == answerCount) response.clone() else {
                // Drop unapproved answers; keep header flags, question and OPT.
                val header = response.copyOfRange(0, questionEnd).apply {
                    this[6] = 0
                    this[7] = approved.size.toByte()
                }
                approved.values.fold(header) { bytes, (_, record) -> bytes + record } +
                    response.copyOfRange(answerEnd, response.size)
            }
            val ttlSeconds = minOf(approved.values.minOf { it.first }, 60L)
            return DnsDestinationBinding(expectedHost.lowercase(), approved.keys.toSet(),
                nowMillis, ttlSeconds * 1000L, delivered)
        }
    }
}

/**
 * Preflight an explicitly approved test DNS question BEFORE resolving or
 * authenticating to a gateway. A syntactically valid query for another host
 * must not leak through the selected-app tunnel just because the response
 * would later fail destination authorization.
 *
 * The DNS question type follows the independently approved destination IP,
 * not the TUN IP family (IPv6 apps can legitimately ask for A records).
 */
internal fun isApprovedTestDnsQuestion(
    query: ByteArray, expectedHost: String, allowedTestAddress: InetAddress,
): Boolean = isApprovedTestDnsQuestionOfType(
    query, expectedHost, if (allowedTestAddress.address.size == 4) 1 else 28
)

/** Preserve an unconsumed, fresh, already authenticated DNS A/AAAA grant
 * during a parallel query for the *same name* in the unapproved address
 * family. This query must not grant a new address, contact a gateway, renew
 * the TTL or authorize any additional destination. Malformed or unrelated
 * queries still revoke the one-use binding.
 */
internal fun isComplementaryAddressDnsQuery(
    request: TunIngressResult.Packet,
    approved: DnsDestinationBinding,
    nowMillis: Long,
): Boolean {
    if (!approved.isFreshAt(nowMillis) || !isSupportedDnsTunQuery(request)) return false
    val query = request.bytes.copyOfRange(
        request.header.transportOffset + 8, request.bytes.size
    )
    return isComplementaryTestDnsQuestion(query, approved.hostname, approved.address)
}

/** The user-approved A1 test route has exactly one IP family. A valid
 * query for the opposite family is a policy-filtered *same-host* request,
 * not another authenticated DNS address grant.
 */
internal fun isComplementaryTestDnsQuestion(
    query: ByteArray, approvedHost: String, approvedAddress: InetAddress,
): Boolean = isApprovedTestDnsQuestionOfType(
    query, approvedHost, if (approvedAddress.address.size == 4) 28 else 1
)

private fun isApprovedTestDnsQuestionOfType(
    query: ByteArray, expectedHost: String, expectedType: Int,
): Boolean {
    if (!isValidGatewayName(expectedHost) || !isSupportedDnsQueryMessage(query)) return false
    var at = 12
    for (label in expectedHost.split('.')) {
        if (at >= query.size || (query[at].toInt() and 255) != label.length) return false
        at++
        for (character in label) {
            if (at >= query.size ||
                (query[at++].toInt() and 255).toChar().lowercaseChar() != character.lowercaseChar()) {
                return false
            }
        }
    }
    if (at + 5 > query.size || query[at++] != 0.toByte()) return false
    val questionType = ((query[at].toInt() and 255) shl 8) or
        (query[at + 1].toInt() and 255)
    return questionType == expectedType &&
        query[at + 2] == 0.toByte() && query[at + 3] == 1.toByte()
}

/**
 * Dormant A1 composition. A DNS-correlated IP and a matching, validated SYN
 * must be present BEFORE the bearer credential or gateway socket is used.
 * CONNECT pins the numeric DNS-authorized IP, not a second hostname lookup.
 * This does not prove that a remote gateway enforces its requested target.
 * The caller still owns OS consent, single-app TUN scope and pump scheduling.
 * The initial SYN is already consumed by the TUN dispatcher; after CONNECT
 * succeeds, emit its SYN-ACK here so the first packet is never silently lost.
 * If the TUN write fails, close the authenticated tunnel immediately.
 */
internal fun connectDnsBoundTestTcpBridge(
    binding: DnsDestinationBinding,
    syn: TunIngressResult.Packet,
    nowMillis: Long,
    tunOutput: OutputStream,
    gatewayAddress: InetSocketAddress,
    gatewayName: String,
    bearerToken: String,
    timeoutMs: Int,
    mtu: Int,
    serverIsn: Long,
    protect: (Socket) -> Boolean,
    tlsFactory: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory,
    bind: (Socket) -> Unit = {},
    tcpConnectBudgetMs: Int? = null,
): OfflineTcpTunBridge {
    require(binding.allows(syn, nowMillis) &&
        buildTcpSynAck(syn, serverIsn, mtu) != null) {
        "A fresh authorized TCP SYN is required before gateway access"
    }
    // The binding may approve several A/AAAA answers; CONNECT pins the one
    // the app actually dialed, which allows() has just checked.
    val destination = syn.header.destination
    val tunnel = connectAuthenticatedPinnedIpTestTunnel(
        gatewayAddress, gatewayName, timeoutMs, protect, destination, 443,
        bearerToken, tlsFactory = tlsFactory, bind = bind,
        tcpConnectBudgetMs = tcpConnectBudgetMs,
    )
    return try {
        // CONNECT has its own whole-response deadline. Once authenticated,
        // a long gateway read must not starve TUN ACKs, retries or cancellation.
        // A read timeout means "no bytes yet", not EOF or a second CONNECT.
        tunnel.soTimeout = 200
        val bridge = OfflineTcpTunBridge(tunnel.inputStream, tunnel.outputStream, mtu, serverIsn,
            allowedDestination = destination,
            // TLS output shutdown sends close_notify without discarding the
            // still-readable response half of the authenticated CONNECT stream.
            // Closing outputStream itself may close both directions.
            upstreamHalfClose = { tunnel.shutdownOutput() },
            onClose = { tunnel.close() })
        check(bridge.pumpOneTunPacket(ByteArrayInputStream(syn.bytes), tunOutput, nowMillis)) {
            "Initial authorized SYN could not start the bridge"
        }
        bridge
    } catch (failure: Throwable) {
        try { tunnel.close() } catch (closeFailure: Throwable) { if (closeFailure !== failure) failure.addSuppressed(closeFailure) }
        throw failure
    }
}
