package io.betternet.next

import java.net.InetAddress

/**
 * User-entered, memory-only configuration for a future single-app A1 test.
 * Construction does not resolve a hostname, dial a socket, request VPN consent,
 * establish a TUN, or persist a credential. Never log this object.
 */
internal class RestrictedTestConfiguration(
    val gatewayName: String,
    val gatewayPort: Int,
    val dnsServerName: String,
    val approvedHost: String,
    numericApprovedIps: String,
    val bearerToken: String,
) {
    /** Every owner-approved IP of [approvedHost], e.g. all of its A records.
     * Comma- or space-separated numeric literals, one IP family, at most 8. */
    val approvedAddresses: List<InetAddress> = parseNumericApprovedAddresses(numericApprovedIps)
    val approvedAddress: InetAddress get() = approvedAddresses.first()

    init {
        require(isValidGatewayName(gatewayName)) { "Invalid gateway name" }
        require(gatewayPort in 1..65535) { "Invalid gateway port" }
        require(isValidGatewayName(dnsServerName)) { "Invalid DNS server name" }
        require(isValidGatewayName(approvedHost)) { "Invalid destination name" }
        require(bearerToken.length in 16..256 && bearerToken.all {
            it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_'
        }) { "Invalid gateway credential" }
        // An owner-approved public test destination must not be an accidental
        // private-network proxy. The gateway enforces its own allowlist too.
        require(approvedAddresses.all(::isPublicTestDestination)) {
            "A public test destination is required"
        }
        // Validate against the exact TUN addresses before accepting the config.
        newTunPlan()
    }

    fun newTunPlan(): RestrictedTestTunPlan {
        // Documentation/benchmark addresses are only virtual local TUN endpoints.
        // They are not relay addresses and are never sent to the gateway.
        val ipv6 = approvedAddress.address.size == 16
        val client = if (ipv6) byteArrayOf(
            0x20, 0x01, 0x0d, 0xb8.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
        ) else byteArrayOf(198.toByte(), 18, 0, 2)
        val dns = client.copyOf().apply { this[lastIndex] = 1 }
        return RestrictedTestTunPlan(
            InetAddress.getByAddress(client), InetAddress.getByAddress(dns),
            approvedAddress, 1280, approvedAddresses.drop(1)
        )
    }

    // A credential must never appear in crash logs or accidental UI interpolation.
    override fun toString(): String =
        "RestrictedTestConfiguration(gateway=$gatewayName:$gatewayPort, " +
            "destination=$approvedHost, credential=[redacted])"
}

/** Parse "host:port" (port defaults to 443); null when either part is invalid. */
internal fun parseGatewayAddress(value: String): Pair<String, Int>? {
    val colon = value.lastIndexOf(':')
    val host = if (colon < 0) value else value.substring(0, colon)
    val port = if (colon < 0) 443 else value.substring(colon + 1).let { text ->
        if (text.length in 1..5 && text.all(Char::isDigit)) text.toInt() else return null
    }
    return if (isValidGatewayName(host) && port in 1..65535) host to port else null
}

/** Same rule the configuration and gateway apply to the bearer token. */
internal fun isValidTestToken(token: String): Boolean = token.length in 16..256 && token.all {
    it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_'
}

/** A shareable failure summary with this configuration's credential and names removed. */
internal fun RestrictedTestConfiguration.failureDetail(
    failure: Throwable, stage: A1FailureStage?,
): A1FailureDetail = A1FailureDetail.of(
    failure, stage, secrets = listOf(bearerToken),
    hostNames = listOf(gatewayName, dnsServerName, approvedHost),
)

/** Per-attempt budget for one gateway transaction (TCP, TLS, CONNECT, inner
 * TLS / DNS answer). Cellular to a home gateway can need several seconds;
 * the DNS-over-TLS exchange gets its own budget of the same size. */
internal const val A1_GATEWAY_TIMEOUT_MS = 8_000

private fun parseNumericApprovedAddresses(value: String): List<InetAddress> {
    val parts = value.split(',', ' ', '\n', '\t').filter { it.isNotEmpty() }
    require(parts.size in 1..DnsDestinationBinding.MAX_ANSWERS) {
        "Between 1 and ${DnsDestinationBinding.MAX_ANSWERS} destination IPs are required"
    }
    val addresses = parts.map(::parseNumericApprovedAddress)
    require(addresses.distinct().size == addresses.size) { "Duplicate destination IP" }
    require(addresses.all { it.address.size == addresses[0].address.size }) {
        "Destination IPs must use one IP family"
    }
    return addresses
}

/** Only numeric IPv4/IPv6 literals are accepted; no DNS lookup for an IP allowlist. */
private fun parseNumericApprovedAddress(value: String): InetAddress {
    require(value.isNotEmpty() && value == value.trim() && '%' !in value) {
        "A numeric destination IP is required"
    }
    if (':' in value) {
        require(value.all { it in '0'..'9' || it in 'a'..'f' ||
            it in 'A'..'F' || it == ':' || it == '.' }) { "Invalid IPv6 literal" }
        return try {
            InetAddress.getByName(value).also { require(it.address.size == 16) }
        } catch (_: java.net.UnknownHostException) {
            throw IllegalArgumentException("Invalid IPv6 literal")
        }
    }
    val parts = value.split('.')
    require(parts.size == 4 && parts.all {
        it.length in 1..3 && it.all(Char::isDigit) &&
            (it.length == 1 || it[0] != '0') && (it.toIntOrNull()?.let { number -> number in 0..255 } == true)
    }) { "Invalid IPv4 literal" }
    return InetAddress.getByAddress(parts.map { it.toInt().toByte() }.toByteArray())
}

/**
 * Fail closed for non-global, documentation and translation/benchmark ranges.
 * InetAddress.isSiteLocalAddress alone misses CGNAT (100.64/10) and test nets.
 * This is a UI test-destination gate, not a substitute for the gateway allowlist.
 */
private fun isPublicTestDestination(address: InetAddress): Boolean {
    if (address.isAnyLocalAddress || address.isLoopbackAddress ||
        address.isLinkLocalAddress || address.isSiteLocalAddress || address.isMulticastAddress) {
        return false
    }
    val bytes = address.address
    fun octet(index: Int) = bytes[index].toInt() and 0xff
    if (bytes.size == 4) {
        val a = octet(0)
        val b = octet(1)
        val c = octet(2)
        return when {
            a == 0 || a >= 224 -> false // "this network" and reserved/broadcast
            a == 100 && b in 64..127 -> false // shared CGNAT space
            a == 192 && b == 0 && (c == 0 || c == 2) -> false // protocol/docs
            a == 192 && b == 88 && c == 99 -> false // deprecated 6to4 relay
            a == 198 && b in 18..19 -> false // benchmarking (198.18/15)
            a == 198 && b == 51 && c == 100 -> false // TEST-NET-2
            a == 203 && b == 0 && c == 113 -> false // TEST-NET-3
            else -> true
        }
    }
    if (bytes.size != 16) return false
    // Global unicast only; excludes ULA, unspecified, link-local and IPv4 mapping.
    if (octet(0) !in 0x20..0x3f) return false
    return when {
        octet(0) == 0x20 && octet(1) == 0x01 &&
            octet(2) == 0x0d && octet(3) == 0xb8 -> false // documentation
        octet(0) == 0x20 && octet(1) == 0x01 && octet(2) == 0x00 &&
            (octet(3) and 0xf0) in listOf(0x10, 0x20) -> false // ORCHID / ORCHIDv2, not Internet-routable
        octet(0) == 0x20 && octet(1) == 0x02 -> false // 6to4 embeds IPv4
        octet(0) == 0x20 && octet(1) == 0x01 &&
            octet(2) == 0 && octet(3) == 0 -> false // Teredo embeds IPv4
        else -> true
    }
}
