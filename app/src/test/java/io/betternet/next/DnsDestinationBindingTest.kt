package io.betternet.next

import java.net.InetAddress
import java.net.InetSocketAddress
import org.junit.Assert.*
import org.junit.Test

/** No real DNS, Android VPN or network use: fixed synthetic DNS answers. */
class DnsDestinationBindingTest {
    internal fun query(type: Int): ByteArray = byteArrayOf(
        0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        3, 'd'.code.toByte(), 'n'.code.toByte(), 's'.code.toByte(),
        7, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(), 'm'.code.toByte(),
        'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
        0, 0, type.toByte(), 0, 1,
    )

    internal fun response(query: ByteArray, address: ByteArray, ttl: Int = 30): ByteArray =
        query.clone().apply {
            this[2] = 0x81.toByte()
            this[3] = 0x80.toByte()
            this[7] = 1 // one answer
        } + byteArrayOf(
            0xc0.toByte(), 0x0c, 0, query[query.size - 3], 0, 1,
            0, 0, 0, ttl.toByte(), 0, address.size.toByte(),
        ) + address

    internal fun bindingFor(syn: TunIngressResult.Packet, now: Long = 100): DnsDestinationBinding {
        val q = query(if (syn.header.ipVersion == 4) 1 else 28)
        return DnsDestinationBinding.fromCorrelatedResponse(
            q, response(q, syn.header.destination.address), "dns.example",
            syn.header.destination, now
        )!!
    }

    @Test fun authorizesOnlyMatchingIpv4AndIpv6SynUntilTtl() {
        val packets = TunTcpSynAckTest()
        for (version in listOf(4, 6)) {
            val syn = packets.request(version)
            val binding = bindingFor(syn)
            assertEquals("dns.example", binding.hostname)
            assertEquals(syn.header.destination, binding.address)
            assertTrue(binding.allows(syn, 100))
            assertTrue(binding.allows(syn, 30_099))
            assertFalse(binding.allows(syn, 30_100))
            assertFalse(binding.allows(syn, 99))
            assertFalse(binding.allows(packets.request(version, destinationSeed = 80), 100))
            assertFalse(binding.allows(packets.request(version, destinationPort = 80), 100))
            assertFalse(binding.allows(packets.request(version, flags = 0x10), 100))
        }
    }

    @Test fun correlatedCaseNormalizedAnswerStillGrantsOnlyApprovedDestination() {
        val syn = TunTcpSynAckTest().request(4)
        val q = query(1).apply { this[13] = 'D'.code.toByte() }
        val normalized = query(1)
        val answer = response(normalized, syn.header.destination.address)
        assertNotNull(DnsDestinationBinding.fromCorrelatedResponse(
            q, answer, "dns.example", syn.header.destination, 100))
        assertNull(DnsDestinationBinding.fromCorrelatedResponse(
            q, answer.clone().apply { this[13] = 'x'.code.toByte() },
            "dns.example", syn.header.destination, 100))
    }

    @Test fun dnsGrantAndTunPacketPumpMustUseSameMonotonicClock() {
        val syn = TunTcpSynAckTest().request(4)
        val elapsed = 12_345_678L // Synthetic elapsedRealtime() milliseconds.
        val binding = bindingFor(syn, elapsed)
        assertTrue(binding.allows(syn, elapsed + 1))
        assertTrue(binding.allows(syn, elapsed + 29_999))
        assertFalse(binding.allows(syn, elapsed + 30_000))
        // Mixing System.currentTimeMillis() with elapsedRealtime() silently
        // rejects a valid grant. The production DNS default must be monotonic.
        assertFalse(binding.allows(syn, 1_800_000_000_000L))
    }

    @Test fun rejectsUnrelatedOrMalformedDnsAnswers() {
        for (version in listOf(4, 6)) {
            val syn = TunTcpSynAckTest().request(version)
            val q = query(if (version == 4) 1 else 28)
            val good = response(q, syn.header.destination.address)
            fun parse(query: ByteArray = q, response: ByteArray = good,
                      host: String = "dns.example",
                      allowed: InetAddress = syn.header.destination) =
                DnsDestinationBinding.fromCorrelatedResponse(query, response, host, allowed, 100)
            assertNotNull(parse())
            assertNull(parse(host = "other.example"))
            // Even a valid, correlated DNS reply cannot authorize a different
            // IP from the independently approved test destination.
            assertNull(parse(allowed = InetAddress.getByAddress(
                ByteArray(if (version == 4) 4 else 16) { 1 })))
            assertNull(parse(response = good.clone().apply { this[1] = 0x35 })) // wrong DNS ID
            assertNull(parse(response = good.clone().apply { this[3] = 0x83.toByte() })) // NXDOMAIN
            assertNull(parse(response = good.clone().apply { this[7] = 2 })) // multiple answers
            assertNull(parse(response = good.clone().apply { this[9] = 1 })) // authority
            assertNull(parse(response = good.clone().apply { this[11] = 1 })) // extra records
            assertNull(parse(response = good.clone().apply { this[q.size] = 0 })) // wrong name
            assertNull(parse(response = good.clone().apply { this[q.size + 3] = 5 })) // CNAME
            assertNull(parse(response = good.clone().apply { this[q.size + 9] = 0 })) // zero TTL
            assertNull(parse(response = good + byteArrayOf(0))) // trailing bytes
            assertNull(parse(response = good.copyOf(good.size - 1))) // short RDATA
            assertNull(parse(response = response(q, syn.header.destination.address, 0)))
            assertNull(parse(query = q.clone().apply { this[2] = 0x81.toByte() }))
        }
    }

    @Test fun ednsQueryAcceptsOnlyMinimalCorrelatedOptResponse() {
        // Common EDNS(0) queries carry one OPT; a normal resolver can echo
        // an OPT after the answer. This must not make A1 DNS binding fail.
        val opt = byteArrayOf(0, 0, 41, 4, 0xd0.toByte(), 0, 0, 0, 0, 0, 0)
        for (version in listOf(4, 6)) {
            val syn = TunTcpSynAckTest().request(version)
            val base = query(if (version == 4) 1 else 28)
            val ednsQuery = base.clone().apply { this[11] = 1 } + opt
            val baseResponse = response(base, syn.header.destination.address)
            val ednsResponse = baseResponse.clone().apply { this[11] = 1 } + opt
            fun parse(q: ByteArray, r: ByteArray) = DnsDestinationBinding.fromCorrelatedResponse(
                q, r, "dns.example", syn.header.destination, 100)
            assertTrue(isSupportedDnsQueryMessage(ednsQuery))
            assertNotNull(parse(ednsQuery, ednsResponse))
            assertNotNull(parse(ednsQuery, baseResponse)) // Resolver omitted OPT.
            assertNull(parse(base, ednsResponse)) // Unsolicited additional record.
            assertNull(parse(ednsQuery, ednsResponse.clone().apply { this[11] = 2 }))
            val at = baseResponse.size
            val invalid = listOf(
                ednsResponse.clone().apply { this[at] = 1 }, // non-root NAME
                ednsResponse.clone().apply { this[at + 2] = 42 }, // non-OPT
                ednsResponse.clone().apply { this[at + 3] = 0 }, // UDP budget too small
                ednsResponse.clone().apply { this[at + 5] = 1 }, // extended RCODE
                ednsResponse.clone().apply { this[at + 6] = 1 }, // EDNS version
                ednsResponse.clone().apply { this[at + 8] = 1 }, // unknown flags
                ednsResponse.clone().apply { this[at + 10] = 1 }, // nonzero RDLEN
                ednsResponse + byteArrayOf(0), // undeclared trailing data
            )
            invalid.forEachIndexed { index, bad ->
                assertNull("Invalid EDNS response $version/$index", parse(ednsQuery, bad))
            }
        }
    }

    @Test fun invalidSynCannotOpenOrProtectGatewaySocket() {
        val packets = TunTcpSynAckTest()
        val syn = packets.request(4)
        val binding = bindingFor(syn)
        var protectionCalls = 0
        for (invalid in listOf(
            packets.request(4, destinationSeed = 80),
            packets.request(4, destinationPort = 80),
            packets.request(4, flags = 0x10),
        )) {
            try {
                connectDnsBoundTestTcpBridge(
                    binding, invalid, 100, java.io.ByteArrayOutputStream(),
                    InetSocketAddress(InetAddress.getLoopbackAddress(), 9), "gateway.example",
                    "TestOnlyOpaqueToken0123456789", 1000, 1280, 99,
                    { protectionCalls++; true },
                )
                fail("Invalid SYN was accepted")
            } catch (_: IllegalArgumentException) { }
        }
        assertEquals(0, protectionCalls)
    }

    private fun ipv4(value: String) = InetAddress.getByName(value)

    /** A reply carrying several A records, as example.com returns via 8.8.8.8. */
    internal fun multiResponse(query: ByteArray, addresses: List<ByteArray>, ttl: Int = 30): ByteArray =
        query.clone().apply {
            this[2] = 0x81.toByte()
            this[3] = 0x80.toByte()
            this[7] = addresses.size.toByte()
        } + addresses.fold(byteArrayOf()) { bytes, address ->
            bytes + byteArrayOf(
                0xc0.toByte(), 0x0c, 0, query[query.size - 3], 0, 1,
                0, 0, 0, ttl.toByte(), 0, address.size.toByte(),
            ) + address
        }

    @Test fun everyApprovedARecordIsGrantedAndDeliveredUnchanged() {
        val first = ipv4("172.66.147.243")
        val second = ipv4("104.20.23.154")
        val q = query(1)
        val answer = multiResponse(q, listOf(first.address, second.address))
        val binding = DnsDestinationBinding.fromCorrelatedResponse(
            q, answer, "dns.example", listOf(second, first), 100)!!
        assertEquals(listOf(first, second), binding.addresses.toList()) // resolver order
        assertArrayEquals(answer, binding.deliveredResponse)
        val packets = TunTcpSynAckTest()
        // A single-IP allowlist (the old behaviour) must still refuse the other answer's SYN.
        val narrow = DnsDestinationBinding.fromCorrelatedResponse(q, answer, "dns.example", first, 100)!!
        assertEquals(setOf(first), narrow.addresses)
        assertFalse(narrow.allows(packets.request(4, destinationSeed = 80), 100))
    }

    @Test fun unapprovedAnswersAreRemovedFromTheReplyTheAppSees() {
        val approved = ipv4("104.20.23.154")
        val other = ipv4("172.66.147.243")
        for (ednsQuery in listOf(false, true)) {
            val opt = byteArrayOf(0, 0, 41, 4, 0xd0.toByte(), 0, 0, 0, 0, 0, 0)
            val base = query(1)
            val q = if (ednsQuery) base.clone().apply { this[11] = 1 } + opt else base
            val raw = multiResponse(base, listOf(other.address, approved.address))
            val answer = if (ednsQuery) raw.clone().apply { this[11] = 1 } + opt else raw
            val binding = DnsDestinationBinding.fromCorrelatedResponse(
                q, answer, "dns.example", listOf(approved), 100)!!
            assertEquals(setOf(approved), binding.addresses)
            val delivered = binding.deliveredResponse
            assertEquals(1, delivered[7].toInt())
            val expected = multiResponse(base, listOf(approved.address)).let {
                if (ednsQuery) it.clone().apply { this[11] = 1 } + opt else it
            }
            assertArrayEquals(expected, delivered)
            // The reduced reply is itself a valid, correlated, approved answer.
            assertNotNull(DnsDestinationBinding.fromCorrelatedResponse(
                q, delivered, "dns.example", listOf(approved), 100))
        }
    }

    @Test fun multiAnswerRepliesStillFailClosed() {
        val a = ipv4("172.66.147.243")
        val b = ipv4("104.20.23.154")
        val q = query(1)
        fun parse(response: ByteArray, allowed: List<InetAddress> = listOf(a, b)) =
            DnsDestinationBinding.fromCorrelatedResponse(q, response, "dns.example", allowed, 100)
        val good = multiResponse(q, listOf(a.address, b.address))
        assertNotNull(parse(good))
        assertNull(parse(good, listOf(ipv4("93.184.216.34")))) // no approved answer
        assertNull(parse(good.clone().apply { this[7] = 3 })) // declared more than present
        assertNull(parse(good + byteArrayOf(0))) // trailing bytes
        assertNull(parse(good.clone().apply { this[q.size + 16 + 3] = 5 })) // 2nd answer CNAME
        assertNull(parse(good.clone().apply { this[q.size + 16 + 1] = 0x20 })) // 2nd answer other name
        assertNull(parse(multiResponse(q, List(9) { a.address }))) // too many answers
        // A zero-TTL record grants nothing; the other one still does.
        val zero = good.clone().apply { this[q.size + 9] = 0 }
        assertEquals(setOf(b), parse(zero)!!.addresses)
    }

    @Test fun ednsResponseMayCarryWellFormedOptionsSuchAsPadding() {
        val opt = byteArrayOf(0, 0, 41, 4, 0xd0.toByte(), 0, 0, 0, 0, 0, 0)
        val syn = TunTcpSynAckTest().request(4)
        val base = query(1)
        val q = base.clone().apply { this[11] = 1 } + opt
        // OPT with RDLEN 8: one padding option (code 12) of 4 zero bytes.
        val padded = byteArrayOf(0, 0, 41, 4, 0xd0.toByte(), 0, 0, 0, 0, 0, 8, 0, 12, 0, 4, 0, 0, 0, 0)
        val answer = response(base, syn.header.destination.address).clone().apply { this[11] = 1 } + padded
        assertNotNull(DnsDestinationBinding.fromCorrelatedResponse(
            q, answer, "dns.example", syn.header.destination, 100))
        val truncatedOption = answer.copyOf(answer.size - 1).apply { this[size - 9] = 7 }
        assertNull(DnsDestinationBinding.fromCorrelatedResponse(
            q, truncatedOption, "dns.example", syn.header.destination, 100))
    }
}
