package io.betternet.next

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.*
import org.junit.Test

/** Offline, checksummed IPv4/IPv6 fixtures. No VPN, gateway or network I/O. */
class RestrictedTestTunDispatcherTest {
    private val packets = TunTcpSynAckTest()
    private val bindings = DnsDestinationBindingTest()

    private fun plan(syn: TunIngressResult.Packet): RestrictedTestTunPlan = RestrictedTestTunPlan(
        syn.header.source,
        InetAddress.getByName(if (syn.header.ipVersion == 4) "198.18.0.1" else "fd00::1"),
        syn.header.destination, 1280,
    )

    private fun put16(b: ByteArray, offset: Int, value: Int) {
        b[offset] = (value ushr 8).toByte()
        b[offset + 1] = value.toByte()
    }

    private fun words(b: ByteArray, offset: Int, count: Int): Int {
        var sum = 0
        for (i in 0 until count step 2) {
            sum += (b[offset + i].toInt() and 255) shl 8
            if (i + 1 < count) sum += b[offset + i + 1].toInt() and 255
        }
        return sum
    }

    private fun checksum(initial: Int): Int {
        var sum = initial
        while (sum > 65535) sum = (sum and 65535) + (sum ushr 16)
        return sum.inv() and 65535
    }

    internal fun udp(plan: RestrictedTestTunPlan, destination: InetAddress = plan.virtualDnsAddress,
                    destinationPort: Int = 53, payload: ByteArray = byteArrayOf()): ByteArray {
        val ipv6 = plan.clientAddress.address.size == 16
        val ip = if (ipv6) 40 else 20
        val b = ByteArray(ip + 8 + payload.size)
        b[0] = (if (ipv6) 0x60 else 0x45).toByte()
        if (ipv6) {
            put16(b, 4, 8 + payload.size)
            b[6] = 17; b[7] = 64
        } else {
            put16(b, 2, b.size)
            b[8] = 64; b[9] = 17
        }
        val src = if (ipv6) 8 else 12
        val dst = if (ipv6) 24 else 16
        plan.clientAddress.address.copyInto(b, src)
        destination.address.copyInto(b, dst)
        put16(b, ip, 49153)
        put16(b, ip + 2, destinationPort)
        put16(b, ip + 4, 8 + payload.size)
        payload.copyInto(b, ip + 8)
        val size = plan.clientAddress.address.size
        val sum = words(b, src, size) + words(b, dst, size) +
            (8 + payload.size) + 17 + words(b, ip, 8 + payload.size)
        val udpChecksum = checksum(sum)
        put16(b, ip + 6, if (udpChecksum == 0) 65535 else udpChecksum)
        if (!ipv6) put16(b, 10, checksum(words(b, 0, 20)))
        assertNotNull(parseTunPacketHeader(b, b.size))
        return b
    }

    private fun feed(dispatcher: RestrictedTestTunDispatcher, packet: ByteArray,
                     output: ByteArrayOutputStream = ByteArrayOutputStream(), time: Long = 100): Boolean =
        dispatcher.pumpOneTunPacket(ByteArrayInputStream(packet), output, time)

    @Test fun dormantCompositionDoesNotResolveGatewayUntilExactApprovedDnsQuestion() {
        for (version in listOf(4, 6)) {
            val failures = mutableListOf<Pair<Throwable, A1FailureStage?>>()
            val syn = packets.request(version)
            val p = plan(syn)
            var lookups = 0
            val dispatcher = newDormantRestrictedGatewayDispatcher(
                plan = p, gatewayName = "gateway.example", gatewayPort = 443,
                dnsServerName = "dns.example", approvedHost = "dns.example",
                bearerToken = "ABCDEFGHIJKLMNOP", timeoutMs = 1000,
                lookupOnUnderlyingNetwork = {
                    lookups++
                    throw IOException("Approved DNS reached the underlying-network lookup")
                },
                protect = { throw AssertionError("No socket should be created") },
                bindToUnderlyingNetwork = { throw AssertionError("No bind expected") },
                elapsedRealtimeMillis = { 100L },
                onFlowFailure = { failure, stage -> failures += failure to stage },
            )
            val output = ByteArrayOutputStream()
            // No DNS grant: even an otherwise valid SYN cannot dial.
            assertTrue(feed(dispatcher, syn.bytes, output))
            assertTrue(feed(dispatcher, udp(p), output)) // no DNS question
            assertTrue(feed(dispatcher, udp(p, p.allowedHttpsAddress), output))
            val wrong = DnsDestinationBindingTest().query(if (version == 4) 1 else 28)
                .clone().apply { this[13] = 'x'.code.toByte() }
            assertTrue(feed(dispatcher, udp(p, payload = wrong), output))
            assertEquals(0, lookups)
            assertEquals(0, output.size())
            val approved = bindings.query(if (version == 4) 1 else 28)
            // The lookup failure is local to this DNS flow: no reply, no grant.
            assertTrue(feed(dispatcher, udp(p, payload = approved), output))
            assertEquals(1, lookups)
            assertEquals(0, output.size())
            assertEquals(1, failures.size)
            assertTrue(failures[0].first.message!!.contains("underlying-network lookup"))
            assertEquals(A1FailureStage.GATEWAY_DNS, failures[0].second)
            dispatcher.close()
        }
    }

    @Test fun revokeWhileDnsGatewayIsBlockedSuppressesLateTunWrites() {
        // Regression: the old session checked cancellation only AFTER the
        // callback returned, so an in-flight DNS reply could write after revoke.
        for (version in listOf(4, 6)) {
            val syn = packets.request(version)
            val p = plan(syn)
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val descriptorCloses = AtomicInteger()
            val output = ByteArrayOutputStream()
            val dispatcher = RestrictedTestTunDispatcher(p,
                { _, tunOutput ->
                    entered.countDown()
                    check(release.await(3, TimeUnit.SECONDS))
                    tunOutput.write(byteArrayOf(0x7f)) // must be rejected after revoke
                    bindings.bindingFor(syn)
                },
                { _, _, _, _ -> throw AssertionError("No TCP gateway allowed") },
            )
            val session = RestrictedTunSession(dispatcher,
                ByteArrayInputStream(udp(p)), output,
                { descriptorCloses.incrementAndGet() })
            val executor = Executors.newSingleThreadExecutor()
            try {
                val pending = executor.submit<Boolean> { session.pumpOneTunPacket(100) }
                assertTrue("DNS callback did not enter", entered.await(3, TimeUnit.SECONDS))
                session.requestStop() // simulates Android VPN permission revoke
                release.countDown()
                assertFalse(pending.get(3, TimeUnit.SECONDS))
                assertEquals("No post-revoke TUN bytes", 0, output.size())
                assertEquals(1, descriptorCloses.get())
                assertFalse(session.pumpOneTunPacket(101))
            } finally {
                release.countDown()
                executor.shutdownNow()
                session.close()
            }
        }
    }

    @Test fun readinessWaitCannotUsePrePollTimeToAcceptExpiredDnsGrant() {
        // Simulate a delayed Android TUN poll crossing the DNS grant deadline.
        // The old pre-poll clock sample would have allowed a stale SYN to dial.
        for (version in listOf(4, 6)) {
            val syn = packets.request(version)
            val p = plan(syn)
            val frames = listOf(udp(p), syn.bytes)
            var frameIndex = 0
            val input = object : java.io.InputStream() {
                override fun read(): Int = throw AssertionError("Only datagram reads expected")
                override fun read(b: ByteArray, off: Int, len: Int): Int {
                    val frame = frames[frameIndex++]
                    frame.copyInto(b, off)
                    return frame.size
                }
            }
            var clock = 100L
            var polls = 0
            var dials = 0
            val dispatcher = RestrictedTestTunDispatcher(p,
                { _, _ -> bindings.bindingFor(syn, 100) },
                { _, _, _, _ -> dials++; throw AssertionError("Expired grant reached gateway") })
            val session = RestrictedTunSession(dispatcher, input, ByteArrayOutputStream(),
                closeDescriptor = {}, waitForReadable = {
                    if (++polls == 2) clock = 30_100L
                    true
                })
            try {
                assertTrue(session.pumpOneCycle { clock }) // DNS grant at 100ms.
                assertTrue(session.pumpOneCycle { clock }) // SYN arrives after expiry.
                assertEquals(0, dials)
                assertEquals(2, polls)
                assertEquals(2, frameIndex)
            } finally {
                session.close()
            }
        }
    }

    @Test fun onlyExactSourceAndRoutesReachCallbacksForBothIpFamilies() {
        for (version in listOf(4, 6)) {
            val syn = packets.request(version)
            val p = plan(syn)
            var dns = 0
            var tcp = 0
            val dispatcher = RestrictedTestTunDispatcher(p,
                { _, _ -> dns++; bindings.bindingFor(syn) },
                { _, _, _, _ -> tcp++; throw AssertionError("Must not dial") })
            val wrongSource = RestrictedTestTunPlan(
                InetAddress.getByAddress(ByteArray(if (version == 4) 4 else 16) { 77 }),
                p.virtualDnsAddress, p.allowedHttpsAddress, 1280)
            val otherDispatcher = RestrictedTestTunDispatcher(wrongSource,
                { _, _ -> throw AssertionError("Other app DNS") },
                { _, _, _, _ -> throw AssertionError("Other app TCP") })
            assertTrue(feed(otherDispatcher, udp(p)))
            assertTrue(feed(otherDispatcher, syn.bytes))
            assertTrue(feed(dispatcher, udp(p, p.allowedHttpsAddress)))
            assertTrue(feed(dispatcher, udp(p, destinationPort = 5353)))
            assertTrue(feed(dispatcher, packets.request(version, destinationPort = 80).bytes))
            assertTrue(feed(dispatcher, syn.bytes)) // no DNS grant yet
            assertEquals(0, dns)
            assertEquals(0, tcp)
            dispatcher.close()
            otherDispatcher.close()
        }
    }

    @Test fun dnsGrantIsSingleUseAndSynIsDeliveredToOneBridge() {
        for (version in listOf(4, 6)) {
            val syn = packets.request(version)
            val p = plan(syn)
            var dns = 0
            var dials = 0
            var releases = 0
            val output = ByteArrayOutputStream()
            val dispatcher = RestrictedTestTunDispatcher(p,
                { _, _ -> dns++; bindings.bindingFor(syn) },
                { approved, initial, tunOutput, time ->
                    dials++
                    assertEquals(p.allowedHttpsAddress, approved.address)
                    val bridge = OfflineTcpTunBridge(ByteArrayInputStream(byteArrayOf()),
                        ByteArrayOutputStream(), p.mtu, 123L, allowedDestination = approved.address,
                        onClose = { releases++ })
                    assertTrue(bridge.pumpOneTunPacket(ByteArrayInputStream(initial.bytes), tunOutput, time))
                    bridge
                })
            assertTrue(feed(dispatcher, udp(p), output))
            assertTrue(feed(dispatcher, syn.bytes, output))
            assertEquals(1, dns)
            assertEquals(1, dials)
            assertNotNull(parseTunPacketHeader(output.toByteArray(), output.size()))
            assertTrue(feed(dispatcher, syn.bytes, ByteArrayOutputStream()))
            assertEquals(1, dials)
            dispatcher.close()
            dispatcher.close()
            assertEquals(1, releases)
            assertFalse(feed(dispatcher, udp(p)))
        }
    }

    @Test fun malformedSynCannotSpendDnsGrantOrDialGateway() {
        for (version in listOf(4, 6)) {
            val syn = packets.request(version)
            val p = plan(syn)
            var dials = 0
            var closes = 0
            val dispatcher = RestrictedTestTunDispatcher(p,
                { _, _ -> bindings.bindingFor(syn) },
                { approved, initial, output, time ->
                    dials++
                    OfflineTcpTunBridge(ByteArrayInputStream(byteArrayOf()),
                        ByteArrayOutputStream(), p.mtu, 123L,
                        allowedDestination = approved.address,
                        onClose = { closes++ }).also {
                        assertTrue(it.pumpOneTunPacket(ByteArrayInputStream(initial.bytes), output, time))
                    }
                })
            val output = ByteArrayOutputStream()
            assertTrue(feed(dispatcher, udp(p), output))
            // These packets pass the IP/TCP checksum and SYN-flag gate in the
            // DNS binding, but are not valid initial TCP handshakes.
            for (invalid in listOf(
                packets.request(version, ack = 1),
                packets.request(version, payload = byteArrayOf(42)),
                packets.request(version, options = byteArrayOf(30, 2, 0, 0)),
            )) {
                assertTrue(feed(dispatcher, invalid.bytes, output))
                assertEquals(0, dials)
                assertEquals(0, output.size())
            }
            // The original grant remains available for a legitimate SYN.
            assertTrue(feed(dispatcher, syn.bytes, output))
            assertEquals(1, dials)
            assertNotNull(parseTunPacketHeader(output.toByteArray(), output.size()))
            dispatcher.close()
            assertEquals(1, closes)
        }
    }

    @Test fun disallowedFamilyDnsQuestionGetsScopedNodataWithoutGatewayAccess() {
        // The selected test route deliberately supports one approved address
        // family. Do not leave ordinary A/AAAA resolver queries waiting on
        // an unavailable upstream family; return *only* a local NODATA for
        // the specifically approved host. Never imply remote DNS authenticity.
        for (version in listOf(4, 6)) {
            val syn = packets.request(version)
            val p = plan(syn)
            val unsupportedType = if (version == 4) 28 else 1
            val unsupported = bindings.query(unsupportedType)
            val offered = mutableListOf<String>()
            val dispatcher = newDormantRestrictedGatewayDispatcher(
                plan = p, gatewayName = "gateway.example", gatewayPort = 443,
                dnsServerName = "dns.example", approvedHost = "dns.example",
                bearerToken = "ABCDEFGHIJKLMNOP", timeoutMs = 1000,
                lookupOnUnderlyingNetwork = {
                    offered.add("lookup"); throw AssertionError("No gateway lookup allowed")
                },
                protect = {
                    offered.add("protect"); throw AssertionError("No gateway socket allowed")
                },
                bindToUnderlyingNetwork = {
                    offered.add("bind"); throw AssertionError("No network binding allowed")
                },
                elapsedRealtimeMillis = { 100L },
            )
            val output = ByteArrayOutputStream()
            try {
                assertTrue(feed(dispatcher, udp(p, payload = unsupported), output))
                val packet = output.toByteArray()
                val parsed = parseTunPacketHeader(packet, packet.size)!!
                assertEquals(53, parsed.sourcePort)
                assertEquals(49153, parsed.destinationPort)
                assertEquals(17, parsed.protocol)
                val payload = packet.copyOfRange(parsed.transportOffset + 8, packet.size)
                assertEquals(unsupported[0], payload[0])
                assertEquals(unsupported[1], payload[1])
                assertEquals(0x81, payload[2].toInt() and 255)
                assertEquals(0, payload[3].toInt() and 255) // NOERROR/NODATA
                assertEquals(1, ((payload[4].toInt() and 255) shl 8) or
                    (payload[5].toInt() and 255))
                assertTrue("No resource records are authoritative in filtered DNS",
                    (6..11).all { payload[it] == 0.toByte() })
                assertEquals(unsupported.size, payload.size) // no additional records
                assertTrue(offered.isEmpty())
                output.reset()
                // Answering the unsupported family must NOT create TCP grant.
                assertTrue(feed(dispatcher, syn.bytes, output))
                assertEquals(0, output.size())
            } finally {
                dispatcher.close()
            }
        }
    }

    @Test fun scopedNodataPreservesEdnsQueryIdentityAndRefusesInvalidScope() {
        for (version in listOf(4, 6)) {
            val syn = packets.request(version)
            val p = plan(syn)
            val type = if (version == 4) 28 else 1
            val approved = if (version == 4) 1 else 28
            val question = bindings.query(type)
            val opt = byteArrayOf(0, 0, 41, 4, 0xd0.toByte(), 0, 0, 0, 0, 0, 0)
            val ednsQuery = question.clone().apply { this[11] = 1 } + opt
            val requestBytes = udp(p, payload = ednsQuery)
            val request = TunIngressResult.Packet(
                requestBytes, parseTunPacketHeader(requestBytes, requestBytes.size)!!
            )
            val answer = buildRestrictedTestOtherFamilyNodata(
                request, "dns.example", p.allowedHttpsAddress, 1280
            )!!
            val parsed = parseTunPacketHeader(answer, answer.size)!!
            val dns = answer.copyOfRange(parsed.transportOffset + 8, answer.size)
            assertEquals(0x81, dns[2].toInt() and 255)
            assertEquals(0, dns[3].toInt() and 255)
            assertArrayEquals("NODATA drops EDNS OPT without changing question",
                question, dns.clone().apply { this[2] = 1 })
            assertNull(buildRestrictedTestOtherFamilyNodata(
                request, "other.example", p.allowedHttpsAddress, 1280))
            val correctType = udp(p, payload = bindings.query(approved))
            assertNull(buildRestrictedTestOtherFamilyNodata(
                TunIngressResult.Packet(
                    correctType, parseTunPacketHeader(correctType, correctType.size)!!
                ), "dns.example", p.allowedHttpsAddress, 1280
            ))
            val wrongName = udp(p, payload = bindings.query(type)
                .apply { this[13] = 'x'.code.toByte() })
            assertNull(buildRestrictedTestOtherFamilyNodata(
                TunIngressResult.Packet(
                    wrongName, parseTunPacketHeader(wrongName, wrongName.size)!!
                ), "dns.example", p.allowedHttpsAddress, 1280
            ))
            val corrupted = requestBytes.clone().apply { this[lastIndex] =
                (this[lastIndex].toInt() xor 1).toByte() }
            assertNull(buildRestrictedTestOtherFamilyNodata(
                TunIngressResult.Packet(corrupted, request.header),
                "dns.example", p.allowedHttpsAddress, 1280
            ))
        }
    }

    @Test fun parallelAAndAaaaQueriesCannotEraseAStillValidAuthorizedGrant() {
        // Real Android/browser resolvers commonly ask both A and AAAA for a
        // hostname. A protected, independently approved A grant should survive
        // a *different QTYPE* for exactly the same hostname, even though only
        // the approved family may open an authenticated TCP CONNECT.
        for (version in listOf(4, 6)) {
            val syn = packets.request(version)
            val p = plan(syn)
            val matchingType = if (version == 4) 1 else 28
            val otherType = if (matchingType == 1) 28 else 1
            val match = bindings.query(matchingType)
            val supplementary = bindings.query(otherType)
            var dnsCalls = 0
            var dials = 0
            var closes = 0
            val dispatcher = RestrictedTestTunDispatcher(p,
                { packet, _ ->
                    dnsCalls++
                    val header = packet.header
                    val question = packet.bytes.copyOfRange(
                        header.transportOffset + 8, packet.bytes.size
                    )
                    if (question.contentEquals(match)) bindings.bindingFor(syn) else null
                },
                { approved, initial, output, time ->
                    dials++
                    assertEquals(syn.header.destination, approved.address)
                    OfflineTcpTunBridge(
                        ByteArrayInputStream(byteArrayOf()),
                        ByteArrayOutputStream(), p.mtu, 100L,
                        allowedDestination = approved.address,
                        onClose = { closes++ },
                    ).also {
                        assertTrue(it.pumpOneTunPacket(
                            ByteArrayInputStream(initial.bytes), output, time))
                    }
                })
            val output = ByteArrayOutputStream()
            assertTrue(feed(dispatcher, udp(p, payload = match), output, 100))
            assertTrue(feed(dispatcher, udp(p, payload = supplementary), output, 101))
            assertEquals(2, dnsCalls)
            assertEquals(0, dials)
            assertTrue(feed(dispatcher, syn.bytes, output, 102))
            assertEquals("Complementary family DNS must not erase the valid grant", 1, dials)
            assertTrue("Expected SYN-ACK", output.size() > 0)
            // A retransmitted SYN cannot spend the prior DNS grant again:
            // it is handled by the same authenticated bridge, not a new dial.
            assertTrue(feed(dispatcher, syn.bytes, ByteArrayOutputStream(), 103))
            assertEquals(1, dials)
            dispatcher.close()
            assertEquals(1, closes)
        }
    }

    @Test fun complementaryQueryCannotRefreshExpiredAuthorizedDnsGrant() {
        for (version in listOf(4, 6)) {
            val syn = packets.request(version)
            val p = plan(syn)
            val selectedType = if (version == 4) 1 else 28
            val alternateType = if (selectedType == 1) 28 else 1
            var connectCount = 0
            val dispatcher = RestrictedTestTunDispatcher(p,
                { packet, _ ->
                    val question = packet.bytes.copyOfRange(
                        packet.header.transportOffset + 8, packet.bytes.size
                    )
                    if (question.contentEquals(bindings.query(selectedType)))
                        bindings.bindingFor(syn, now = 100)
                    else null
                },
                { _, _, _, _ ->
                    connectCount++
                    throw AssertionError("Expired DNS grant must not open a TCP tunnel")
                })
            assertTrue(feed(dispatcher, udp(p, payload = bindings.query(selectedType)),
                time = 100))
            assertTrue(feed(dispatcher, udp(p, payload = bindings.query(alternateType)),
                time = 30_100))
            assertTrue(feed(dispatcher, syn.bytes, time = 30_101))
            assertEquals(0, connectCount)
            dispatcher.close()
        }
    }

    @Test fun caseChangedComplementaryQueryIsAllowedButOtherQuestionTypeRevokes() {
        for (version in listOf(4, 6)) {
            val syn = packets.request(version)
            val p = plan(syn)
            val selectedType = if (version == 4) 1 else 28
            val alternateType = if (selectedType == 1) 28 else 1
            val selected = bindings.query(selectedType)
            val alternate = bindings.query(alternateType).apply {
                // DNS label comparison is case-insensitive (RFC 4343).
                this[13] = 'D'.code.toByte()
            }
            var dials = 0
            val dispatcher = RestrictedTestTunDispatcher(p,
                { packet, _ ->
                    val q = packet.bytes.copyOfRange(
                        packet.header.transportOffset + 8, packet.bytes.size
                    )
                    if (q.contentEquals(selected)) bindings.bindingFor(syn) else null
                },
                { _, _, _, _ ->
                    dials++
                    throw AssertionError("Nonapproved grant must be withheld")
                })
            assertTrue(feed(dispatcher, udp(p, payload = selected), time = 100))
            assertTrue(feed(dispatcher, udp(p, payload = alternate), time = 101))
            // This query is neither an alternate A/AAAA request nor an
            // approved successful new lookup, and must revoke the grant.
            val unsupportedType = bindings.query(15) // MX, same owner name.
            assertTrue(feed(dispatcher, udp(p, payload = unsupportedType), time = 102))
            assertTrue(feed(dispatcher, syn.bytes, time = 103))
            assertEquals(0, dials)
            dispatcher.close()
        }
    }

    @Test fun unrelatedOrMalformedQueryStillRevokesOneUseDnsGrant() {
        for (version in listOf(4, 6)) {
            val syn = packets.request(version)
            val p = plan(syn)
            val approvedType = if (version == 4) 1 else 28
            val wrong = bindings.query(if (approvedType == 1) 28 else 1)
                .apply { this[13] = 'x'.code.toByte() }
            var dials = 0
            val dispatcher = RestrictedTestTunDispatcher(p,
                { packet, _ ->
                    val query = packet.bytes.copyOfRange(
                        packet.header.transportOffset + 8, packet.bytes.size)
                    if (query.contentEquals(bindings.query(approvedType)))
                        bindings.bindingFor(syn)
                    else null
                },
                { _, _, _, _ -> dials++; throw AssertionError("Revoked grant") })
            assertTrue(feed(dispatcher, udp(p, payload = bindings.query(approvedType)), time = 100))
            assertTrue(feed(dispatcher, udp(p, payload = wrong), time = 101))
            assertTrue(feed(dispatcher, syn.bytes, time = 102))
            assertEquals(0, dials)
            dispatcher.close()
        }
    }

    @Test fun rejectedOrExpiredDnsGrantCannotOpenGateway() {
        for (version in listOf(4, 6)) {
            val syn = packets.request(version)
            val p = plan(syn)
            var shouldApprove = true
            var dials = 0
            val dispatcher = RestrictedTestTunDispatcher(p,
                { _, _ -> if (shouldApprove) bindings.bindingFor(syn) else null },
                { _, _, _, _ -> dials++; throw AssertionError("No dial allowed") })
            assertTrue(feed(dispatcher, udp(p)))
            assertTrue(feed(dispatcher, syn.bytes, time = 30_100)) // 30s TTL expired
            assertEquals(0, dials)
            assertTrue(feed(dispatcher, udp(p)))
            shouldApprove = false
            assertTrue(feed(dispatcher, udp(p))) // revokes previous grant
            assertTrue(feed(dispatcher, syn.bytes))
            assertEquals(0, dials)
            dispatcher.close()
        }
    }

    @Test fun gatewayFlowFailureIsReportedAndCannotRetryCredentialWithoutFreshDns() {
        val syn = packets.request(4)
        val p = plan(syn)
        var calls = 0
        val failures = mutableListOf<Throwable>()
        val dispatcher = RestrictedTestTunDispatcher(p,
            { _, _ -> bindings.bindingFor(syn) },
            { _, _, _, _ -> calls++; throw IOException("CONNECT failed") },
            onFlowFailure = { failure, _ -> failures += failure })
        assertTrue(feed(dispatcher, udp(p)))
        // The failed flow is reported; the test keeps running.
        assertTrue(feed(dispatcher, syn.bytes))
        assertEquals(listOf("CONNECT failed"), failures.map { it.message })
        // The DNS grant was spent: a retransmitted SYN cannot reuse the credential.
        assertTrue(feed(dispatcher, syn.bytes))
        assertEquals(1, calls)
        // A fresh DNS grant allows one new attempt.
        assertTrue(feed(dispatcher, udp(p)))
        assertTrue(feed(dispatcher, syn.bytes))
        assertEquals(2, calls)
    }

    @Test fun repeatedGatewayFlowFailuresStopTheTest() {
        val syn = packets.request(4)
        val p = plan(syn)
        var calls = 0
        val dispatcher = RestrictedTestTunDispatcher(p,
            { _, _ -> bindings.bindingFor(syn) },
            { _, _, _, _ -> calls++; throw java.net.SocketTimeoutException("slow gateway") },
            maxConsecutiveFlowFailures = 3)
        repeat(2) {
            assertTrue(feed(dispatcher, udp(p)))
            assertTrue(feed(dispatcher, syn.bytes))
        }
        assertTrue(feed(dispatcher, udp(p)))
        try {
            feed(dispatcher, syn.bytes)
            fail("Third consecutive failure must stop the test")
        } catch (limit: RestrictedGatewayFlowFailureLimit) {
            assertEquals("slow gateway", limit.cause!!.message)
        }
        assertEquals(3, calls)
        assertFalse(feed(dispatcher, udp(p)))
    }

    @Test fun tunWriteFailureInsideAFlowStaysFatal() {
        val syn = packets.request(4)
        val p = plan(syn)
        val brokenTun = object : java.io.OutputStream() {
            override fun write(value: Int) = throw IOException("TUN write failed")
            override fun write(b: ByteArray, off: Int, len: Int) = throw IOException("TUN write failed")
        }
        var reported = 0
        val dispatcher = RestrictedTestTunDispatcher(p,
            { _, output -> output.write(byteArrayOf(1)); null },
            { _, _, _, _ -> throw AssertionError("No TCP") },
            onFlowFailure = { _, _ -> reported++ })
        try {
            dispatcher.pumpOneTunPacket(ByteArrayInputStream(udp(p)), brokenTun, 100)
            fail("A TUN write failure must stop the test")
        } catch (expected: IOException) {
            assertEquals("TUN write failed", expected.message)
        }
        assertEquals(0, reported)
        assertFalse(feed(dispatcher, udp(p)))
    }

    @Test fun nonIoFailureSuchAsRevalidationStaysFatal() {
        val syn = packets.request(4)
        val p = plan(syn)
        val dispatcher = RestrictedTestTunDispatcher(p,
            { _, _ -> throw IllegalStateException("VPN permission was revoked") },
            { _, _, _, _ -> throw AssertionError("No TCP") })
        try {
            feed(dispatcher, udp(p))
            fail("Revalidation failure must stop the test")
        } catch (expected: IllegalStateException) { }
        assertFalse(feed(dispatcher, udp(p)))
    }

    @Test fun dispatcherPreservesOriginalExceptionWhenBridgeCloseThrowsSameInstance() {
        // Regression: addSuppressed(original) itself throws IllegalArgumentException.
        // A failed TUN read must retain the original I/O failure and retire the bridge.
        for (version in listOf(4, 6)) {
            val syn = packets.request(version)
            val p = plan(syn)
            val failure = IOException("original TUN read failure")
            var closes = 0
            val dispatcher = RestrictedTestTunDispatcher(p,
                { _, _ -> bindings.bindingFor(syn) },
                { approved, initial, output, time ->
                    OfflineTcpTunBridge(ByteArrayInputStream(byteArrayOf()),
                        ByteArrayOutputStream(), p.mtu, 123L,
                        allowedDestination = approved.address,
                        onClose = { closes++; throw failure }).also {
                        assertTrue(it.pumpOneTunPacket(ByteArrayInputStream(initial.bytes), output, time))
                    }
                })
            assertTrue(feed(dispatcher, udp(p)))
            assertTrue(feed(dispatcher, syn.bytes))
            val brokenTun = object : java.io.InputStream() {
                override fun read(): Int = throw failure
                override fun read(b: ByteArray, off: Int, len: Int): Int = throw failure
            }
            try {
                dispatcher.pumpOneTunPacket(brokenTun, ByteArrayOutputStream(), 102)
                fail("Original failure must propagate")
            } catch (actual: IOException) {
                assertSame(failure, actual)
                assertEquals(0, actual.suppressed.size)
            }
            assertEquals(1, closes)
            assertFalse(feed(dispatcher, syn.bytes))
        }
    }

    @Test fun unrelatedUdpStillRetiresExpiredGatewayFlow() {
        for (version in listOf(4, 6)) {
            val syn = packets.request(version)
            val p = plan(syn)
            var releases = 0
            var dnsCalls = 0
            val dispatcher = RestrictedTestTunDispatcher(p,
                { _, _ -> dnsCalls++; bindings.bindingFor(syn) },
                { approved, initial, output, time ->
                    OfflineTcpTunBridge(ByteArrayInputStream(byteArrayOf()),
                        ByteArrayOutputStream(), p.mtu, 123L, allowedDestination = approved.address,
                        onClose = { releases++ }).also {
                        assertTrue(it.pumpOneTunPacket(ByteArrayInputStream(initial.bytes), output, time))
                    }
                })
            assertTrue(feed(dispatcher, udp(p)))
            assertTrue(feed(dispatcher, syn.bytes))
            assertEquals(0, releases)
            // This datagram does not target the DNS route or HTTPS route.
            assertTrue(feed(dispatcher, udp(p, p.allowedHttpsAddress), time = 15_101))
            assertEquals(1, releases)
            assertTrue(feed(dispatcher, udp(p), time = 15_102))
            assertEquals(2, dnsCalls) // new DNS is allowed only after retirement
            dispatcher.close()
            assertEquals(1, releases)
        }
    }

    @Test fun idleTunPollRetiresExpiredGatewayWithoutReadingOrClosingTun() {
        for (version in listOf(4, 6)) {
            val syn = packets.request(version)
            val p = plan(syn)
            val datagrams = listOf(udp(p), syn.bytes)
            var reads = 0
            var gatewayCloses = 0
            var descriptorCloses = 0
            var polls = 0
            val input = object : java.io.InputStream() {
                override fun read(): Int = throw AssertionError("Use packet-oriented read")
                override fun read(b: ByteArray, off: Int, len: Int): Int {
                    if (reads >= datagrams.size) throw AssertionError("Idle poll read TUN")
                    val packet = datagrams[reads++]
                    packet.copyInto(b, off)
                    return packet.size
                }
            }
            val dispatcher = RestrictedTestTunDispatcher(p,
                { _, _ -> bindings.bindingFor(syn) },
                { approved, initial, output, time ->
                    OfflineTcpTunBridge(ByteArrayInputStream(byteArrayOf()),
                        ByteArrayOutputStream(), p.mtu, 123L,
                        allowedDestination = approved.address,
                        onClose = { gatewayCloses++ }).also {
                        assertTrue(it.pumpOneTunPacket(ByteArrayInputStream(initial.bytes), output, time))
                    }
                })
            val session = RestrictedTunSession(dispatcher, input, ByteArrayOutputStream(),
                { descriptorCloses++ }, waitForReadable = { ++polls <= 2 })
            assertTrue(session.pumpOneTunPacket(100)) // DNS grant
            assertTrue(session.pumpOneTunPacket(101)) // authenticated test flow
            assertEquals(0, gatewayCloses)
            assertTrue(session.pumpOneTunPacket(15_102)) // idle; flow lease elapsed
            assertEquals(1, gatewayCloses)
            assertEquals(2, reads)
            assertEquals(0, descriptorCloses) // session remains usable
            assertTrue(session.pumpOneTunPacket(15_103))
            assertEquals(1, gatewayCloses) // no duplicate close
            session.close()
            assertEquals(1, descriptorCloses)
        }
    }

    @Test fun sessionCycleRefreshesClockAfterGatewayReadAndRetiresExpiredFlow() {
        // The real session -> dispatcher -> bridge path must pass the clock
        // callback through. A pre-read snapshot would emit stale gateway bytes.
        for (version in listOf(4, 6)) {
            val syn = packets.request(version)
            val p = plan(syn)
            val frames = listOf(udp(p), syn.bytes, packets.finalAck(syn, 123L).bytes)
            var nextFrame = 0
            var clock = 100L
            var closes = 0
            var descriptorCloses = 0
            val input = object : java.io.InputStream() {
                override fun read(): Int = throw AssertionError("Use packet read")
                override fun read(b: ByteArray, off: Int, len: Int): Int {
                    val frame = frames[nextFrame++]
                    frame.copyInto(b, off)
                    return frame.size
                }
            }
            val dispatcher = RestrictedTestTunDispatcher(p,
                { _, _ -> bindings.bindingFor(syn, 100) },
                { approved, initial, output, time ->
                    val upstream = object : java.io.InputStream() {
                        override fun read(): Int = throw AssertionError("Use bounded read")
                        override fun read(b: ByteArray, off: Int, len: Int): Int {
                            clock = 15_101L // Expired while waiting for upstream bytes.
                            b[off] = 42
                            return 1
                        }
                    }
                    OfflineTcpTunBridge(upstream, ByteArrayOutputStream(), p.mtu, 123L,
                        allowedDestination = approved.address, onClose = { closes++ }).also {
                        assertTrue(it.pumpOneTunPacket(ByteArrayInputStream(initial.bytes), output, time))
                    }
                })
            val output = ByteArrayOutputStream()
            val session = RestrictedTunSession(dispatcher, input, output,
                { descriptorCloses++ }, waitForReadable = { nextFrame < frames.size })
            try {
                assertTrue(session.pumpOneCycle { clock }) // DNS authorization
                assertTrue(session.pumpOneCycle { clock }) // SYN and SYN-ACK
                output.reset()
                assertTrue(session.pumpOneCycle { clock }) // ACK, then delayed read
                assertEquals(0, output.size()) // No expired gateway data.
                assertEquals(1, closes)
                assertEquals(0, descriptorCloses)
            } finally {
                session.close()
            }
            assertEquals(1, descriptorCloses)
            assertEquals(1, closes)
        }
    }

    @Test fun gatewayReadFailureEndsOnlyThatFlow() {
        val syn = packets.request(4)
        val p = plan(syn)
        var releases = 0
        val failures = mutableListOf<Pair<Throwable, A1FailureStage?>>()
        val dispatcher = RestrictedTestTunDispatcher(p,
            { _, _ -> bindings.bindingFor(syn) },
            { approved, initial, output, time ->
                val failing = object : java.io.InputStream() {
                    override fun read(): Int = throw IOException("gateway read failed")
                    override fun read(b: ByteArray, off: Int, len: Int): Int =
                        throw IOException("gateway read failed")
                }
                OfflineTcpTunBridge(failing, ByteArrayOutputStream(), p.mtu, 123L,
                    allowedDestination = approved.address, onClose = { releases++ }).also {
                    assertTrue(it.pumpOneTunPacket(ByteArrayInputStream(initial.bytes), output, time))
                    assertTrue(it.pumpOneTunPacket(ByteArrayInputStream(
                        packets.finalAck(syn, 123L).bytes), output, time + 1))
                }
            },
            onFlowFailure = { failure, stage -> failures += failure to stage })
        assertTrue(feed(dispatcher, udp(p)))
        assertTrue(feed(dispatcher, syn.bytes))
        assertFalse(dispatcher.pumpOneGatewayReply(ByteArrayOutputStream(), 102))
        assertEquals(1, releases)
        assertEquals("gateway read failed", failures.single().first.message)
        assertEquals(A1FailureStage.RELAY, failures.single().second)
        // The dispatcher stays open; nothing is bridged until a fresh DNS grant.
        assertTrue(feed(dispatcher, syn.bytes))
        assertFalse(dispatcher.pumpOneGatewayReply(ByteArrayOutputStream(), 103))
    }

    @Test fun tunEofClosesSessionWithoutGatewayDial() {
        val syn = packets.request(4)
        val dispatcher = RestrictedTestTunDispatcher(plan(syn),
            { _, _ -> throw AssertionError("No DNS") },
            { _, _, _, _ -> throw AssertionError("No gateway") })
        assertFalse(dispatcher.pumpOneTunPacket(ByteArrayInputStream(byteArrayOf()),
            ByteArrayOutputStream(), 100))
        assertFalse(feed(dispatcher, syn.bytes))
    }

    @Test fun dnsGrantForSeveralApprovedIpsBridgesTheOneTheAppDials() {
        val first = packets.request(4)
        val second = packets.request(4, destinationSeed = 80)
        val p = RestrictedTestTunPlan(first.header.source, InetAddress.getByName("198.18.0.1"),
            first.header.destination, 1280, listOf(second.header.destination))
        val q = bindings.query(1)
        val grant = DnsDestinationBinding.fromCorrelatedResponse(q,
            bindings.multiResponse(q, listOf(first.header.destination.address,
                second.header.destination.address)),
            "dns.example", p.allowedHttpsAddresses, 100)!!
        val dialed = mutableListOf<InetAddress>()
        val dispatcher = RestrictedTestTunDispatcher(p,
            { _, _ -> grant },
            { approved, initial, tunOutput, time ->
                dialed += initial.header.destination
                assertTrue(approved.allows(initial, time))
                OfflineTcpTunBridge(ByteArrayInputStream(byteArrayOf()), ByteArrayOutputStream(),
                    p.mtu, 123L, allowedDestination = initial.header.destination).also {
                    assertTrue(it.pumpOneTunPacket(ByteArrayInputStream(initial.bytes), tunOutput, time))
                }
            })
        val output = ByteArrayOutputStream()
        assertTrue(feed(dispatcher, udp(p), output))
        assertTrue(feed(dispatcher, second.bytes, output))
        assertEquals(listOf(second.header.destination), dialed)
        assertTrue(output.size() > 0) // SYN-ACK from the second approved IP
        dispatcher.close()
    }
}
