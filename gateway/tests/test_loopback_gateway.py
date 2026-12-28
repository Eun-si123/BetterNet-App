"""Loopback TLS tests; no VPN, public listener, real gateway or Internet access."""

import socket
import ssl
import subprocess
import sys
import tempfile
import time
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import io
from loopback_gateway import (GatewayConfig, authorize, checked_bind_address, handle_client,
                              parse_args, read_request, relay)

TOKEN = "TestOnlyOpaqueToken0123456789"


class SocketLikeTls:
    """The socket surface relay() uses, without TLS framing, for byte-level tests."""

    def __init__(self, sock):
        self.sock = sock

    def fileno(self):
        return self.sock.fileno()

    def pending(self):
        return 0

    def settimeout(self, timeout):
        self.sock.settimeout(timeout)

    def recv(self, size):
        return self.sock.recv(size)

    def send(self, data):
        return self.sock.send(data)

    def shutdown(self, how):
        return self.sock.shutdown(how)


class GatewayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.cert = str(Path(cls.tmp.name) / "cert.pem")
        cls.key = str(Path(cls.tmp.name) / "key.pem")
        cls.origin_cert = str(Path(cls.tmp.name) / "origin-cert.pem")
        cls.origin_key = str(Path(cls.tmp.name) / "origin-key.pem")
        for cert, key, hostname in (
            (cls.cert, cls.key, "gateway.example"),
            (cls.origin_cert, cls.origin_key, "origin.example"),
        ):
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-keyout", key, "-out", cert, "-days", "1",
                "-subj", f"/CN={hostname}", "-addext", f"subjectAltName=DNS:{hostname}",
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=10)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.config = GatewayConfig(TOKEN, "127.0.0.1", "dns.example", "127.0.0.1")

    def request(self, authority="127.0.0.1:443", token=TOKEN):
        return (f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
                f"Proxy-Authorization: Bearer {token}\r\n\r\n").encode("ascii")

    def small_buffer_pairs(self):
        """Socket pairs with tiny kernel buffers so a paused peer really blocks sends."""
        gateway_client, client = socket.socketpair()
        gateway_upstream, origin = socket.socketpair()
        for sock in (gateway_client, client, gateway_upstream, origin):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        return gateway_client, client, gateway_upstream, origin

    def start_relay(self, gateway_client, gateway_upstream, failures):
        def serve():
            try:
                with gateway_client, gateway_upstream:
                    relay(SocketLikeTls(gateway_client), gateway_upstream)
            except Exception as error:
                failures.append(error)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        return thread

    def with_tls_gateway(self, request, on_dial):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(self.cert, self.key)
        client_context = ssl.create_default_context(cafile=self.cert)
        client_context.minimum_version = ssl.TLSVersion.TLSv1_2
        failures = []
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(4)

            def server():
                try:
                    conn, _ = listener.accept()
                    with conn:
                        conn.settimeout(3)
                        with context.wrap_socket(conn, server_side=True) as tls:
                            with patch("loopback_gateway.socket.create_connection", side_effect=on_dial):
                                handle_client(tls, self.config)
                except Exception as error:
                    failures.append(error)

            worker = threading.Thread(target=server, daemon=True)
            worker.start()
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
                raw.settimeout(3)
                raw.connect(listener.getsockname())
                with client_context.wrap_socket(raw, server_hostname="gateway.example") as tls:
                    self.assertIn(tls.version(), ("TLSv1.2", "TLSv1.3"))
                    tls.settimeout(3)
                    tls.sendall(request)
                    response = bytearray()
                    while not response.endswith(b"\r\n\r\n"):
                        part = tls.recv(1)
                        if not part:
                            break
                        response.extend(part)
                    yield tls, bytes(response)
            worker.join(4)
            self.assertFalse(worker.is_alive(), "Gateway did not stop after client disconnect")
            self.assertEqual([], failures)

    def test_authenticated_connect_relay_and_fixed_target(self):
        gateway_socket, upstream_peer = socket.socketpair()
        destinations = []
        try:
            def dial(address, timeout):
                destinations.append((address, timeout))
                return gateway_socket

            def echo():
                with upstream_peer:
                    data = upstream_peer.recv(100)
                    upstream_peer.sendall(data.upper())

            echo_thread = threading.Thread(target=echo, daemon=True)
            echo_thread.start()
            for tls, response in self.with_tls_gateway(self.request(), dial):
                self.assertEqual(b"HTTP/1.1 200 OK\r\n\r\n", response)
                tls.sendall(b"test")
                self.assertEqual(b"TEST", tls.recv(4))
            echo_thread.join(3)
            self.assertFalse(echo_thread.is_alive())
            self.assertEqual([(("127.0.0.1", 443), 3)], destinations)
        finally:
            gateway_socket.close()
            upstream_peer.close()

    def test_real_https_response_through_independently_verified_nested_tls(self):
        """A real TLS origin replies through the authenticated gateway; no Internet/VPN."""
        origin_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        origin_context.minimum_version = ssl.TLSVersion.TLSv1_2
        origin_context.load_cert_chain(self.origin_cert, self.origin_key)
        client_context = ssl.create_default_context(cafile=self.origin_cert)
        client_context.minimum_version = ssl.TLSVersion.TLSv1_2
        failures = []
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(4)

            def origin():
                try:
                    conn, _ = listener.accept()
                    with conn:
                        conn.settimeout(3)
                        with origin_context.wrap_socket(conn, server_side=True) as tls:
                            request = bytearray()
                            while not request.endswith(b"\r\n\r\n"):
                                request.extend(tls.recv(1024))
                            if bytes(request) != b"GET /health HTTP/1.1\r\nHost: origin.example\r\n\r\n":
                                raise AssertionError("Unexpected HTTPS request")
                            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                except Exception as error:
                    failures.append(error)

            worker = threading.Thread(target=origin, daemon=True)
            worker.start()
            original_connect = socket.create_connection
            def dial(address, timeout):
                self.assertEqual(("127.0.0.1", 443), address)
                return original_connect(listener.getsockname(), timeout=timeout)

            for outer, response in self.with_tls_gateway(self.request(), dial):
                self.assertEqual(b"HTTP/1.1 200 OK\r\n\r\n", response)
                incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
                inner = client_context.wrap_bio(incoming, outgoing, server_side=False,
                                                server_hostname="origin.example")

                def exchange(operation):
                    while True:
                        try:
                            result = operation()
                        except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                            result = None
                            needs_more = True
                        else:
                            needs_more = False
                        pending = outgoing.read()
                        if pending:
                            outer.sendall(pending)
                        if not needs_more:
                            return result
                        incoming.write(outer.recv(16384))

                exchange(inner.do_handshake)
                exchange(lambda: inner.write(b"GET /health HTTP/1.1\r\nHost: origin.example\r\n\r\n"))
                reply = bytearray()
                while not reply.endswith(b"\r\n\r\nOK"):
                    reply.extend(exchange(lambda: inner.read(16384)))
                self.assertEqual(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK", bytes(reply))
            worker.join(4)
            self.assertFalse(worker.is_alive(), "Origin did not finish")
            self.assertEqual([], failures)

    def test_client_write_half_close_still_delivers_upstream_response(self):
        """A TCP peer may finish sending while still expecting its reply."""
        gateway_client, client = socket.socketpair()
        gateway_upstream, origin = socket.socketpair()
        failures = []

        def serve_origin():
            try:
                with origin:
                    origin.settimeout(2)
                    data = bytearray()
                    while True:
                        part = origin.recv(1024)
                        if not part:
                            break
                        data.extend(part)
                    self.assertEqual(b"request", bytes(data))
                    origin.sendall(b"response")
            except Exception as error:
                failures.append(error)

        def serve_relay():
            try:
                with gateway_client, gateway_upstream:
                    relay(SocketLikeTls(gateway_client), gateway_upstream)
            except Exception as error:
                failures.append(error)

        origin_thread = threading.Thread(target=serve_origin, daemon=True)
        relay_thread = threading.Thread(target=serve_relay, daemon=True)
        origin_thread.start()
        relay_thread.start()
        try:
            with client:
                client.settimeout(2)
                client.sendall(b"request")
                client.shutdown(socket.SHUT_WR)
                self.assertEqual(b"response", client.recv(1024))
        finally:
            # The relay may still be completing its last send after recv()
            # returns. Join first: closing its sockets from the test thread
            # creates a spurious EBADF race on fast CI runners.
            origin_thread.join(3)
            relay_thread.join(3)
            gateway_client.close()
            gateway_upstream.close()
            origin.close()
        self.assertFalse(origin_thread.is_alive())
        self.assertFalse(relay_thread.is_alive())
        self.assertEqual([], failures)

    def test_paused_origin_reader_receives_every_byte(self):
        """A peer that pauses longer than one send tick must not truncate the tunnel."""
        payload = bytes(range(256)) * 800  # 204,800 bytes, well inside the 2 MiB budget
        gateway_client, client, gateway_upstream, origin = self.small_buffer_pairs()
        failures = []
        received = bytearray()

        def serve_origin():
            try:
                with origin:
                    time.sleep(0.6)  # Outlasts a single relay send timeout.
                    origin.settimeout(8)
                    while len(received) < len(payload):
                        part = origin.recv(8192)
                        if not part:
                            break
                        received.extend(part)
            except Exception as error:
                failures.append(error)

        def send_request():
            try:
                with client:
                    client.sendall(payload)
            except Exception as error:
                failures.append(error)

        relay_thread = self.start_relay(gateway_client, gateway_upstream, failures)
        origin_thread = threading.Thread(target=serve_origin, daemon=True)
        sender_thread = threading.Thread(target=send_request, daemon=True)
        origin_thread.start()
        sender_thread.start()
        try:
            for thread in (relay_thread, origin_thread, sender_thread):
                thread.join(10)
                self.assertFalse(thread.is_alive(), "Tunnel stalled on a temporary send timeout")
        finally:
            origin.close()
            client.close()
        self.assertEqual([], failures)
        self.assertTrue(payload == bytes(received), "Delivered bytes differ from the sent payload")

    def test_half_close_flushes_staged_request_before_origin_eof(self):
        """Request bytes still staged for a slow origin arrive before it sees EOF."""
        payload = b"request" * 20000  # 140,000 bytes
        gateway_client, client, gateway_upstream, origin = self.small_buffer_pairs()
        failures = []
        received = bytearray()
        reply = bytearray()

        def serve_origin():
            try:
                with origin:
                    time.sleep(0.6)
                    origin.settimeout(8)
                    while True:
                        part = origin.recv(8192)
                        if not part:
                            break
                        received.extend(part)
                    origin.sendall(b"done")
            except Exception as error:
                failures.append(error)

        def send_request():
            try:
                with client:
                    client.sendall(payload)
                    client.shutdown(socket.SHUT_WR)
                    client.settimeout(8)
                    while not reply.endswith(b"done"):
                        part = client.recv(64)
                        if not part:
                            break
                        reply.extend(part)
            except Exception as error:
                failures.append(error)

        relay_thread = self.start_relay(gateway_client, gateway_upstream, failures)
        origin_thread = threading.Thread(target=serve_origin, daemon=True)
        sender_thread = threading.Thread(target=send_request, daemon=True)
        origin_thread.start()
        sender_thread.start()
        try:
            for thread in (relay_thread, origin_thread, sender_thread):
                thread.join(10)
                self.assertFalse(thread.is_alive(), "Tunnel stalled on a temporary send timeout")
        finally:
            origin.close()
            client.close()
        self.assertEqual([], failures)
        self.assertTrue(payload == bytes(received),
                        "Request bytes were truncated at the client half-close")
        self.assertEqual(b"done", bytes(reply))

    def test_stalled_origin_ends_at_the_session_deadline(self):
        """A peer that never reads is bounded by the session deadline, not an exception."""
        gateway_client, client, gateway_upstream, origin = self.small_buffer_pairs()
        failures = []

        def send_request():
            try:
                with client:
                    client.sendall(b"x" * 400000)
            except OSError:
                pass  # The relay ends the stalled session and the peer sees the close.

        started = time.monotonic()
        sender_thread = threading.Thread(target=send_request, daemon=True)
        sender_thread.start()
        with patch("loopback_gateway.MAX_SESSION_SECONDS", 0.5):
            relay_thread = self.start_relay(gateway_client, gateway_upstream, failures)
            relay_thread.join(10)
        elapsed = time.monotonic() - started
        try:
            self.assertFalse(relay_thread.is_alive(), "Stalled tunnel ignored its session deadline")
            self.assertEqual([], failures)
            self.assertLess(elapsed, 5)
        finally:
            origin.close()
            client.close()
            sender_thread.join(5)

    def test_byte_budget_stops_the_tunnel_before_the_limit(self):
        """The per-direction byte budget ends the tunnel without over-delivering."""
        payload = b"x" * 20000
        gateway_client, client, gateway_upstream, origin = self.small_buffer_pairs()
        failures = []
        received = bytearray()

        def serve_origin():
            try:
                with origin:
                    origin.settimeout(8)
                    while True:
                        part = origin.recv(8192)
                        if not part:
                            break
                        received.extend(part)
            except Exception as error:
                failures.append(error)

        def send_request():
            try:
                with client:
                    client.sendall(payload)
            except OSError:
                pass  # The relay ends the session at the byte budget.

        origin_thread = threading.Thread(target=serve_origin, daemon=True)
        sender_thread = threading.Thread(target=send_request, daemon=True)
        origin_thread.start()
        sender_thread.start()
        with patch("loopback_gateway.MAX_BYTES_PER_DIRECTION", 5000):
            relay_thread = self.start_relay(gateway_client, gateway_upstream, failures)
            relay_thread.join(10)
        try:
            self.assertFalse(relay_thread.is_alive())
            self.assertEqual([], failures)
            # Closing a socket pair discards bytes its peer has not read yet, so
            # only the upper bound and the payload prefix are deterministic here;
            # full delivery is covered by the paused-reader and half-close tests.
            self.assertLessEqual(len(received), 5000)
            self.assertTrue(payload.startswith(bytes(received)), "Budgeted bytes were altered")
        finally:
            origin.close()
            client.close()
            sender_thread.join(5)
            origin_thread.join(5)

    def test_bad_token_never_dials(self):
        def forbidden(*args, **kwargs):
            raise AssertionError("Unauthenticated client reached upstream")
        for _, response in self.with_tls_gateway(self.request(token="WrongOpaqueToken1234"), forbidden):
            self.assertTrue(response.startswith(b"HTTP/1.1 403"))

    def test_wrong_target_never_dials(self):
        def forbidden(*args, **kwargs):
            raise AssertionError("Unapproved target reached upstream")
        for _, response in self.with_tls_gateway(self.request(authority="127.0.0.2:443"), forbidden):
            self.assertTrue(response.startswith(b"HTTP/1.1 403"))

    def test_no_arbitrary_dns_or_injected_headers(self):
        self.assertIsNone(authorize(self.request(authority="other.example:853"), self.config))
        self.assertIsNone(authorize(self.request()[:-2] + b"Extra: x\r\n\r\n", self.config))
        self.assertEqual(("127.0.0.1", 853),
                         authorize(self.request(authority="dns.example:853"), self.config))
        ipv6 = GatewayConfig(TOKEN, "2001:db8::1", "dns.example", "2001:db8::2")
        self.assertEqual(("2001:db8::1", 443),
                         authorize(self.request(authority="[2001:db8::1]:443"), ipv6))

    def test_ipv6_authority_accepts_only_canonical_target_and_port(self):
        ipv6 = GatewayConfig(TOKEN, "2001:db8::1", "dns.example", "2001:db8::2")
        # Android may send the full (uncompressed) IPv6 literal while Python
        # serializes the compressed form; both name the same approved target.
        for authority in (
            "[2001:db8::1]:443",
            "[2001:db8:0:0:0:0:0:1]:443",
            "[2001:0DB8:0000:0000:0000:0000:0000:0001]:443",
        ):
            with self.subTest(authority=authority):
                self.assertEqual(("2001:db8::1", 443),
                                 authorize(self.request(authority=authority), ipv6))
        for authority in (
            "[2001:db8::2]:443",  # wrong address
            "[2001:db8::10]:443",
            "[2001:db8::1]:8443",  # wrong port
            "[2001:db8::1]",  # missing port
            "[2001:db8::1]:",  # empty port
            "[2001:db8::1]:4430",
            "2001:db8::1:443",  # non-bracketed authority
            "2001:db8::1]:443",
            "[2001:db8::1]:443 ",  # trailing data
            "[2001:db8::1%eth0]:443",  # interface zone identifier
            "[2001:db8::1%25eth0]:443",
            "[2001:db8::1%1]:443",
        ):
            with self.subTest(authority=authority):
                self.assertIsNone(authorize(self.request(authority=authority), ipv6))
        # The Host header must still match the request-line authority text exactly.
        full_form = "2001:db8:0:0:0:0:0:1"
        compressed = "2001:db8::1"
        mismatched_host = (
            f"CONNECT [{full_form}]:443 HTTP/1.1\r\n"
            f"Host: [{compressed}]:443\r\n"
            f"Proxy-Authorization: Bearer {TOKEN}\r\n\r\n"
        ).encode("ascii")
        self.assertIsNone(authorize(mismatched_host, ipv6))
        matched_host = (
            f"CONNECT [{full_form}]:443 HTTP/1.1\r\n"
            f"Host: [{full_form}]:443\r\n"
            f"Proxy-Authorization: Bearer {TOKEN}\r\n\r\n"
        ).encode("ascii")
        self.assertEqual(("2001:db8::1", 443), authorize(matched_host, ipv6))
        # DNS over TLS still maps to the configured IPv6 DNS address only.
        self.assertEqual(("2001:db8::2", 853),
                         authorize(self.request(authority="dns.example:853"), ipv6))
        # An IPv4 gateway configuration never accepts bracketed or mapped forms.
        self.assertIsNone(authorize(self.request(authority="[127.0.0.1]:443"), self.config))
        self.assertIsNone(authorize(self.request(authority="[::ffff:127.0.0.1]:443"), self.config))

    def test_oversized_header_is_rejected_before_authorization(self):
        class FakeTls:
            def settimeout(self, value):
                pass
            def recv(self, count):
                return b"A"
        with self.assertRaisesRegex(ValueError, "too large"):
            read_request(FakeTls(), time.monotonic() + 2)

    def test_slow_header_has_whole_request_deadline(self):
        class FakeTls:
            def settimeout(self, value):
                pass
            def recv(self, count):
                raise socket.timeout()
        with self.assertRaises(TimeoutError):
            read_request(FakeTls(), time.monotonic() + 0.005)

    def test_bad_configuration_is_rejected(self):
        for token in ("short", "a" * 257, "a\r\nInjected: yes"):
            with self.assertRaises(ValueError):
                GatewayConfig(token, "127.0.0.1", "dns.example", "127.0.0.1")
        with self.assertRaises(ValueError):
            GatewayConfig(TOKEN, "not-an-ip", "dns.example", "127.0.0.1")
        with self.assertRaises(ValueError):
            GatewayConfig(TOKEN, "127.0.0.1", "bad_name", "127.0.0.1")
        for invalid in ("-dns.example", "dns-.example", "a" * 64 + ".example",
                        "dns.-example", "dns.example-"):
            with self.subTest(host=invalid), self.assertRaises(ValueError):
                GatewayConfig(TOKEN, "127.0.0.1", invalid, "127.0.0.1")


class BindAddressTests(unittest.TestCase):
    REQUIRED = ["--cert", "c.pem", "--key", "k.pem", "--https-ip", "127.0.0.1",
                "--dns-host", "dns.example", "--dns-ip", "127.0.0.1"]

    def parse_or_exit(self, extra):
        with patch("sys.stderr", io.StringIO()):
            return parse_args(self.REQUIRED + extra)

    def test_default_bind_stays_loopback(self):
        self.assertEqual(self.parse_or_exit([]).bind, "127.0.0.1")
        self.assertEqual(checked_bind_address("127.0.0.1", False), "127.0.0.1")

    def test_non_loopback_bind_is_refused_without_acknowledgement(self):
        with self.assertRaises(SystemExit):
            self.parse_or_exit(["--bind", "192.168.0.10"])
        with self.assertRaises(ValueError):
            checked_bind_address("192.168.0.10", False)

    def test_non_loopback_bind_is_accepted_with_acknowledgement(self):
        args = self.parse_or_exit(["--bind", "192.168.0.10", "--allow-non-loopback-bind"])
        self.assertEqual(args.bind, "192.168.0.10")

    def test_wildcard_broadcast_multicast_and_names_are_always_refused(self):
        for value in ("0.0.0.0", "255.255.255.255", "224.0.0.1", "localhost",
                      "gateway.example", "::1", "192.168.0.10 "):
            with self.subTest(bind=value), self.assertRaises(SystemExit):
                self.parse_or_exit(["--bind", value, "--allow-non-loopback-bind"])


if __name__ == "__main__":
    unittest.main()
