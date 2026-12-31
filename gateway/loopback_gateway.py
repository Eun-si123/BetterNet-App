"""Opt-in reference CONNECT gateway for isolated A1 testing.

Binds 127.0.0.1 by default. A specific non-loopback IPv4 address (the owner's
A1 Mini PC, DEC-027) needs an explicit acknowledgement flag. No wildcard bind,
automatic deployment, DNS lookup, or general-purpose proxying.

Each client runs on its own thread, up to --max-clients at once; extra clients
are closed immediately instead of queueing behind a long relay. One line per
session goes to stderr with an outcome code only: never the bearer token,
request text or peer address.
"""

import argparse
import hmac
import ipaddress
import os
import re
import itertools
import select
import socket
import ssl
import sys
import threading
import time
from dataclasses import dataclass, field

MAX_HEADER = 1024
# Defaults; each is overridable within the bounds in GatewayLimits.
MAX_BYTES_PER_DIRECTION = 8 * 1024 * 1024
MAX_SESSION_SECONDS = 120
MAX_HTTPS_IPS = 8
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{16,256}\Z", re.ASCII)
HOST_PATTERN = re.compile(r"(?=.{1,253}\Z)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\Z", re.ASCII)


@dataclass(frozen=True)
class GatewayLimits:
    """Per-session bounds. Defaults suit one phone on cellular; all are capped."""
    handshake_timeout: float = 10.0
    header_timeout: float = 10.0
    connect_timeout: float = 10.0
    session_seconds: float = MAX_SESSION_SECONDS
    max_bytes_per_direction: int = MAX_BYTES_PER_DIRECTION
    max_clients: int = 8
    backlog: int = 16

    def __post_init__(self):
        for name in ("handshake_timeout", "header_timeout", "connect_timeout"):
            if not 0.1 <= getattr(self, name) <= 60:
                raise ValueError(f"{name} must be within 0.1..60 seconds")
        if not 1 <= self.session_seconds <= 600:
            raise ValueError("session_seconds must be within 1..600")
        if not 4096 <= self.max_bytes_per_direction <= 64 * 1024 * 1024:
            raise ValueError("max_bytes_per_direction must be within 4 KiB..64 MiB")
        if not 1 <= self.max_clients <= 64:
            raise ValueError("max_clients must be within 1..64")
        if not 1 <= self.backlog <= 128:
            raise ValueError("backlog must be within 1..128")


@dataclass(frozen=True)
class GatewayConfig:
    token: str = field(repr=False)
    # One numeric IP, or a sequence of up to MAX_HTTPS_IPS, all serving the
    # same approved HTTPS host (e.g. every A record of example.com).
    https_ip: object
    dns_host: str
    dns_ip: str

    def __post_init__(self):
        if not TOKEN_PATTERN.fullmatch(self.token):
            raise ValueError("Invalid bearer token")
        if (not HOST_PATTERN.fullmatch(self.dns_host) or
                any(len(label) > 63 or label.startswith("-") or label.endswith("-")
                    for label in self.dns_host.split("."))):
            raise ValueError("Invalid DNS TLS hostname")
        values = (self.https_ip,) if isinstance(self.https_ip, str) else tuple(self.https_ip)
        if not 1 <= len(values) <= MAX_HTTPS_IPS:
            raise ValueError(f"Between 1 and {MAX_HTTPS_IPS} HTTPS IPs are required")
        addresses = tuple(dict.fromkeys(ipaddress.ip_address(value) for value in values))
        object.__setattr__(self, "https_addresses", addresses)
        ipaddress.ip_address(self.dns_ip)

    def allowed_target(self, authority: str):
        for ip in self.https_addresses:
            if ip.version == 6:
                # Android may serialize an IPv6 CONNECT authority in full
                # (uncompressed) form while Python compresses it. Compare the
                # canonical address and port, not the literal text.
                parsed = parse_ipv6_authority(authority)
                if parsed is not None and parsed == (ip, 443):
                    return (str(ip), 443)
            elif authority == f"{ip}:443":
                return (str(ip), 443)
        if authority == f"{self.dns_host}:853":
            return (str(ipaddress.ip_address(self.dns_ip)), 853)
        return None


def parse_ipv6_authority(authority: str):
    """Parse a bracketed IPv6 authority, returning (IPv6Address, port) or None.

    Zoned literals (``%zone``) and unbracketed or malformed forms are rejected:
    only one canonical address with an explicit decimal port is a valid target.
    """
    if not authority.startswith("["):
        return None
    end = authority.find("]")
    if end < 0 or authority[end + 1:end + 2] != ":":
        return None
    literal = authority[1:end]
    port_text = authority[end + 2:]
    if not literal or "%" in literal:
        return None
    if not port_text.isascii() or not port_text.isdigit() or len(port_text) > 5:
        return None
    try:
        address = ipaddress.IPv6Address(literal)
    except ValueError:
        return None
    return (address, int(port_text))


def read_request(tls: ssl.SSLSocket, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < MAX_HEADER:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("CONNECT header deadline exceeded")
        tls.settimeout(min(remaining, 1.0))
        try:
            value = tls.recv(1)
        except socket.timeout:
            continue
        if not value:
            raise ValueError("Truncated CONNECT request")
        data.extend(value)
        if data.endswith(b"\r\n\r\n"):
            return bytes(data)
    raise ValueError("CONNECT header too large")


def authorize(request: bytes, config: GatewayConfig):
    try:
        lines = request.decode("ascii").split("\r\n")
    except UnicodeDecodeError:
        return None
    if len(lines) != 5 or lines[-2:] != ["", ""]:
        return None
    start, host, credential = lines[:3]
    if not start.startswith("CONNECT ") or not start.endswith(" HTTP/1.1"):
        return None
    authority = start[len("CONNECT "):-len(" HTTP/1.1")]
    if host != f"Host: {authority}" or not credential.startswith("Proxy-Authorization: Bearer "):
        return None
    supplied = credential[len("Proxy-Authorization: Bearer "):]
    if not TOKEN_PATTERN.fullmatch(supplied) or not hmac.compare_digest(supplied, config.token):
        return None
    return config.allowed_target(authority)


def send_staged(peer: socket.socket, staged: bytearray) -> bool:
    """Hand staged bytes to one peer; False means this tunnel cannot continue.

    ``sendall`` cannot report how much of a timed-out write the kernel accepted,
    so a peer that briefly stops reading would lose the unsent remainder. Only
    the bytes the peer accepts are dropped from ``staged``; a short timeout
    leaves the rest for the next writability check, and the caller's session
    deadline still bounds a peer that never reads again.
    """
    peer.settimeout(0.5)
    while staged:
        try:
            sent = peer.send(staged)
        except socket.timeout:
            return True
        except OSError:
            return False
        if sent <= 0:
            return False
        del staged[:sent]
    return True


def relay(tls: ssl.SSLSocket, upstream: socket.socket, limits: "GatewayLimits | None" = None):
    """Relay until EOF, the byte budget or the session deadline; returns byte totals."""
    session_seconds = MAX_SESSION_SECONDS if limits is None else limits.session_seconds
    max_bytes = MAX_BYTES_PER_DIRECTION if limits is None else limits.max_bytes_per_direction
    deadline = time.monotonic() + session_seconds
    totals = {tls: 0, upstream: 0}
    # Bytes already read from one peer that the other peer has not accepted yet,
    # keyed by destination and never more than one 4 KiB chunk, so a slow or
    # stalled peer cannot grow a queue: reading stops until it drains.
    staged = {tls: bytearray(), upstream: bytearray()}
    client_read_open = True
    client_eof_forwarded = False
    # One thread per client handles both directions; no unbounded queues.
    result = {"up": 0, "down": 0, "end": "deadline"}

    def done(end):
        result.update(up=totals[tls], down=totals[upstream], end=end)
        return result

    while time.monotonic() < deadline:
        readable = []
        if client_read_open and not staged[upstream]:
            readable.append(tls)
        if not staged[tls]:
            readable.append(upstream)
        writable = [peer for peer in (upstream, tls) if staged[peer]]
        ready, writing, _ = select.select(readable, writable, [], 0.2)
        if client_read_open and tls.pending() and tls not in ready and not staged[upstream]:
            ready.append(tls)
        for destination in writing:
            if not send_staged(destination, staged[destination]):
                return done("peer_send_failed")
        for source in ready:
            destination = upstream if source is tls else tls
            source.settimeout(0.5)
            try:
                chunk = source.recv(min(4096, max_bytes - totals[source] + 1))
            except socket.timeout:
                continue
            if not chunk:
                if source is upstream:
                    return done("upstream_eof")
                # A client can finish its request without closing its read
                # direction. Preserve the upstream response instead of
                # discarding it at the first client-side EOF; its final request
                # bytes are still sent below before upstream sees the half-close.
                client_read_open = False
                continue
            totals[source] += len(chunk)
            if totals[source] > max_bytes:
                return done("byte_budget")
            staged[destination] += chunk
            if not send_staged(destination, staged[destination]):
                return done("peer_send_failed")
        if not client_read_open and not client_eof_forwarded and not staged[upstream]:
            try:
                upstream.shutdown(socket.SHUT_WR)
            except OSError:
                return done("upstream_shutdown_failed")
            client_eof_forwarded = True
    return done("deadline")


def handle_client(tls: ssl.SSLSocket, config: GatewayConfig, limits: "GatewayLimits | None" = None) -> str:
    """Serve one authenticated CONNECT; returns a short outcome code for the log."""
    limits = limits or GatewayLimits()
    tls.settimeout(limits.header_timeout)
    request = read_request(tls, time.monotonic() + limits.header_timeout)
    target = authorize(request, config)
    if target is None:
        tls.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        return "403 forbidden (bad token, header or target)"
    kind = "dns" if target[1] == 853 else "https"
    # Never resolve client-provided names or connect before exact bearer+target approval.
    try:
        upstream = socket.create_connection(target, timeout=limits.connect_timeout)
    except OSError as error:
        tls.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        return f"502 upstream {kind} connect failed: {type(error).__name__}"
    with upstream:
        tls.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        totals = relay(tls, upstream, limits) or {}
    return (f"200 {kind} relay ended: {totals.get('end', '?')}, "
            f"up {totals.get('up', 0)} B, down {totals.get('down', 0)} B")


def checked_bind_address(value: str, allow_non_loopback: bool) -> str:
    """Return a numeric IPv4 listen address, or raise ValueError.

    Loopback is the default. Any other address must be one specific unicast
    interface address and requires the caller's explicit acknowledgement;
    wildcard, multicast, broadcast and hostnames are always refused.
    """
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        raise ValueError("Bind address must be a numeric IPv4 address") from None
    if address.is_loopback:
        return str(address)
    if address.is_unspecified or address.is_multicast or address == ipaddress.IPv4Address("255.255.255.255"):
        raise ValueError("Bind address must be one specific interface address")
    if not allow_non_loopback:
        raise ValueError("Non-loopback bind requires --allow-non-loopback-bind")
    return str(address)


def log_session(session: int, outcome: str, started: float):
    # Outcome codes and exception class names only: no token, request or address.
    print(f"session {session}: {outcome} ({time.monotonic() - started:.1f}s)",
          file=sys.stderr, flush=True)


def serve_one(peer: socket.socket, context: ssl.SSLContext, config: GatewayConfig,
              limits: GatewayLimits, session: int):
    started = time.monotonic()
    stage = "tls handshake"
    try:
        with peer:
            peer.settimeout(limits.handshake_timeout)  # Bound TLS handshake before wrap_socket.
            with context.wrap_socket(peer, server_side=True) as tls:
                stage = "connect request"
                outcome = handle_client(tls, config, limits)
        log_session(session, outcome, started)
    except (OSError, ValueError, TimeoutError) as error:
        # Invalid peers are discarded; only the stage and exception class are logged.
        log_session(session, f"{stage} failed: {type(error).__name__}", started)


def serve_loopback(config: GatewayConfig, cert: str, key: str, port: int, bind: str = "127.0.0.1",
                   limits: "GatewayLimits | None" = None, ready=None):
    limits = limits or GatewayLimits()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    slots = threading.BoundedSemaphore(limits.max_clients)
    sessions = itertools.count(1)
    # Callers pass a checked_bind_address() result; loopback unless acknowledged.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((bind, port))
        listener.listen(limits.backlog)
        label = "Loopback" if ipaddress.IPv4Address(bind).is_loopback else "NON-LOOPBACK"
        print(f"{label} test gateway on {bind}:{listener.getsockname()[1]} "
              f"(max {limits.max_clients} clients, session {limits.session_seconds:g}s)", flush=True)
        if ready is not None:
            ready(listener.getsockname())
        while True:
            peer, _ = listener.accept()
            session = next(sessions)
            if not slots.acquire(blocking=False):
                # Fail fast: a queued client would only time out behind a long relay.
                peer.close()
                log_session(session, "refused: all client slots busy", time.monotonic())
                continue

            def run(peer=peer, session=session):
                try:
                    serve_one(peer, context, config, limits, session)
                finally:
                    slots.release()

            threading.Thread(target=run, name=f"gateway-session-{session}", daemon=True).start()


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--https-ip", required=True, action="append",
                        help=f"approved HTTPS destination IP; repeat for each A/AAAA record "
                             f"of the one test host (max {MAX_HTTPS_IPS})")
    parser.add_argument("--dns-host", required=True)
    parser.add_argument("--dns-ip", required=True)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--bind", default="127.0.0.1",
                        help="IPv4 listen address (default 127.0.0.1)")
    parser.add_argument("--allow-non-loopback-bind", action="store_true",
                        help="acknowledge that a non-loopback --bind is reachable from other hosts")
    defaults = GatewayLimits()
    parser.add_argument("--handshake-timeout", type=float, default=defaults.handshake_timeout,
                        help="seconds for the client TLS handshake (default %(default)s)")
    parser.add_argument("--header-timeout", type=float, default=defaults.header_timeout,
                        help="seconds for the whole CONNECT header (default %(default)s)")
    parser.add_argument("--connect-timeout", type=float, default=defaults.connect_timeout,
                        help="seconds for the upstream TCP connect (default %(default)s)")
    parser.add_argument("--session-seconds", type=float, default=defaults.session_seconds,
                        help="maximum relay lifetime (default %(default)s)")
    parser.add_argument("--max-bytes", type=int, default=defaults.max_bytes_per_direction,
                        help="byte budget per relay direction (default %(default)s)")
    parser.add_argument("--max-clients", type=int, default=defaults.max_clients,
                        help="concurrent clients; extra ones are refused (default %(default)s)")
    parser.add_argument("--backlog", type=int, default=defaults.backlog,
                        help="listen() backlog (default %(default)s)")
    args = parser.parse_args(argv)
    if args.port not in range(65536):
        parser.error("Port outside 0..65535")
    try:
        args.bind = checked_bind_address(args.bind, args.allow_non_loopback_bind)
        args.limits = GatewayLimits(
            args.handshake_timeout, args.header_timeout, args.connect_timeout,
            args.session_seconds, args.max_bytes, args.max_clients, args.backlog)
        if len(args.https_ip) > MAX_HTTPS_IPS:
            raise ValueError(f"At most {MAX_HTTPS_IPS} --https-ip values")
        for value in args.https_ip:
            ipaddress.ip_address(value)
    except ValueError as error:
        parser.error(str(error))
    return args


def main():
    args = parse_args()
    token = os.environ.get("BETTERNET_TEST_GATEWAY_TOKEN", "")
    config = GatewayConfig(token, args.https_ip, args.dns_host, args.dns_ip)
    serve_loopback(config, args.cert, args.key, args.port, args.bind, args.limits)


if __name__ == "__main__":
    main()
