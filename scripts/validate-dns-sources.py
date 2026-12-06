#!/usr/bin/env python3
"""Exclusive DNS and named-target forwarding integration regression on loopback.

Direct DNS, Proxy DNS relay and standalone server DNS are counted independently.
Exercise the optimized client over SOCKS5 TCP/UDP and HTTP CONNECT, including
server-stop isolation. No external DNS or system proxy modification.
"""
from contextlib import ExitStack
import argparse
import base64
import http.client
import http.server
import ipaddress
import json
from pathlib import Path
import shutil
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time

from memory_fixture import fixture_secret, write_private_config
from memory_fixture import (
    Echo, EchoServer, UdpEcho, connect_socks, exchange, read_exact, reserve_ports,
    stop_process, udp_associate, authenticate_socks,
)


def name_at(packet, offset, allow_pointer=True):
    labels = []
    while True:
        length = packet[offset]
        offset += 1
        if length == 0:
            return ".".join(labels).lower(), offset
        if length & 0xc0 == 0xc0 and allow_pointer:
            pointer = ((length & 0x3f) << 8) | packet[offset]
            tail, _ = name_at(packet, pointer, False)
            labels.append(tail)
            return ".".join(labels).lower(), offset + 1
        if length > 63 or offset + length > len(packet):
            raise ValueError("Invalid DNS label")
        labels.append(packet[offset:offset + length].decode("ascii"))
        offset += length


def question(packet):
    name, end = name_at(packet, 12)
    qtype, qclass = struct.unpack_from("!HH", packet, end)
    if qclass != 1:
        raise ValueError("Expected IN class")
    return name, qtype, end + 4


def query_packet(name, qtype, ident):
    encoded = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0"
    return struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0) + encoded + struct.pack("!HH", qtype, 1)


def marker(source, qtype):
    if qtype == 1:
        return "192.0.2.10" if source == "direct" else "198.51.100.20"
    return "2001:db8::10" if source == "direct" else "2001:db8::20"


def ecs_options(packet, offset):
    """Read ECS option bytes from the upstream query, including non-byte prefixes."""
    _, _, _, answers, authorities, additionals = struct.unpack_from("!6H", packet)
    if answers or authorities:
        raise AssertionError("Unexpected query resource records")
    values = []
    for _ in range(additionals):
        _, offset = name_at(packet, offset)
        kind, _, _, length = struct.unpack_from("!HHIH", packet, offset)
        offset += 10
        end = offset + length
        if end > len(packet):
            raise AssertionError("Truncated additional record")
        if kind == 41:
            while offset < end:
                code, size = struct.unpack_from("!HH", packet, offset)
                offset += 4
                if offset + size > end:
                    raise AssertionError("Truncated EDNS option")
                if code == 8:
                    values.append(packet[offset:offset + size])
                offset += size
        else:
            offset = end
    return tuple(values)


def expected_ecs(value):
    if not value:
        return ()
    network = ipaddress.ip_network(value, strict=False)
    prefix = network.prefixlen
    return (struct.pack("!HBB", 1 if network.version == 4 else 2, prefix, 0)
            + network.network_address.packed[:(prefix + 7) // 8],)


class Resolver:
    def __init__(self, source):
        self.source = source
        self.lock = threading.Lock()
        self.counts = {}
        self.transports = {}
        self.subnets = {}

    def count(self, name, qtype):
        with self.lock:
            return self.counts.get((name, qtype), 0)

    def transport_count(self, name, qtype, transport):
        with self.lock:
            return self.transports.get((name, qtype, transport), 0)

    def ecs_values(self, name, qtype):
        with self.lock:
            return set(self.subnets.get((name, qtype), ()))

    def observations(self, name):
        with self.lock:
            return {
                qtype: (count, set(self.subnets[(host, qtype)]))
                for (host, qtype), count in self.counts.items() if host == name
            }

    def reply(self, packet, transport):
        name, qtype, end = question(packet)
        options = ecs_options(packet, end)
        with self.lock:
            key = (name, qtype)
            self.counts[key] = self.counts.get(key, 0) + 1
            self.subnets.setdefault(key, set()).add(options)
            transport_key = (*key, transport)
            self.transports[transport_key] = self.transports.get(transport_key, 0) + 1
        label = name.split(".")[0]
        if label.startswith("slow"):
            time.sleep(1.6)
        if label.startswith("nx"):
            rcode = 3
        elif label.startswith("fail"):
            rcode = 2
        else:
            rcode = 0
        ident = packet[:2]
        flags = 0x8180 | rcode
        if transport == "udp" and label.startswith("truncated"):
            return ident + struct.pack("!5H", flags | 0x0200, 1, 0, 0, 0) + packet[12:end]
        if transport == "udp" and label.startswith("wrong-id"):
            ident = bytes([ident[0] ^ 1, ident[1]])
        # Named forwarding uses the actual loopback echo endpoint. Return
        # NODATA for AAAA so that the fixture works without IPv6 listeners.
        is_target = label.startswith("target-")
        has_answer = rcode == 0 and (not is_target or qtype == 1)
        header = ident + struct.pack("!5H", flags, 1, int(has_answer), 0, 0)
        answer = b""
        if has_answer:
            value = ipaddress.ip_address("127.0.0.1" if is_target else marker(self.source, qtype)).packed
            answer = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 30, len(value)) + value
        return header + packet[12:end] + answer


class UdpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(self.server.resolver.reply(data, "udp"), self.client_address)


class TcpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        try:
            while True:
                length = struct.unpack("!H", read_exact(self.request, 2))[0]
                response = self.server.resolver.reply(read_exact(self.request, length), "tcp")
                self.request.sendall(struct.pack("!H", len(response)) + response)
        except (OSError, ConnectionError):
            return


class TcpResolver(socketserver.ThreadingTCPServer):
    daemon_threads = True


class UdpResolver(socketserver.ThreadingUDPServer):
    daemon_threads = True


def serve(stack, server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    stack.callback(thread.join, 5)
    stack.callback(server.shutdown)


def start_resolver(stack, source):
    resolver = Resolver(source)
    tcp = stack.enter_context(TcpResolver(("127.0.0.1", 0), TcpHandler))
    port = tcp.server_address[1]
    udp = stack.enter_context(UdpResolver(("127.0.0.1", port), UdpHandler))
    for server in (tcp, udp):
        server.resolver = resolver
        serve(stack, server)
    return resolver, port


def request(port, name, qtype, transport, ident, timeout=15):
    payload = query_packet(name, qtype, ident)
    if transport == "tcp":
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as stream:
            stream.sendall(struct.pack("!H", len(payload)) + payload)
            length = struct.unpack("!H", read_exact(stream, 2))[0]
            return read_exact(stream, length)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
        stream.settimeout(timeout)
        stream.connect(("127.0.0.1", port))
        stream.send(payload)
        return stream.recv(65535)


def verify(response, name, qtype, ident, source, rcode):
    got_id, flags, qd, an, _, _ = struct.unpack_from("!6H", response)
    if got_id != ident or not flags & 0x8000 or flags & 15 != rcode:
        raise AssertionError(f"Wrong DNS response ID/flags for {name}: {flags:#x}")
    if qd != 1:
        raise AssertionError("Expected one question")
    got_name, got_type, offset = question(response)
    if (got_name, got_type) != (name, qtype):
        raise AssertionError("Wrong response question")
    if rcode:
        if an:
            raise AssertionError("Unexpected error response answer")
        return
    if an != 1:
        raise AssertionError("Expected one address answer")
    owner, offset = name_at(response, offset)
    kind, qclass, _, size = struct.unpack_from("!HHIH", response, offset)
    address = str(ipaddress.ip_address(response[offset + 10:offset + 10 + size]))
    if (owner, kind, qclass, address) != (name, qtype, 1, marker(source, qtype)):
        raise AssertionError(f"Wrong resolver answer for {name}: {address}")


def probe_dns_tcp(stream, ident):
    # RD=0 is rejected locally with NOTIMP. Keep the connection open without
    # issuing upstream queries.
    packet = bytearray(query_packet("admission.invalid", 1, ident))
    packet[2] &= ~1
    stream.sendall(struct.pack("!H", len(packet)) + packet)
    length = struct.unpack("!H", read_exact(stream, 2))[0]
    response = read_exact(stream, length)
    got_id, flags, _, answers, _, _ = struct.unpack_from("!6H", response)
    if got_id != ident or not flags & 0x8000 or flags & 15 != 4 or answers:
        raise AssertionError("Unexpected local TCP probe response")


def check_dns_transport_isolation(port, direct, remote):
    # A functional regression crossing the former 64/128 admission limits,
    # not a benchmark or a new runtime capacity requirement.
    with ExitStack() as peers:
        streams = []
        for index in range(130):
            stream = peers.enter_context(socket.create_connection(("127.0.0.1", port), timeout=5))
            probe_dns_tcp(stream, 1000 + index)
            streams.append(stream)
        for index, (name, source, selected, forbidden) in enumerate((
            ("admission.direct.invalid", "direct", direct, remote),
            ("admission.proxy.invalid", "remote", remote, direct),
        )):
            response = request(port, name, 1, "udp", 2100 + index, timeout=5)
            verify(response, name, 1, 2100 + index, source, 0)
            if not selected.count(name, 1) or forbidden.count(name, 1):
                raise AssertionError("DNS UDP lost source isolation with idle TCP peers")

        # Confirm an existing connection and a fresh connection both work.
        probe_dns_tcp(streams[-1], 2200)
        with socket.create_connection(("127.0.0.1", port), timeout=5) as stream:
            probe_dns_tcp(stream, 2201)
    with socket.create_connection(("127.0.0.1", port), timeout=5) as stream:
        probe_dns_tcp(stream, 2202)
    return {"tcp_connections_exercised": 131, "udp_direct": "passed",
            "udp_proxy": "passed", "tcp_reuse": "passed", "tcp_recovery": "passed"}


def varint(value):
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def field(number, data):
    return varint(number * 8 + 2) + varint(len(data)) + data


def category(code, *suffixes):
    # Domain type 2 = suffix rule.
    return field(1, field(1, code.encode()) + b"".join(
        field(2, b"\x08\x02" + field(2, suffix.encode())) for suffix in suffixes
    ))


def wait_listener(client, socks, credentials=None):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if client.poll() is not None:
            raise RuntimeError("Client exited before DNS test")
        try:
            with socket.create_connection(("127.0.0.1", socks), timeout=1) as stream:
                authenticate_socks(stream, credentials)
                return
        except OSError:
            time.sleep(0.5)
    raise RuntimeError("SOCKS listener not ready")


def config(folder, ports, direct_port, remote_port, server_port, default, direct_ecs, proxy_ecs, credentials, server_password):
    socks, http, dns = ports
    username, password = credentials or ("", "")
    write_private_config(folder / "config.toml", f'''[proxy]
selected = 1
socks_port = {socks}
http_port = {http}
local_proxy = true
system_proxy = false
start_minimized = false
start_proxy_on_login = true

[proxy.local_auth]
username = "{username}"
password = "{password}"

[tun]
enabled = false

[routing]
enabled = true
default = "{default}"
direct = ["geosite:direct"]
proxy = ["geosite:proxy"]

[routing.adaptive]
enabled = false
allow_direct_unknown = false

[dns]
enabled = true
port = {dns}
direct = "127.0.0.1:{direct_port}"
remote = "127.0.0.1:{remote_port}"
direct_ecs = "{direct_ecs}"
proxy_ecs = "{proxy_ecs}"

[[proxies]]
id = 1
name = "CI loopback"
address = "127.0.0.1:{server_port}"
password = "{server_password}"
method = "aes-256-gcm"
''')


def http_connect(stream, target, name, credentials=None):
    authority = f"{name}:{target}"
    auth = ""
    if credentials:
        encoded = base64.b64encode(":".join(credentials).encode("utf-8")).decode("ascii")
        auth = f"Proxy-Authorization: bAsIc {encoded}\r\n"
    stream.sendall(
        f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{auth}\r\n".encode("ascii")
    )
    header = bytearray()
    while not header.endswith(b"\r\n\r\n"):
        header.extend(read_exact(stream, 1))
    status = bytes(header).split(b"\r\n", 1)[0].split()
    if len(status) < 2:
        raise AssertionError("Invalid CONNECT response")
    return status[1]


class HalfCloseEcho(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        data = self.request.recv(1)
        if not data:
            self.request.sendall(b"response-after-eof")
            self.request.shutdown(socket.SHUT_WR)


def check_empty_half_close(ports, target, name, protocol, credentials):
    with ExitStack() as stack:
        if protocol == "socks-tcp":
            stream = stack.enter_context(connect_socks(ports[0], target, host=name, credentials=credentials))
        else:
            stream = stack.enter_context(socket.create_connection(("127.0.0.1", ports[1]), timeout=5))
            if http_connect(stream, target, name, credentials) != b"200":
                raise ConnectionError("HTTP CONNECT failed before half-close")
        stream.shutdown(socket.SHUT_WR)
        if read_exact(stream, len(b"response-after-eof")) != b"response-after-eof":
            raise AssertionError("Reverse TCP payload lost after initial EOF")
        if stream.recv(1) != b"":
            raise AssertionError("Reverse TCP EOF was not forwarded")


class HttpEcho(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_GET(self):
        body = json.dumps({
            "path": self.path,
            "host": self.headers.get("Host"),
            "proxy_authorization": self.headers.get("Proxy-Authorization") is not None,
            "private_header": self.headers.get("X-Private") is not None,
            "via": self.headers.get("Via"),
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "X-Private-Response")
        self.send_header("X-Private-Response", "not-forwardable")
        self.send_header("X-Fixture-Origin-Port", str(self.client_address[1]))
        self.end_headers()
        self.wfile.write(body)


def forward_http(port, target, name, credentials):
    authority = f"{name}:{target}"
    encoded = base64.b64encode(":".join(credentials or ("unused", "unused")).encode("utf-8")).decode("ascii")
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request("GET", f"http://{authority}/fixture?query=1", headers={
            "Host": "wrong.example.com",
            "Proxy-Authorization": f"bAsIc {encoded}",
            "Connection": "X-Private",
            "X-Private": "not-forwardable",
        })
        response = client.getresponse()
        if response.status != 200:
            raise ConnectionError(f"HTTP forward rejected: {response.status}")
        observed = json.loads(response.read())
        if observed != {
            "path": "/fixture?query=1", "host": authority,
            "proxy_authorization": False, "private_header": False,
            "via": "1.1 silvroute",
        }:
            raise AssertionError(f"Invalid origin request: {observed}")
        if response.getheader("X-Private-Response") is not None:
            raise AssertionError("Hop-by-hop response header was forwarded")
        if response.getheader("Via") != "1.1 silvroute":
            raise AssertionError("Missing proxy Via on response")
        return int(response.getheader("X-Fixture-Origin-Port"))
    finally:
        client.close()


def forward(ports, target, name, protocol, credentials=None):
    """Check real payload delivery, not just a successful proxy handshake."""
    if protocol == "socks-tcp":
        with connect_socks(ports[0], target, host=name, credentials=credentials) as stream:
            exchange(stream)
    elif protocol == "http-connect":
        with socket.create_connection(("127.0.0.1", ports[1]), timeout=5) as stream:
            status = http_connect(stream, target, name, credentials)
            if status != b"200":
                raise ConnectionError(f"HTTP CONNECT rejected: {status}")
            exchange(stream)
    elif protocol == "http-forward":
        forward_http(ports[1], target, name, credentials)
    elif protocol == "socks-udp":
        with ExitStack() as stack:
            _, udp, response_header = udp_associate(stack, ports[0], target, credentials)
            encoded = name.encode("ascii")
            header = bytes([0, 0, 0, 3, len(encoded)]) + encoded + struct.pack("!H", target)
            payload = f"Silvroute-named-UDP:{name}".encode("ascii")
            # Two exchanges also exercise the established UDP destination pin.
            for sequence in range(2):
                data = bytes([sequence]) + payload
                udp.send(header + data)
                response = udp.recv(65535)
                # The SOCKS reply may identify the numeric sender or retain
                # the original domain, depending on the selected numeric egress target.
                if response not in (response_header + data, header + data):
                    raise AssertionError(f"UDP response address or payload mismatch: {name}")
    else:
        raise ValueError(f"Unknown protocol: {protocol}")


def check_forwarding_dns(row, resolvers):
    name, source = row["name"], row["source"]
    selected = "direct" if source == "direct" else "server"
    for label, resolver in resolvers.items():
        observed = resolver.observations(name)
        if label != selected:
            if observed:
                raise AssertionError(f"Unexpected {label} DNS for {name}: {observed}")
            continue
        if 1 not in observed:
            raise AssertionError(f"No A lookup at {selected} for {name}")
        expected = expected_ecs(row["ecs"])
        for qtype, (_, options) in observed.items():
            if options != {expected}:
                raise AssertionError(f"Incorrect {label} ECS for {name}, type {qtype}")
    row["dns_queries"] = {
        label: sum(count for count, _ in resolver.observations(name).values())
        for label, resolver in resolvers.items()
    }


def expect_forwarding_failure(ports, target, name, protocol, credentials=None):
    try:
        forward(ports, target, name, protocol, credentials)
    except OSError:
        return
    raise AssertionError(f"Proxy traffic survived server stop: {name}")


def check_local_auth(ports, target, scenario, credentials, resolvers):
    """Verify explicit protocol authentication rejections before DNS or forwarding."""
    socks, http, _ = ports
    rejected = []
    wrong = (credentials[0], credentials[1] + "x")
    with socket.create_connection(("127.0.0.1", socks), timeout=5) as stream:
        stream.sendall(bytes([5, 1, 0]))
        if read_exact(stream, 2) != bytes([5, 255]):
            raise AssertionError("SOCKS accepted unauthenticated method")
    with socket.create_connection(("127.0.0.1", socks), timeout=5) as stream:
        stream.sendall(bytes([5, 1, 2]))
        if read_exact(stream, 2) != bytes([5, 2]):
            raise AssertionError("SOCKS password method unavailable")
        username, password = (value.encode("utf-8") for value in wrong)
        stream.sendall(bytes([1, len(username)]) + username + bytes([len(password)]) + password)
        version, status = read_exact(stream, 2)
        if version != 1 or status == 0:
            raise AssertionError("SOCKS accepted incorrect credentials")
    for port in sorted({http, socks}):
        for index, auth in enumerate((None, wrong)):
            name = f"target-rejected-{scenario}-{port}-{index}.direct.example.com"
            with socket.create_connection(("127.0.0.1", port), timeout=5) as stream:
                if http_connect(stream, target, name, auth) != b"407":
                    raise AssertionError("HTTP did not require valid proxy credentials")
            rejected.append(name)
        # Also exercise HTTP on the SOCKS port in separate-port mode.
        name = f"target-auth-http-{scenario}-{port}.direct.example.com"
        forward((socks, port, ports[2]), target, name, "http-connect", credentials)
    for name in rejected:
        if any(resolver.observations(name) for resolver in resolvers.values()):
            raise AssertionError(f"Rejected request reached DNS: {name}")
    return rejected


def check_udp_lifetime(ports, target, scenario, credentials, resolvers):
    """Both authentication modes require a live, exact UDP control association."""
    socks = ports[0]
    rejected = []

    def denied_udp(udp, name):
        encoded = name.encode("ascii")
        header = bytes([0, 0, 0, 3, len(encoded)]) + encoded + struct.pack("!H", target)
        udp.settimeout(1)
        try:
            udp.send(header + b"unauthorized")
            udp.recv(65535)
        except (TimeoutError, ConnectionResetError, ConnectionRefusedError):
            # Windows may report ICMP port unreachable for a closed relay.
            pass
        else:
            raise AssertionError("Unauthenticated UDP was forwarded")
        rejected.append(name)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        udp.connect(("127.0.0.1", socks))
        denied_udp(udp, f"target-rejected-{scenario}-udp.direct.example.com")
    with ExitStack() as stack:
        explicit_control, explicit_udp, header = udp_associate(stack, socks, target, credentials)
        wildcard_control, wildcard_udp, _ = udp_associate(
            stack, socks, target, credentials, unknown_source=True,
        )
        explicit_relay = explicit_udp.getpeername()
        wildcard_relay = wildcard_udp.getpeername()
        if explicit_relay == wildcard_relay or socks in (explicit_relay[1], wildcard_relay[1]):
            raise AssertionError("Associations did not get private relay ports")
        for udp in (explicit_udp, wildcard_udp):
            udp.send(header + b"authorized")
            if udp.recv(65535) != header + b"authorized":
                raise AssertionError("UDP echo failed")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
            other.bind(("127.0.0.1", 0))
            other.connect(wildcard_relay)
            denied_udp(other, f"target-rejected-{scenario}-other-port.direct.example.com")
        wildcard_control.shutdown(socket.SHUT_WR)
        if wildcard_control.recv(1) != b"":
            raise AssertionError("UDP control connection did not close")
        denied_udp(wildcard_udp, f"target-rejected-{scenario}-closed.direct.example.com")
        # Closing one control connection does not affect the other relay.
        explicit_udp.send(header + b"still-authorized")
        if explicit_udp.recv(65535) != header + b"still-authorized":
            raise AssertionError("Closing another UDP association interrupted forwarding")
    for name in rejected:
        if any(resolver.observations(name) for resolver in resolvers.values()):
            raise AssertionError(f"Rejected request reached DNS: {name}")
    return rejected


def run(executable, server_executable, output):
    password = fixture_secret()
    output.mkdir(parents=True, exist_ok=True)
    results = []
    forwarding = []
    stopped = []
    rejected = []
    auth_cases = []
    transport_isolation = None
    with tempfile.TemporaryDirectory(prefix="silvroute-dns-") as directory, ExitStack() as stack:
        folder = Path(directory)
        binary = folder / executable.name
        shutil.copy2(executable, binary)
        resources = folder / "resources"
        resources.mkdir()
        (resources / "geosite.dat").write_bytes(
            category("DIRECT", "direct.invalid", "direct.example.com")
            + category("PROXY", "proxy.invalid", "proxy.example.com")
        )
        direct, direct_port = start_resolver(stack, "direct")
        remote, remote_port = start_resolver(stack, "remote")
        server_dns, server_dns_port = start_resolver(stack, "server")
        resolvers = {"direct": direct, "remote": remote, "server": server_dns}
        tcp_echo = stack.enter_context(EchoServer(("127.0.0.1", 0), Echo))
        target = tcp_echo.server_address[1]
        udp_echo = stack.enter_context(UdpResolver(("127.0.0.1", target), UdpEcho))
        serve(stack, tcp_echo)
        serve(stack, udp_echo)
        half_close = stack.enter_context(EchoServer(("127.0.0.1", 0), HalfCloseEcho))
        serve(stack, half_close)
        http_echo = stack.enter_context(http.server.ThreadingHTTPServer(("127.0.0.1", 0), HttpEcho))
        http_target = http_echo.server_address[1]
        serve(stack, http_echo)
        server_port, *separate_ports = reserve_ports(4)
        server_config = folder / "server.json"
        write_private_config(server_config, json.dumps({
            "server": "127.0.0.1", "server_port": server_port,
            "password": password, "method": "aes-256-gcm", "mode": "tcp_and_udp",
            "dns": f"udp://127.0.0.1:{server_dns_port}",
        }))
        server = subprocess.Popen([str(server_executable), "-c", str(server_config)], cwd=folder)
        stack.callback(stop_process, server)
        local_credentials = ("ci-local", f"{fixture_secret()}:{fixture_secret()}")
        for scenario, default, direct_ecs, proxy_ecs, mixed, credentials in (
            ("both", "proxy", "192.0.2.255/25", "2001:db8:ffff:ffff::1/57", False, None),
            ("none", "direct", "", "", True, None),
            ("direct-only", "proxy", "2001:db8:abcd::/56", "", False, local_credentials),
            ("proxy-only", "direct", "", "198.51.100.1/24", True, local_credentials),
        ):
            socks, http_port, dns = separate_ports
            ports = (socks, socks if mixed else http_port, dns)
            config(folder, ports, direct_port, remote_port, server_port, default, direct_ecs, proxy_ecs, credentials, password)
            with ExitStack() as client_stack:
                client = subprocess.Popen([str(binary), "--startup"], cwd=folder)
                client_stack.callback(stop_process, client)
                wait_listener(client, ports[0], credentials)
                if server.poll() is not None:
                    raise RuntimeError("ssserver exited")
                if scenario == "both":
                    transport_isolation = check_dns_transport_isolation(ports[2], direct, remote)
                    for protocol in ("socks-tcp", "http-connect"):
                        for rule in ("direct", "proxy"):
                            name = f"target-half-close-{protocol}.{rule}.example.com"
                            check_empty_half_close(
                                ports, half_close.server_address[1], name, protocol, credentials,
                            )
                            row = {
                                "name": name, "ecs_scenario": scenario,
                                "protocol": protocol, "rule": rule,
                                "source": "direct" if rule == "direct" else "remote",
                                "ecs": direct_ecs if rule == "direct" else "",
                                "initial_half_close": "passed",
                            }
                            check_forwarding_dns(row, resolvers)
                            forwarding.append(row)
                cases = [
                    ("ok", "direct", "direct", 1, "udp", 0),
                    ("ok", "proxy", "remote", 28, "tcp", 0),
                    ("ok", "unknown", "remote" if default == "proxy" else "direct", 1, "tcp", 0),
                    ("nx", "direct", "direct", 28, "udp", 3),
                    ("nx", "proxy", "remote", 1, "udp", 3),
                    ("fail", "direct", "direct", 1, "tcp", 2),
                    ("fail", "proxy", "remote", 28, "tcp", 2),
                    ("slow", "unknown", "remote" if default == "proxy" else "direct", 28, "udp", 0),
                    ("truncated", "direct", "direct", 1, "udp", 0),
                    ("truncated", "proxy", "remote", 28, "udp", 0),
                    ("wrong-id", "direct", "direct", 28, "tcp", 0),
                    ("wrong-id", "proxy", "remote", 1, "tcp", 0),
                ]
                if scenario in ("direct-only", "proxy-only"):
                    cases = cases[:2]
                for index, (label, suffix, source, qtype, transport, rcode) in enumerate(cases):
                    name = f"{label}-{scenario}-{index}.{suffix}.invalid"
                    ident = 100 + index
                    response = request(ports[2], name, qtype, transport, ident)
                    verify(response, name, qtype, ident, source, rcode)
                    # Give delayed same-source TCP or forbidden cross-source
                    # requests time to reach either fixture.
                    time.sleep(1.7)
                    local_count = direct.count(name, qtype)
                    remote_count = remote.count(name, qtype)
                    expected = local_count if source == "direct" else remote_count
                    forbidden = remote_count if source == "direct" else local_count
                    if expected < 1 or forbidden:
                        raise AssertionError(f"Cross-source or absent query: {name}, {local_count}/{remote_count}")
                    selected = direct if source == "direct" else remote
                    subnet = direct_ecs if source == "direct" else proxy_ecs
                    if selected.ecs_values(name, qtype) != {expected_ecs(subnet)}:
                        raise AssertionError(f"Incorrect ECS for {name}")
                    if label in ("truncated", "wrong-id"):
                        if not all(selected.transport_count(name, qtype, mode) for mode in ("udp", "tcp")):
                            raise AssertionError(f"Expected same-source UDP/TCP fallback: {name}")
                    results.append({
                        "name": name,
                        "ecs_scenario": scenario,
                        "default": default, "case": label, "rule": suffix, "source": source,
                        "qtype": qtype, "transport": transport, "rcode": rcode,
                        "direct_queries": local_count, "remote_queries": remote_count,
                    })
                # Each transport uses a new named destination. Server-side
                # target DNS must not inherit the client's Proxy DNS ECS.
                for protocol in ("socks-tcp", "http-connect", "socks-udp", "http-forward"):
                    for rule in ("direct", "proxy", "unknown"):
                        source = ("remote" if rule == "proxy" or
                                  (rule == "unknown" and default == "proxy") else "direct")
                        # Hickory handles .invalid locally as NXDOMAIN. Use
                        # reserved example.com names for real server DNS lookups.
                        name = f"target-{scenario}-{protocol}.{rule}.example.com"
                        destination = http_target if protocol == "http-forward" else target
                        forward(ports, destination, name, protocol, credentials)
                        row = {
                            "name": name, "ecs_scenario": scenario, "protocol": protocol,
                            "rule": rule, "source": source,
                            "ecs": direct_ecs if source == "direct" else "",
                        }
                        check_forwarding_dns(row, resolvers)
                        forwarding.append(row)
                if credentials:
                    rejected.extend(check_local_auth(ports, target, scenario, credentials, resolvers))
                rejected.extend(check_udp_lifetime(ports, target, scenario, credentials, resolvers))
                auth_cases.append({
                    "scenario": scenario, "mixed_port": mixed,
                    "authentication": bool(credentials), "status": "passed",
                })
                if scenario == "proxy-only":
                    numeric = "127.0.0.1"
                    previous = forward_http(ports[1], http_target, numeric, credentials)
                    # Establish actual connection reuse before changing policy.
                    # The pool returns a sender asynchronously after the body.
                    for _ in range(10):
                        time.sleep(0.05)
                        current = forward_http(ports[1], http_target, numeric, credentials)
                        if current == previous:
                            break
                        previous = current
                    else:
                        raise AssertionError("HTTP origin connection was not reused")
                    provenance_name = "target-http-pool.proxy.invalid"
                    response = request(ports[2], provenance_name, 1, "udp", 2300)
                    got_id, flags, _, answers, _, _ = struct.unpack_from("!6H", response)
                    if got_id != 2300 or flags & 15 or answers != 1 or not response.endswith(socket.inet_aton(numeric)):
                        raise AssertionError("Missing numeric Proxy DNS provenance")
                    if not remote.count(provenance_name, 1) or direct.observations(provenance_name):
                        raise AssertionError("Unexpected source for HTTP pool provenance")
                    if forward_http(ports[1], http_target, numeric, credentials) == current:
                        raise AssertionError("HTTP pool reused a Direct connection for Proxy policy")
                    # Both echo listeners stay up. Stop only the encrypted
                    # server, then use fresh names to avoid cached resolutions.
                    stop_process(server)
                    expect_forwarding_failure(ports, http_target, numeric, "http-forward", credentials)
                    stopped.append({"protocol": "http-forward", "name": numeric})
                    for protocol in ("socks-tcp", "http-connect", "socks-udp", "http-forward"):
                        direct_name = f"target-stopped-{protocol}.direct.example.com"
                        proxy_name = f"target-stopped-{protocol}.proxy.example.com"
                        destination = http_target if protocol == "http-forward" else target
                        forward(ports, destination, direct_name, protocol, credentials)
                        row = {
                            "name": direct_name, "ecs_scenario": scenario,
                            "protocol": protocol, "rule": "direct", "source": "direct",
                            "ecs": direct_ecs,
                        }
                        check_forwarding_dns(row, resolvers)
                        forwarding.append(row)
                        expect_forwarding_failure(ports, destination, proxy_name, protocol, credentials)
                        stopped.append({"protocol": protocol, "name": proxy_name})
                    if client.poll() is not None:
                        raise RuntimeError("Client exited during server-stop isolation")
        if transport_isolation is None:
            raise AssertionError("DNS transport isolation regression did not run")
        for name, forbidden in (("admission.direct.invalid", remote), ("admission.proxy.invalid", direct)):
            if forbidden.observations(name) or server_dns.observations(name):
                raise AssertionError(f"Late cross-source admission query: {name}")
        if any(resolver.observations("admission.invalid") for resolver in resolvers.values()):
            raise AssertionError("Local non-recursive DNS probe reached upstream")
        # All clients are stopped. Recheck the independently counted sources
        # for late requests, including ordinary server hostname resolution.
        for row in results:
            selected = "direct" if row["source"] == "direct" else "remote"
            expected = direct if selected == "direct" else remote
            for label, resolver in resolvers.items():
                if label != selected and resolver.observations(row["name"]):
                    raise AssertionError(f"Late cross-source relay DNS: {row['name']}")
            if not expected.count(row["name"], row["qtype"]):
                raise AssertionError(f"Missing relay query: {row['name']}")
        for row in forwarding:
            check_forwarding_dns(row, resolvers)
        for name in rejected + [row["name"] for row in stopped]:
            if any(resolver.observations(name) for resolver in resolvers.values()):
                raise AssertionError(f"Unexpected resolution of rejected request: {name}")
    report = {
        "cases": results, "named_forwarding": forwarding,
        "server_stop_negative_control": stopped,
        "local_authentication": auth_cases,
        "dns_transport_isolation": transport_isolation,
        "cross_source_queries": 0, "status": "passed",
    }
    (output / "dns-source-validation.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path, required=True)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("memory-results"))
    args = parser.parse_args()
    run(args.executable.resolve(strict=True), args.server.resolve(strict=True), args.output.resolve())
