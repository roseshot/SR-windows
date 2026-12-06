#!/usr/bin/env python3
"""Exclusive DNS source integration regression, entirely on loopback.

Two independently counted resolvers return different synthetic answers.
The remote resolver is reached through a separate Shadowsocks server.
No external DNS, system proxy modification, or real domain names.
"""
from contextlib import ExitStack
import argparse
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

from memory_fixture import read_exact, reserve_ports, stop_process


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
        header = ident + struct.pack("!5H", flags, 1, int(rcode == 0), 0, 0)
        answer = b""
        if rcode == 0:
            value = ipaddress.ip_address(marker(self.source, qtype)).packed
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


def varint(value):
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def field(number, data):
    return varint(number * 8 + 2) + varint(len(data)) + data


def category(code, suffix):
    # Domain type 2 = suffix rule.
    return field(1, field(1, code.encode()) + field(2, b"\x08\x02" + field(2, suffix.encode())))


def wait_listener(client, socks):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if client.poll() is not None:
            raise RuntimeError("Client exited before DNS test")
        try:
            with socket.create_connection(("127.0.0.1", socks), timeout=1) as stream:
                stream.sendall(bytes([5, 1, 0]))
                if read_exact(stream, 2) == bytes([5, 0]):
                    return
        except OSError:
            time.sleep(0.5)
    raise RuntimeError("SOCKS listener not ready")


def config(folder, ports, direct_port, remote_port, server_port, default, direct_ecs, proxy_ecs):
    socks, http, dns = ports
    (folder / "config.toml").write_text(f'''[proxy]
selected = 1
socks_port = {socks}
http_port = {http}
system_proxy = false
start_minimized = false
start_proxy_on_login = true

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
password = "ci-fixture-only"
method = "aes-256-gcm"
''', encoding="utf-8")


def run(executable, server_executable, output):
    output.mkdir(parents=True, exist_ok=True)
    results = []
    with tempfile.TemporaryDirectory(prefix="sr-dns-") as directory, ExitStack() as stack:
        folder = Path(directory)
        binary = folder / "sr-windows.exe"
        shutil.copyfile(executable, binary)
        resources = folder / "resources"
        resources.mkdir()
        (resources / "geosite.dat").write_bytes(
            category("DIRECT", "direct.invalid") + category("PROXY", "proxy.invalid")
        )
        direct, direct_port = start_resolver(stack, "direct")
        remote, remote_port = start_resolver(stack, "remote")
        server_port, *ports = reserve_ports(4)
        server_config = folder / "server.json"
        server_config.write_text(json.dumps({
            "server": "127.0.0.1", "server_port": server_port,
            "password": "ci-fixture-only", "method": "aes-256-gcm", "mode": "tcp_and_udp",
        }), encoding="utf-8")
        server = subprocess.Popen([str(server_executable), "-c", str(server_config)], cwd=folder)
        stack.callback(stop_process, server)
        for scenario, default, direct_ecs, proxy_ecs in (
            ("both", "proxy", "192.0.2.255/25", "2001:db8:ffff:ffff::1/57"),
            ("none", "direct", "", ""),
            ("direct-only", "proxy", "2001:db8:abcd::/56", ""),
            ("proxy-only", "direct", "", "198.51.100.1/24"),
        ):
            config(folder, ports, direct_port, remote_port, server_port, default, direct_ecs, proxy_ecs)
            with ExitStack() as client_stack:
                client = subprocess.Popen([str(binary), "--startup"], cwd=folder)
                client_stack.callback(stop_process, client)
                wait_listener(client, ports[0])
                if server.poll() is not None:
                    raise RuntimeError("ssserver exited")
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
        # Recheck after both client processes are stopped, including late retries.
        for row in results:
            forbidden = remote if row["source"] == "direct" else direct
            if forbidden.count(row["name"], row["qtype"]):
                raise AssertionError(f"Late cross-source DNS query: {row['name']}")
    report = {"cases": results, "cross_source_queries": 0, "status": "passed"}
    (output / "dns-source-validation.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path, required=True)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("memory-results"))
    args = parser.parse_args()
    run(args.executable.resolve(strict=True), args.server.resolve(strict=True), args.output.resolve())
