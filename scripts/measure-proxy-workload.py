#!/usr/bin/env python3
"""Measure a release client under concurrent encrypted loopback TCP/UDP traffic.

The server is a standalone ssserver from the same prepared upstream tree.
Only synthetic payloads and numeric loopback addresses are used.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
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

from memory_fixture import Echo, EchoServer, PAYLOAD, connect_socks, exchange, read_exact, reserve_ports, traffic, wait_ready

TCP_COUNT = 16
UDP_COUNT = 8
UDP_PAYLOAD = b"SR-UDP-fixture" * 32


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, stream = self.request
        stream.sendto(data, self.client_address)


def stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)


def serve(stack, server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    stack.callback(thread.join, 5)
    stack.callback(server.shutdown)
    return server.server_address[1]


def udp_associate(stack, socks, target):
    control = stack.enter_context(socket.create_connection(("127.0.0.1", socks), timeout=5))
    udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    udp.bind(("127.0.0.1", 0))
    udp.settimeout(3)
    control.sendall(bytes([5, 1, 0]))
    if read_exact(control, 2) != bytes([5, 0]):
        raise ConnectionError("UDP association authentication failed")
    # RFC 1928: declare the UDP client's actual source address and port.
    control.sendall(bytes([5, 3, 0, 1, 127, 0, 0, 1]) + struct.pack("!H", udp.getsockname()[1]))
    if read_exact(control, 4) != bytes([5, 0, 0, 1]):
        raise ConnectionError("Expected an IPv4 UDP relay from the IPv4 SOCKS listener")
    ip = socket.inet_ntoa(read_exact(control, 4))
    port = struct.unpack("!H", read_exact(control, 2))[0]
    if ip not in ("127.0.0.1", "0.0.0.0") or port == 0:
        raise ConnectionError("Unexpected non-loopback UDP relay")
    udp.connect(("127.0.0.1", port))
    header = bytes([0, 0, 0, 1, 127, 0, 0, 1]) + struct.pack("!H", target)
    return control, udp, header


def udp_exchange(association, sequence):
    _, udp, header = association
    payload = struct.pack("!Q", sequence) + UDP_PAYLOAD
    udp.send(header + payload)
    response = udp.recv(65535)
    if response != header + payload:
        raise ConnectionError("UDP relay response address or payload mismatch")


def udp_traffic(association, stop):
    count = 0
    while not stop.is_set():
        udp_exchange(association, count + 1)
        count += 1
        stop.wait(0.05)
    return count


def expect_failure(operation, label):
    try:
        operation()
    except (OSError, ConnectionError):
        return
    raise RuntimeError(f"{label} still works without ssserver; unexpected bypass")


def run(executable, server_executable, output):
    output.mkdir(parents=True, exist_ok=True)
    sampler = Path(__file__).with_name("measure-memory.ps1").resolve()
    with tempfile.TemporaryDirectory(prefix="sr-proxy-workload-") as directory, ExitStack() as stack:
        folder = Path(directory)
        binary = folder / "sr-windows.exe"
        shutil.copyfile(executable, binary)
        tcp_echo = stack.enter_context(EchoServer(("127.0.0.1", 0), Echo))
        udp_echo = stack.enter_context(socketserver.UDPServer(("127.0.0.1", 0), UdpEcho))
        tcp_target = serve(stack, tcp_echo)
        udp_target = serve(stack, udp_echo)
        # Reserve a server port usable by both transports. Keep the echo
        # destinations distinct from the SOCKS listener and the SS server.
        socks, http, server_port = reserve_ports(3)
        while server_port == udp_target or socks == udp_target or http == udp_target:
            socks, http, server_port = reserve_ports(3)
        server_config = folder / "server.json"
        server_config.write_text(json.dumps({
            "server": "127.0.0.1",
            "server_port": server_port,
            "password": "ci-fixture-only",
            "method": "aes-256-gcm",
            "mode": "tcp_and_udp",
        }), encoding="utf-8")
        server = subprocess.Popen([str(server_executable), "-c", str(server_config)], cwd=folder)
        stack.callback(stop_process, server)
        (folder / "config.toml").write_text(
            f'''[proxy]
selected = 1
socks_port = {socks}
http_port = {http}
system_proxy = false
start_minimized = false
start_proxy_on_login = true

[routing]
enabled = true
default = "proxy"
direct = []
proxy = []

[routing.adaptive]
enabled = true
allow_direct_unknown = false

[dns]
enabled = false
port = 1053
direct = "223.5.5.5:53"
remote = "1.1.1.1:53"

[[proxies]]
id = 1
name = "CI loopback"
address = "127.0.0.1:{server_port}"
password = "ci-fixture-only"
method = "aes-256-gcm"
''', encoding="utf-8")
        client = subprocess.Popen([str(binary), "--startup"], cwd=folder)
        stack.callback(stop_process, client)
        wait_ready(client, socks, tcp_target)
        if server.poll() is not None:
            raise RuntimeError("ssserver exited before workload")
        streams = []
        for _ in range(TCP_COUNT):
            stream = stack.enter_context(connect_socks(socks, tcp_target))
            exchange(stream)
            streams.append(stream)
        associations = []
        for _ in range(UDP_COUNT):
            association = udp_associate(stack, socks, udp_target)
            udp_exchange(association, 0)
            associations.append(association)
        stop = threading.Event()
        with ThreadPoolExecutor(max_workers=TCP_COUNT + UDP_COUNT) as pool:
            tcp_jobs = [pool.submit(traffic, stream, stop) for stream in streams]
            udp_jobs = [pool.submit(udp_traffic, association, stop) for association in associations]
            started = time.monotonic()
            try:
                subprocess.run([
                    "pwsh", "-NoProfile", "-File", str(sampler),
                    "-ProcessId", str(client.pid),
                    "-Phase", "release-proxy-tcp-udp",
                    "-WarmupSeconds", "10", "-Samples", "30",
                    "-OutputDirectory", str(output),
                ], check=True, timeout=90)
            finally:
                stop.set()
            tcp_counts = [job.result(timeout=10) for job in tcp_jobs]
            udp_counts = [job.result(timeout=10) for job in udp_jobs]
            duration = time.monotonic() - started
        if not all(tcp_counts + udp_counts):
            raise RuntimeError("A TCP connection or UDP association had no successful exchange")
        for stream in streams:
            exchange(stream)
        for association in associations:
            udp_exchange(association, 2**63)
        if server.poll() is not None:
            raise RuntimeError("ssserver exited during workload")

        # Negative control: both echo fixtures stay alive, but the proxy is
        # stopped. A new TCP tunnel and an existing UDP association must fail.
        stop_process(server)
        def new_tcp():
            with connect_socks(socks, tcp_target) as stream:
                exchange(stream)
        expect_failure(new_tcp, "TCP")
        expect_failure(lambda: udp_exchange(associations[0], 2**63 + 1), "UDP")
        # Distinguish failure due to ssserver removal from a dead client.
        if client.poll() is not None:
            raise RuntimeError("Client exited during negative control")
        with socket.create_connection(("127.0.0.1", socks), timeout=3) as stream:
            stream.sendall(bytes([5, 1, 0]))
            if read_exact(stream, 2) != bytes([5, 0]):
                raise RuntimeError("SOCKS listener stopped during negative control")
        report = {
            "route": "default proxy, numeric loopback, aes-256-gcm",
            "tcp_connections": TCP_COUNT,
            "udp_associations": UDP_COUNT,
            "tcp_exchanges": sum(tcp_counts),
            "udp_exchanges": sum(udp_counts),
            "tcp_verified_bytes_each_direction": sum(tcp_counts) * len(PAYLOAD),
            "udp_verified_bytes_each_direction": sum(udp_counts) * (8 + len(UDP_PAYLOAD)),
            "duration_seconds": round(duration, 3),
            "server_stop_negative_control": "passed",
            "adaptive_enabled": True,
            "exploration_enabled": False,
            "dns_relay_enabled": False,
            "system_proxy_enabled": False,
        }
        (output / "release-proxy-tcp-udp-workload.json").write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path, required=True)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("memory-results"))
    args = parser.parse_args()
    run(args.executable.resolve(strict=True), args.server.resolve(strict=True), args.output.resolve())
