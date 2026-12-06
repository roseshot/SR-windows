#!/usr/bin/env python3
"""Exercise named encrypted TCP feedback in the real release GUI process.

All network endpoints are loopback. The configured remote server uses only
its own counted DNS fixture. One tunnel per unique reserved example.com name
prevents repeated-name adaptive exploration. This verifies workload delivery,
not the internal learner occupancy or whether network identification allowed
learning on this runner.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import itertools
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

from memory_fixture import Echo, EchoServer, connect_socks, exchange, negotiate_socks, reserve_ports, stop_process, wait_ready
from named_feedback import ConnectionPacer, MAX_TUNNELS, STARTS_PER_SECOND, WARMUP_NAMES, WORKERS, validate_feedback

PHASE = "release-ml-named-feedback"
SUFFIX = ".sr-ci.example.com"


class Resolver(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        if len(packet) < 12:
            return
        offset = 12
        labels = []
        while offset < len(packet):
            length = packet[offset]
            offset += 1
            if length == 0:
                break
            if length > 63 or offset + length > len(packet):
                return
            labels.append(packet[offset:offset + length].decode("ascii").lower())
            offset += length
        if offset + 4 > len(packet):
            return
        name = ".".join(labels)
        qtype, qclass = struct.unpack_from("!HH", packet, offset)
        offset += 4
        with self.server.lock:
            self.server.names.add(name)
            self.server.queries += 1
        allowed = self.server.answer and name.endswith(SUFFIX) and qclass == 1
        has_answer = allowed and qtype == 1
        flags = 0x8180 if allowed else 0x8183
        response = packet[:2] + struct.pack("!5H", flags, 1, int(has_answer), 0, 0)
        response += packet[12:offset]
        if has_answer:
            response += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton("127.0.0.1")
        sock.sendto(response, self.client_address)


def serve(stack, server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    stack.callback(thread.join, 5)
    stack.callback(server.shutdown)
    return server


def resolver(stack, answer):
    server = stack.enter_context(socketserver.UDPServer(("127.0.0.1", 0), Resolver))
    server.answer = answer
    server.lock = threading.Lock()
    server.names = set()
    server.queries = 0
    return serve(stack, server)


def tunnel(socks, target, index, pacer):
    pacer.admit()
    name = f"n{index}{SUFFIX}"
    with connect_socks(socks, target, host=name) as stream:
        exchange(stream)
        # Closing the write side and waiting for EOF permits the observation
        # to finish before we count this completed tunnel.
        stream.shutdown(socket.SHUT_WR)
        if stream.recv(1) != b"":
            raise AssertionError("Unexpected extra data after echo")
    return name


def run(executable, server_executable, output):
    output.mkdir(parents=True, exist_ok=True)
    sampler = Path(__file__).with_name("measure-memory.ps1").resolve()
    with tempfile.TemporaryDirectory(prefix="sr-ml-feedback-") as directory, ExitStack() as stack:
        folder = Path(directory)
        binary = folder / "sr-windows.exe"
        shutil.copyfile(executable, binary)
        direct = resolver(stack, False)
        remote = resolver(stack, True)
        echo = serve(stack, stack.enter_context(EchoServer(("127.0.0.1", 0), Echo)))
        target = echo.server_address[1]
        socks, http, ss_port = reserve_ports(3)
        remote_port = remote.server_address[1]
        direct_port = direct.server_address[1]
        config = folder / "server.json"
        config.write_text(json.dumps({
            "server": "127.0.0.1", "server_port": ss_port,
            "password": "ci-fixture-only", "method": "aes-256-gcm",
            "mode": "tcp_only", "dns": f"udp://127.0.0.1:{remote_port}",
        }), encoding="utf-8")
        server = subprocess.Popen([str(server_executable), "-c", str(config)], cwd=folder)
        stack.callback(stop_process, server)
        (folder / "config.toml").write_text(f'''[proxy]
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
allow_direct_unknown = true

[dns]
enabled = false
port = 1053
direct = "127.0.0.1:{direct_port}"
remote = "127.0.0.1:{remote_port}"

[[proxies]]
id = 1
name = "CI named feedback"
address = "127.0.0.1:{ss_port}"
password = "ci-fixture-only"
method = "aes-256-gcm"
''', encoding="utf-8")
        client = subprocess.Popen([str(binary), "--startup"], cwd=folder)
        stack.callback(stop_process, client)
        wait_ready(client, socks, target)
        completed = set()
        pacer = ConnectionPacer()
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            completed.update(pool.map(lambda index: tunnel(socks, target, index, pacer), range(WARMUP_NAMES)))
            if len(completed) != WARMUP_NAMES:
                raise AssertionError("Warmup tunnels missing")
            indices = itertools.count(WARMUP_NAMES)
            stop = threading.Event()

            def traffic():
                names = []
                while not stop.is_set():
                    names.append(tunnel(socks, target, next(indices), pacer))
                return names

            jobs = [pool.submit(traffic) for _ in range(WORKERS)]
            try:
                subprocess.run([
                    "pwsh", "-NoProfile", "-File", str(sampler),
                    "-ProcessId", str(client.pid), "-Phase", PHASE,
                    "-WarmupSeconds", "10", "-Samples", "30",
                    "-OutputDirectory", str(output),
                ], check=True, timeout=90)
            finally:
                stop.set()
            sampled = [job.result(timeout=15) for job in jobs]
        if not all(sampled):
            raise AssertionError("Missing named workload during sampling")
        for names in sampled:
            completed.update(names)
        if server.poll() is not None or client.poll() is not None:
            raise RuntimeError("Unexpected client/server exit")
        # Server-stop control: a new numeric tunnel must no longer echo.
        # Payload corruption is an assertion failure, not acceptable evidence.
        stop_process(server)
        # A local TCP connection must still succeed; local port exhaustion
        # or a missing SOCKS listener is not proof of server dependency.
        with socket.create_connection(("127.0.0.1", socks), timeout=5) as stream:
            try:
                negotiate_socks(stream, target)
                exchange(stream)
            except OSError:
                pass
            else:
                raise AssertionError("Traffic succeeded after ssserver stopped")
        if client.poll() is not None:
            raise RuntimeError("Client exited during negative control")
        time.sleep(0.5)
        stop_process(client)
        with remote.lock, direct.lock:
            if not completed.issubset(remote.names) or direct.queries != 0:
                raise AssertionError("Missing remote name or unexpected Direct DNS query")
            report = {
                "warmup_unique_names": WARMUP_NAMES,
                "completed_unique_names": len(completed),
                "sampled_named_tunnels": sum(map(len, sampled)),
                "sampled_tunnels_per_worker": list(map(len, sampled)),
                "concurrent_workers": WORKERS,
                "admitted_tunnels": pacer.issued,
                "connection_budget": MAX_TUNNELS,
                "start_rate_limit_per_second": STARTS_PER_SECOND,
                "admission_span_seconds": pacer.span_seconds,
                "remote_unique_names": len(remote.names),
                "direct_dns_queries": direct.queries,
                "adaptive_enabled": True,
                "exploration_configured": True,
                "model_occupancy_verified": False,
                "server_stop_negative_control": "passed",
                "system_proxy_enabled": False,
                "scope": "real release process, named bidirectional feedback; no internal occupancy assertion",
            }
        validate_feedback(report)
        (output / f"{PHASE}-workload.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path, required=True)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("memory-results"))
    args = parser.parse_args()
    run(args.executable.resolve(strict=True), args.server.resolve(strict=True), args.output.resolve())
