#!/usr/bin/env python3
"""Bounded synthetic direct TCP workload for a release Windows client.

Only loopback sockets, synthetic bytes, no system proxy changes or DNS queries
for test destinations. Run on an isolated CI desktop, not a user's active client.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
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


CONNECTIONS = 16
PAYLOAD = b"SR-memory-fixture" * 256
WARMUP = 10
SAMPLES = 30


def read_exact(stream, size):
    result = bytearray()
    while len(result) < size:
        part = stream.recv(size - len(result))
        if not part:
            raise ConnectionError("Unexpected EOF")
        result.extend(part)
    return bytes(result)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        with self.request:
            self.request.settimeout(5)
            try:
                while data := self.request.recv(8192):
                    self.request.sendall(data)
            except (TimeoutError, ConnectionError):
                return


class EchoServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


def reserve_ports(count):
    sockets = []
    try:
        for _ in range(count):
            stream = socket.socket()
            sockets.append(stream)
            stream.bind(("127.0.0.1", 0))
        return [stream.getsockname()[1] for stream in sockets]
    finally:
        for stream in sockets:
            stream.close()


def connect_socks(socks, target):
    stream = socket.create_connection(("127.0.0.1", socks), timeout=5)
    try:
        stream.sendall(bytes([5, 1, 0]))
        if read_exact(stream, 2) != bytes([5, 0]):
            raise ConnectionError("SOCKS authentication negotiation failed")
        stream.sendall(bytes([5, 1, 0, 1, 127, 0, 0, 1]) + struct.pack("!H", target))
        version, status, reserved, address_type = read_exact(stream, 4)
        if (version, status, reserved) != (5, 0, 0):
            raise ConnectionError("SOCKS CONNECT failed")
        if address_type == 1:
            read_exact(stream, 4)
        elif address_type == 4:
            read_exact(stream, 16)
        elif address_type == 3:
            read_exact(stream, read_exact(stream, 1)[0])
        else:
            raise ConnectionError("Unknown SOCKS address type")
        read_exact(stream, 2)
        return stream
    except BaseException:
        stream.close()
        raise


def exchange(stream):
    stream.sendall(PAYLOAD)
    if read_exact(stream, len(PAYLOAD)) != PAYLOAD:
        raise ConnectionError("Echo payload mismatch")


def traffic(stream, stop):
    count = 0
    while not stop.is_set():
        exchange(stream)
        count += 1
        stop.wait(0.05)
    return count


def wait_ready(client, socks, target):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if client.poll() is not None:
            raise RuntimeError("Client exited before readiness")
        try:
            with connect_socks(socks, target) as stream:
                exchange(stream)
            return
        except OSError:
            time.sleep(0.5)
    raise RuntimeError("Local SOCKS workload did not become ready")


def run(executable, output):
    sampler = Path(__file__).resolve().with_name("measure-memory.ps1")
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sr-workload-") as directory:
        folder = Path(directory)
        binary = folder / "sr-windows.exe"
        shutil.copyfile(executable, binary)
        with EchoServer(("127.0.0.1", 0), Echo) as echo:
            echo_thread = threading.Thread(target=echo.serve_forever, daemon=True)
            echo_thread.start()
            target = echo.server_address[1]
            socks, http, server = reserve_ports(3)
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
default = "direct"
direct = []
proxy = []

[routing.adaptive]
enabled = false
allow_direct_unknown = false

[dns]
enabled = false
port = 1053
direct = "223.5.5.5:53"
remote = "1.1.1.1:53"

[[proxies]]
id = 1
name = "CI loopback"
address = "127.0.0.1:{server}"
password = "ci-fixture-only"
method = "aes-256-gcm"
''',
                encoding="utf-8",
            )
            client = subprocess.Popen([str(binary), "--startup"], cwd=folder)
            stop = threading.Event()
            streams = []
            try:
                wait_ready(client, socks, target)
                for _ in range(CONNECTIONS):
                    stream = connect_socks(socks, target)
                    streams.append(stream)
                    exchange(stream)
                with ThreadPoolExecutor(max_workers=CONNECTIONS) as pool:
                    futures = [pool.submit(traffic, stream, stop) for stream in streams]
                    started = time.monotonic()
                    try:
                        subprocess.run(
                            [
                                "pwsh", "-NoProfile", "-File", str(sampler),
                                "-ProcessId", str(client.pid),
                                "-Phase", "release-direct-tcp",
                                "-WarmupSeconds", str(WARMUP),
                                "-Samples", str(SAMPLES),
                                "-OutputDirectory", str(output),
                            ],
                            check=True,
                            timeout=90,
                        )
                    finally:
                        stop.set()
                    exchanges = [future.result(timeout=10) for future in futures]
                    if not all(exchanges):
                        raise RuntimeError("A connection did not complete any workload exchanges")
                    duration = time.monotonic() - started
                # A successful exchange after sampling catches dropped connections
                # even if the last timed iteration completed before a failure.
                for stream in streams:
                    exchange(stream)
                report = {
                    "route": "explicit default direct, numeric loopback",
                    "connections": CONNECTIONS,
                    "payload_bytes_per_direction": len(PAYLOAD),
                    "completed_exchanges": sum(exchanges),
                    "duration_seconds": round(duration, 3),
                    "verified_bytes_each_direction": sum(exchanges) * len(PAYLOAD),
                    "adaptive_enabled": False,
                    "dns_relay_enabled": False,
                    "system_proxy_enabled": False,
                }
                (output / "release-direct-tcp-workload.json").write_text(
                    json.dumps(report, indent=2) + "\n", encoding="utf-8"
                )
                print(json.dumps(report, indent=2))
            finally:
                stop.set()
                for stream in streams:
                    stream.close()
                if client.poll() is None:
                    client.terminate()
                    try:
                        client.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        client.kill()
                        client.wait()
                echo.shutdown()
                echo_thread.join(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("memory-results"))
    args = parser.parse_args()
    run(args.executable.resolve(strict=True), args.output.resolve())
