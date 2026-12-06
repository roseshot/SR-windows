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
import subprocess
import tempfile
import threading
import time


from memory_fixture import fixture_secret, write_private_config
from memory_fixture import Echo, EchoServer, PAYLOAD, connect_socks, exchange, reserve_ports, traffic, wait_ready


CONNECTIONS = 16
WARMUP = 10
SAMPLES = 30


def run(executable, output):
    password = fixture_secret()
    sampler = Path(__file__).resolve().with_name("measure-memory.ps1")
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="silvroute-workload-") as directory:
        folder = Path(directory)
        binary = folder / "silvroute.exe"
        shutil.copyfile(executable, binary)
        with EchoServer(("127.0.0.1", 0), Echo) as echo:
            echo_thread = threading.Thread(target=echo.serve_forever, daemon=True)
            echo_thread.start()
            target = echo.server_address[1]
            socks, http, server = reserve_ports(3)
            write_private_config(folder / "config.toml",
                f'''[proxy]
selected = 1
socks_port = {socks}
http_port = {http}
local_proxy = true
system_proxy = false
start_minimized = false
start_proxy_on_login = true

[tun]
enabled = false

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
password = "{password}"
method = "aes-256-gcm"
''',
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
