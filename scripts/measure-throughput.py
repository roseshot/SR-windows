#!/usr/bin/env python3
"""Paired loopback TCP forwarding diagnostic for the same release GUI binary.

Compare strict native proxy mode with routing/GeoSite/adaptive observation
enabled. The shared server and numeric targets are unchanged. This is not
an unpatched-upstream comparison, nor a production throughput acceptance test.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time

from memory_fixture import fixture_secret, write_private_config
from memory_fixture import Echo, EchoServer, connect_socks, read_exact, reserve_ports, stop_process, wait_ready
from validate_dns_sources import wait_listener

PAIRS = 6
STREAMS = 4
BLOCK = bytes(range(256)) * 256
BLOCKS = 256
BYTES_EACH_DIRECTION = STREAMS * len(BLOCK) * BLOCKS


def config(folder, ports, enabled, password):
    socks, http, server, dns, direct, remote = ports
    routing = str(enabled).lower()
    direct_rules = '["geosite:direct"]' if enabled else '[]'
    proxy_rules = '["geosite:proxy"]' if enabled else '[]'
    write_private_config(folder / "config.toml", f'''[proxy]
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
enabled = {routing}
default = "proxy"
direct = {direct_rules}
proxy = {proxy_rules}

[routing.adaptive]
enabled = {routing}
allow_direct_unknown = false

[dns]
enabled = false
port = {dns}
direct = "127.0.0.1:{direct}"
remote = "127.0.0.1:{remote}"

[[proxies]]
id = 1
name = "CI throughput"
address = "127.0.0.1:{server}"
password = "{password}"
method = "aes-256-gcm"
''')


def transfer(stream, barrier):
    barrier.wait(timeout=10)
    started = time.perf_counter_ns()
    for _ in range(BLOCKS):
        stream.sendall(BLOCK)
        if read_exact(stream, len(BLOCK)) != BLOCK:
            raise AssertionError("Throughput echo mismatch")
    return started, time.perf_counter_ns()


def trial(binary, folder, ports, target, enabled, password):
    config(folder, ports, enabled, password)
    with ExitStack() as stack:
        client = subprocess.Popen([str(binary), "--startup"], cwd=folder)
        stack.callback(stop_process, client)
        wait_ready(client, ports[0], target)
        streams = [stack.enter_context(connect_socks(ports[0], target)) for _ in range(STREAMS)]
        for stream in streams:
            stream.settimeout(15)
            # Untimed warmup confirms the encrypted connection is established.
            stream.sendall(BLOCK)
            if read_exact(stream, len(BLOCK)) != BLOCK:
                raise AssertionError("Throughput warmup mismatch")
        barrier = threading.Barrier(STREAMS)
        with ThreadPoolExecutor(max_workers=STREAMS) as pool:
            jobs = [pool.submit(transfer, stream, barrier) for stream in streams]
            results = [job.result(timeout=120) for job in jobs]
        elapsed = (max(end for _, end in results) - min(start for start, _ in results)) / 1e9
        if elapsed <= 0 or client.poll() is not None:
            raise RuntimeError("Invalid throughput trial")
        return {
            "routing_enabled": enabled,
            "bytes_each_direction": BYTES_EACH_DIRECTION,
            "seconds": elapsed,
            "echo_goodput_mbps_each_direction": BYTES_EACH_DIRECTION * 8 / elapsed / 1e6,
        }


def run(executable, server_executable, output):
    password = fixture_secret()
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="silvroute-throughput-") as directory, ExitStack() as stack:
        folder = Path(directory)
        binary = folder / "silvroute.exe"
        shutil.copyfile(executable, binary)
        subprocess.run([
            sys.executable, str(Path(__file__).with_name("generate-geosite-fixture.py")),
            "--destination", str(folder / "resources" / "geosite.dat"),
            "--metadata", str(output / "throughput-geosite-fixture.json"),
        ], check=True, timeout=30)
        echo = stack.enter_context(EchoServer(("127.0.0.1", 0), Echo))
        thread = threading.Thread(target=echo.serve_forever, daemon=True)
        thread.start()
        stack.callback(thread.join, 5)
        stack.callback(echo.shutdown)
        target = echo.server_address[1]
        ports = reserve_ports(6)
        server_config = folder / "server.json"
        write_private_config(server_config, json.dumps({
            "server": "127.0.0.1", "server_port": ports[2],
            "password": password, "method": "aes-256-gcm", "mode": "tcp_only",
        }))
        server = subprocess.Popen([str(server_executable), "-c", str(server_config)], cwd=folder)
        stack.callback(stop_process, server)
        pairs = []
        for index in range(PAIRS):
            # AB/BA order balances monotonic changes in runner load.
            order = (False, True) if index % 2 == 0 else (True, False)
            trials = {}
            for enabled in order:
                trials[enabled] = trial(binary, folder, ports, target, enabled, password)
                if server.poll() is not None:
                    raise RuntimeError("Fixture server exited")
            baseline = trials[False]["echo_goodput_mbps_each_direction"]
            routed = trials[True]["echo_goodput_mbps_each_direction"]
            pair = {
                "pair": index + 1, "order": ["routed" if item else "baseline" for item in order],
                "baseline": trials[False], "routed": trials[True],
                "loss_percent": 100 * (1 - routed / baseline),
            }
            pairs.append(pair)
            print(json.dumps(pair), flush=True)
        # Both modes must actually depend on ssserver, not a bypass path.
        stop_process(server)
        for enabled in (False, True):
            config(folder, ports, enabled, password)
            client = subprocess.Popen([str(binary), "--startup"], cwd=folder)
            try:
                wait_listener(client, ports[0])
                try:
                    with connect_socks(ports[0], target) as stream:
                        stream.sendall(BLOCK)
                        if read_exact(stream, len(BLOCK)) != BLOCK:
                            raise AssertionError("Unexpected payload corruption")
                except OSError:
                    pass
                else:
                    raise AssertionError("Unexpected direct bypass after ssserver stopped")
                if client.poll() is not None:
                    raise RuntimeError("Client exited during negative control")
            finally:
                stop_process(client)
        losses = [pair["loss_percent"] for pair in pairs]
        median = statistics.median(losses)
        report = {
            "scope": "same release GUI, numeric AEAD TCP echo, strict mode in both cases, diagnostic only",
            "pairs": pairs,
            "streams_per_trial": STREAMS,
            "bytes_each_direction_per_trial": BYTES_EACH_DIRECTION,
            "baseline_median_mbps": statistics.median(pair["baseline"]["echo_goodput_mbps_each_direction"] for pair in pairs),
            "routed_median_mbps": statistics.median(pair["routed"]["echo_goodput_mbps_each_direction"] for pair in pairs),
            "median_paired_loss_percent": median,
            "min_paired_loss_percent": min(losses),
            "max_paired_loss_percent": max(losses),
            "target_loss_percent": 1,
            "median_meets_target": median <= 1,
            "server_stop_negative_controls": "passed",
        }
        (output / "tcp-throughput-diagnostic.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path, required=True)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("memory-results"))
    args = parser.parse_args()
    run(args.executable.resolve(strict=True), args.server.resolve(strict=True), args.output.resolve())
