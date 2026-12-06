"""Local-only TCP fixture shared by the release memory workloads."""
import socket
import socketserver
import struct
import subprocess
import time

PAYLOAD = b"SR-memory-fixture" * 256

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


def negotiate_socks(stream, target, host=None):
    """Negotiate CONNECT on an already established local SOCKS connection."""
    stream.sendall(bytes([5, 1, 0]))
    if read_exact(stream, 2) != bytes([5, 0]):
        raise ConnectionError("SOCKS authentication negotiation failed")
    if host is None:
        destination = bytes([1, 127, 0, 0, 1])
    else:
        encoded = host.encode("ascii")
        if not 1 <= len(encoded) <= 253:
            raise ValueError("Invalid fixture hostname")
        destination = bytes([3, len(encoded)]) + encoded
    stream.sendall(bytes([5, 1, 0]) + destination + struct.pack("!H", target))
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


def connect_socks(socks, target, host=None):
    stream = socket.create_connection(("127.0.0.1", socks), timeout=5)
    try:
        negotiate_socks(stream, target, host)
        return stream
    except BaseException:
        stream.close()
        raise


def exchange(stream):
    stream.sendall(PAYLOAD)
    if read_exact(stream, len(PAYLOAD)) != PAYLOAD:
        raise AssertionError("Echo payload mismatch")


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



def stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)


