"""Local-only TCP/UDP fixtures shared by release integration tests and workloads."""
import base64
import os
import secrets
import socket
import socketserver
import struct
import subprocess
import tempfile
import time

PAYLOAD = b"Silvroute-memory-fixture" * 256


def fixture_secret(method="aes-256-gcm"):
    """Fresh disposable loopback credential; never use production credentials."""
    if method.startswith("2022-"):
        size = 16 if method == "2022-blake3-aes-128-gcm" else 32
        return base64.b64encode(secrets.token_bytes(size)).decode("ascii")
    return secrets.token_urlsafe(32)


def write_private_config(path, content):
    """Write a fresh owner-only temporary file, then atomically install it.

    The caller owns a TemporaryDirectory, keeps the peer processes inside its
    lifetime, and removes all configuration files on exit. These plaintext
    files are required by the existing client and official peer config formats.
    On Windows the directory's ACL governs access; POSIX files use mode 0600.
    Never put production credentials or these files in diagnostic output.
    """
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, delete=False,
    ) as stream:
        temporary = stream.name
        try:
            stream.write(content)
        except BaseException:
            stream.close()
            os.unlink(temporary)
            raise
    try:
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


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


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, stream = self.request
        stream.sendto(data, self.client_address)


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


def authenticate_socks(stream, credentials=None):
    method = 2 if credentials else 0
    stream.sendall(bytes([5, 1, method]))
    if read_exact(stream, 2) != bytes([5, method]):
        raise ConnectionError("SOCKS authentication negotiation failed")
    if credentials:
        username, password = (value.encode("utf-8") for value in credentials)
        stream.sendall(bytes([1, len(username)]) + username + bytes([len(password)]) + password)
        if read_exact(stream, 2) != bytes([1, 0]):
            raise ConnectionError("SOCKS authentication rejected")


def negotiate_socks(stream, target, host=None, credentials=None):
    """Negotiate CONNECT on an already established local SOCKS connection."""
    authenticate_socks(stream, credentials)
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


def connect_socks(socks, target, host=None, credentials=None):
    stream = socket.create_connection(("127.0.0.1", socks), timeout=5)
    try:
        negotiate_socks(stream, target, host, credentials)
        return stream
    except BaseException:
        stream.close()
        raise


def udp_associate(stack, socks, target, credentials=None, unknown_source=False):
    control = stack.enter_context(socket.create_connection(("127.0.0.1", socks), timeout=5))
    udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    udp.bind(("127.0.0.1", 0))
    udp.settimeout(3)
    authenticate_socks(control, credentials)
    # RFC 1928 permits an all-zero address/port when not yet known.
    if unknown_source:
        control.sendall(bytes([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]))
    else:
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


