#!/usr/bin/env python3
"""Check staged release payloads without extracting untrusted archive paths."""
import argparse
from pathlib import Path, PurePosixPath
import stat
import struct
import tarfile
import zipfile

MAX_HEADER = 1024 * 1024
MAX_BINARY = 128 * 1024 * 1024
MAX_METADATA = 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def binary_header(stream, kind, machine, label):
    header = stream.read(64)
    if kind == "pe":
        require(len(header) == 64 and header[:2] == b"MZ", f"Invalid PE: {label}")
        offset = struct.unpack_from("<I", header, 60)[0]
        require(64 <= offset <= MAX_HEADER, f"Invalid PE offset: {label}")
        skip = stream.read(offset - 64)
        require(len(skip) == offset - 64, f"Truncated PE: {label}")
        signature = stream.read(26)
        require(len(signature) == 26 and signature[:4] == b"PE\0\0"
                and struct.unpack_from("<H", signature, 4)[0] == machine
                and struct.unpack_from("<H", signature, 24)[0] == 0x20b,
                f"Expected PE32+ machine {machine:#x}: {label}")
    elif kind == "macho":
        require(len(header) == 64 and header[:4] == b"\xcf\xfa\xed\xfe"
                and struct.unpack_from("<I", header, 4)[0] == machine
                and struct.unpack_from("<I", header, 12)[0] == 2,
                f"Expected little-endian executable Mach-O64 machine {machine:#x}: {label}")
    elif kind == "elf":
        require(len(header) == 64 and header[:6] == b"\x7fELF\x02\x01"
                and header[6] == 1 and struct.unpack_from("<H", header, 18)[0] == machine
                and struct.unpack_from("<H", header, 16)[0] in (2, 3),
                f"Expected little-endian executable ELF64 machine {machine}: {label}")
    else:
        raise ValueError(f"Unknown executable format: {kind}")


def safe_name(name):
    # tar -C ... . produces ./ prefixes. Reject all other ambiguous paths,
    # including Windows separators, absolute paths, dot-dot and duplicates.
    if name.startswith("./"):
        name = name[2:]
    require("\\" not in name and ":" not in name, f"Unsafe archive name: {name!r}")
    path = PurePosixPath(name)
    require(not path.is_absolute() and ".." not in path.parts
            and name == path.as_posix() and name != ".",
            f"Unsafe archive name: {name!r}")
    return name


def verify_member(stream, size, expected, label):
    if isinstance(expected, tuple):
        require(64 <= size <= MAX_BINARY, f"Invalid binary size: {label}")
        binary_header(stream, *expected, label)
    else:
        require(size == len(expected) and size <= MAX_METADATA, f"Metadata size mismatch: {label}")
        require(stream.read(size + 1) == expected, f"Metadata content mismatch: {label}")


def verify_zip(path, expected):
    seen = set()
    with zipfile.ZipFile(path) as archive:
        for member in archive.infolist():
            name = safe_name(member.filename)
            mode = member.external_attr >> 16
            require(not member.is_dir() and not stat.S_ISLNK(mode)
                    and stat.S_IFMT(mode) in (0, stat.S_IFREG),
                    f"Non-regular ZIP member: {name}")
            require(name in expected and name not in seen, f"Unexpected/duplicate ZIP member: {name}")
            seen.add(name)
            with archive.open(member) as stream:
                verify_member(stream, member.file_size, expected[name], f"{path.name}:{name}")
                # Reading the rest validates the ZIP CRC, without allocating
                # the full binary in memory.
                while stream.read(64 * 1024):
                    pass
    require(seen == set(expected), f"Missing ZIP members: {set(expected) - seen}")


def verify_tar(path, expected):
    seen = set()
    dirs = set()
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            if member.isdir():
                name = member.name.rstrip("/")
                if name in (".", "./"):
                    name = "."
                else:
                    name = safe_name(name)
                require(name in (".", "systemd") and name not in dirs,
                        f"Unexpected/duplicate TAR directory: {name}")
                dirs.add(name)
                continue
            name = safe_name(member.name)
            require(member.isfile() and name in expected and name not in seen,
                    f"Unexpected, non-regular or duplicate TAR member: {name}")
            seen.add(name)
            if isinstance(expected[name], tuple):
                require(member.mode & 0o111, f"Missing executable permission: {name}")
            with archive.extractfile(member) as stream:
                verify_member(stream, member.size, expected[name], f"{path.name}:{name}")
    require(seen == set(expected), f"Missing TAR members: {set(expected) - seen}")


def verify(dist, core, client_license):
    receipt = (dist / "UPSTREAM.json").read_bytes()
    license_bytes = (core / "LICENSE").read_bytes()
    require(0 < len(receipt) <= MAX_METADATA and 0 < len(license_bytes) <= MAX_METADATA,
            "Invalid reference metadata")
    # The client license is checked out separately on Windows. Permit only
    # newline conversion, not textual changes.
    actual = (dist / "LICENSE-Silvroute.txt").read_bytes()
    require(actual.replace(b"\r\n", b"\n") == client_license.read_bytes().replace(b"\r\n", b"\n"),
            "Client license differs from source")
    executable = dist / "silvroute.exe"
    require(64 <= executable.stat().st_size <= MAX_BINARY, "Invalid client executable size")
    with executable.open("rb") as stream:
        binary_header(stream, "pe", 0x8664, executable.name)
    common = {"LICENSE.txt": license_bytes, "UPSTREAM.json": receipt}
    verify_zip(dist / "shadowsocks-rust-official-windows-x64.zip", {
        **common, **{f"{name}.exe": ("pe", 0x8664) for name in ("ssserver", "ssservice", "sswinservice")},
    })
    templates = {f"systemd/{path.name}": path.read_bytes()
                 for path in (core / "debian").glob("shadowsocks-rust*.service")}
    require(bool(templates), "Missing upstream systemd templates")
    for arch, machine in (("x64", 62), ("arm64", 183)):
        verify_tar(dist / f"shadowsocks-rust-official-linux-{arch}.tar.gz", {
            **common, **templates, "ssserver": ("elf", machine), "ssservice": ("elf", machine),
        })
    client_common = {
        "LICENSE.txt": client_license.read_bytes(),
        "LICENSE-shadowsocks-rust.txt": license_bytes,
        "config.example.toml": (client_license.parent / "config.example.toml").read_bytes(),
        "UPSTREAM.json": receipt,
    }
    for platform, kind, machine in (
        ("linux-x64", "elf", 62),
        ("linux-arm64", "elf", 183),
        ("macos-arm64", "macho", 0x0100000c),
    ):
        verify_tar(dist / f"silvroute-{platform}.tar.gz", {
            **client_common, "silvroute": (kind, machine),
        })
    print("Verified release PE/ELF/Mach-O architectures, exact archive members, embedded receipts, licenses and systemd templates.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", type=Path, required=True)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--client-license", type=Path, required=True)
    args = parser.parse_args()
    verify(args.dist, args.core, args.client_license)
