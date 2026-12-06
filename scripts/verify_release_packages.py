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
            require(not member.is_dir() and stat.S_IFMT(mode) in (0, stat.S_IFREG)
                    and not (member.external_attr & 0x10),
                    f"Non-regular ZIP member: {name}")
            require(name == member.filename and name in expected and name not in seen,
                    f"Unexpected or duplicate ZIP member: {name}")
            seen.add(name)
            with archive.open(member) as stream:
                label = f"{path.name}:{name}"
                if name in ("LICENSE.txt", "config.example.toml"):
                    # Windows Git checkouts may convert LF to CRLF.
                    require(0 < member.file_size <= MAX_METADATA,
                            f"Invalid metadata size: {label}")
                    data = stream.read(MAX_METADATA + 1)
                    require(data.replace(b"\r\n", b"\n") == expected[name].replace(b"\r\n", b"\n"),
                            f"Metadata content mismatch: {label}")
                else:
                    verify_member(stream, member.file_size, expected[name], label)
                # Consume the bounded binary remainder to verify ZIP CRC.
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
                require(name == "." and name not in dirs,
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


CLIENT_ARCHIVES = (
    ("linux-x64", "elf", 62),
    ("linux-arm64", "elf", 183),
    ("macos-arm64", "macho", 0x0100000c),
)
CLIENT_ASSETS = {
    "silvroute-windows-x64.zip",
    *(f"silvroute-{platform}.tar.gz" for platform, _, _ in CLIENT_ARCHIVES),
}


def verify(dist, dependency_license, client_license):
    require({path.name for path in dist.iterdir()} == CLIENT_ASSETS,
            "Unexpected or missing client release assets")
    license_bytes = dependency_license.read_bytes()
    require(0 < len(license_bytes) <= MAX_METADATA,
            "Invalid reference metadata")
    client_common = {
        "LICENSE.txt": client_license.read_bytes(),
        "LICENSE-shadowsocks-rust.txt": license_bytes,
        "config.example.toml": (client_license.parent / "config.example.toml").read_bytes(),
    }
    verify_zip(dist / "silvroute-windows-x64.zip", {
        **client_common, "silvroute.exe": ("pe", 0x8664),
    })
    for platform, kind, machine in CLIENT_ARCHIVES:
        verify_tar(dist / f"silvroute-{platform}.tar.gz", {
            **client_common, "silvroute": (kind, machine),
        })
    print("Verified client-only release assets, PE/ELF/Mach-O architectures, archive members and licenses.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", type=Path, required=True)
    parser.add_argument("--dependency-license", type=Path, required=True)
    parser.add_argument("--client-license", type=Path, required=True)
    args = parser.parse_args()
    verify(args.dist, args.dependency_license, args.client_license)
