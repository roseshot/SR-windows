"""Synthetic archive regression checks (no compiled binaries required)."""
import io
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest

from verify_release_packages import CLIENT_ARCHIVES, binary_header, verify, verify_tar


def pe(machine=0x8664):
    data = bytearray(90)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 64)
    data[64:68] = b"PE\0\0"
    struct.pack_into("<H", data, 68, machine)
    struct.pack_into("<H", data, 88, 0x20b)
    return bytes(data)


def elf(machine=62):
    data = bytearray(64)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HH", data, 16, 3, machine)
    return bytes(data)


def macho(machine=0x0100000c):
    data = bytearray(64)
    data[:4] = b"\xcf\xfa\xed\xfe"
    struct.pack_into("<I", data, 4, machine)
    struct.pack_into("<I", data, 12, 2)
    return bytes(data)


class PackageChecks(unittest.TestCase):
    def test_architectures(self):
        binary_header(io.BytesIO(pe()), "pe", 0x8664, "x64")
        binary_header(io.BytesIO(elf(183)), "elf", 183, "arm64")
        binary_header(io.BytesIO(macho()), "macho", 0x0100000c, "macos-arm64")
        with self.assertRaises(ValueError):
            binary_header(io.BytesIO(macho(0x01000007)), "macho", 0x0100000c, "wrong")
        with self.assertRaises(ValueError):
            binary_header(io.BytesIO(pe(0x14c)), "pe", 0x8664, "wrong")
        with self.assertRaises(ValueError):
            binary_header(io.BytesIO(elf()), "elf", 183, "wrong")

    def test_client_only_asset_set_and_dependency_license(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dist = root / "dist"
            dist.mkdir()
            license_path = root / "LICENSE"
            dependency_license = root / "dependency-license"
            license_path.write_bytes(b"client license")
            dependency_license.write_bytes(b"dependency license")
            config = b"[client]\n"
            (root / "config.example.toml").write_bytes(config)
            receipt = b'{"commit": "fixture"}\n'
            (dist / "silvroute.exe").write_bytes(pe())
            (dist / "LICENSE-Silvroute.txt").write_bytes(license_path.read_bytes())
            (dist / "LICENSE-shadowsocks-rust.txt").write_bytes(dependency_license.read_bytes())
            (dist / "UPSTREAM.json").write_bytes(receipt)
            for platform, kind, machine in CLIENT_ARCHIVES:
                binary = elf(machine) if kind == "elf" else macho(machine)
                members = {
                    "silvroute": binary,
                    "LICENSE.txt": license_path.read_bytes(),
                    "LICENSE-shadowsocks-rust.txt": dependency_license.read_bytes(),
                    "config.example.toml": config,
                    "UPSTREAM.json": receipt,
                }
                with tarfile.open(dist / f"silvroute-{platform}.tar.gz", "w:gz") as archive:
                    for name, data in members.items():
                        info = tarfile.TarInfo(name)
                        info.size = len(data)
                        info.mode = 0o755 if name == "silvroute" else 0o644
                        archive.addfile(info, io.BytesIO(data))
            verify(dist, dependency_license, license_path)
            extra = dist / "ssserver.exe"
            extra.write_bytes(pe())
            with self.assertRaises(ValueError):
                verify(dist, dependency_license, license_path)
            extra.unlink()
            (dist / "LICENSE-shadowsocks-rust.txt").write_bytes(b"altered")
            with self.assertRaises(ValueError):
                verify(dist, dependency_license, license_path)

    def test_tar_executable_mode_and_link(self):
        expected = {"silvroute": ("elf", 62), "UPSTREAM.json": b"receipt"}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "package.tar.gz"
            for mode, link in [(0o755, False), (0o644, False), (0o755, True)]:
                with tarfile.open(path, "w:gz") as archive:
                    binary = tarfile.TarInfo("./silvroute")
                    binary.mode = mode
                    if link:
                        binary.type = tarfile.SYMTYPE
                        binary.linkname = "/tmp/outside"
                        archive.addfile(binary)
                    else:
                        binary.size = len(elf())
                        archive.addfile(binary, io.BytesIO(elf()))
                    unit = tarfile.TarInfo("./UPSTREAM.json")
                    unit.size = 7
                    archive.addfile(unit, io.BytesIO(b"receipt"))
                if mode == 0o755 and not link:
                    verify_tar(path, expected)
                else:
                    with self.assertRaises(ValueError):
                        verify_tar(path, expected)


if __name__ == "__main__":
    unittest.main()
