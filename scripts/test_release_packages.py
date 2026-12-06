"""Synthetic archive regression checks (no compiled binaries required)."""
import io
from pathlib import Path
import stat
import struct
import tarfile
import tempfile
import unittest
import warnings
import zipfile

from verify_release_packages import CLIENT_ARCHIVES, binary_header, verify, verify_tar, verify_zip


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
            windows = dist / "silvroute-windows-x64.zip"
            windows_members = {
                "silvroute.exe": pe(),
                "LICENSE.txt": license_path.read_bytes(),
                "LICENSE-shadowsocks-rust.txt": dependency_license.read_bytes(),
                "config.example.toml": config.replace(b"\n", b"\r\n"),
            }
            with zipfile.ZipFile(windows, "w") as archive:
                for name, data in windows_members.items():
                    archive.writestr(name, data)
            for platform, kind, machine in CLIENT_ARCHIVES:
                binary = elf(machine) if kind == "elf" else macho(machine)
                members = {
                    "silvroute": binary,
                    "LICENSE.txt": license_path.read_bytes(),
                    "LICENSE-shadowsocks-rust.txt": dependency_license.read_bytes(),
                    "config.example.toml": config,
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
            with zipfile.ZipFile(windows, "w") as archive:
                for name, data in windows_members.items():
                    archive.writestr(name, b"altered" if name == "LICENSE-shadowsocks-rust.txt" else data)
            with self.assertRaises(ValueError):
                verify(dist, dependency_license, license_path)

    def test_zip_rejects_invalid_members(self):
        expected = {"silvroute.exe": ("pe", 0x8664), "LICENSE.txt": b"license\n"}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "client.zip"
            for case in ("valid", "wrong_arch", "missing", "duplicate", "traversal", "symlink", "directory"):
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr("silvroute.exe", pe(0x14c) if case == "wrong_arch" else pe())
                    if case != "missing":
                        archive.writestr("LICENSE.txt", b"license\r\n")
                    if case == "duplicate":
                        with warnings.catch_warnings():
                            warnings.simplefilter("ignore", UserWarning)
                            archive.writestr("LICENSE.txt", b"license\n")
                    elif case == "traversal":
                        archive.writestr("../outside", b"unexpected")
                    elif case == "symlink":
                        info = zipfile.ZipInfo("link")
                        info.create_system = 3
                        info.external_attr = (stat.S_IFLNK | 0o777) << 16
                        archive.writestr(info, b"silvroute.exe")
                    elif case == "directory":
                        archive.writestr("extra/", b"")
                if case == "valid":
                    verify_zip(path, expected)
                else:
                    with self.assertRaises(ValueError, msg=case):
                        verify_zip(path, expected)

    def test_tar_executable_mode_and_link(self):
        expected = {"silvroute": ("elf", 62), "LICENSE.txt": b"license"}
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
                    unit = tarfile.TarInfo("./LICENSE.txt")
                    unit.size = 7
                    archive.addfile(unit, io.BytesIO(b"license"))
                if mode == 0o755 and not link:
                    verify_tar(path, expected)
                else:
                    with self.assertRaises(ValueError):
                        verify_tar(path, expected)


if __name__ == "__main__":
    unittest.main()
