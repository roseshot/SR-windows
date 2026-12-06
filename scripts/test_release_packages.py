"""Synthetic archive regression checks (no compiled binaries required)."""
import io
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest
import zipfile

from verify_release_packages import binary_header, verify_zip, verify_tar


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

    def test_zip_receipt_and_extra_path(self):
        expected = {"ssserver.exe": ("pe", 0x8664), "UPSTREAM.json": b"receipt"}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "package.zip"
            for receipt, extra in [(b"receipt", False), (b"altered", False), (b"receipt", True)]:
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr("ssserver.exe", pe())
                    archive.writestr("UPSTREAM.json", receipt)
                    if extra:
                        archive.writestr("../outside", b"unexpected")
                if receipt == b"receipt" and not extra:
                    verify_zip(path, expected)
                else:
                    with self.assertRaises(ValueError):
                        verify_zip(path, expected)

    def test_tar_executable_mode_and_link(self):
        expected = {"ssserver": ("elf", 62), "systemd/example.service": b"unit"}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "package.tar.gz"
            for mode, link in [(0o755, False), (0o644, False), (0o755, True)]:
                with tarfile.open(path, "w:gz") as archive:
                    binary = tarfile.TarInfo("./ssserver")
                    binary.mode = mode
                    if link:
                        binary.type = tarfile.SYMTYPE
                        binary.linkname = "/tmp/outside"
                        archive.addfile(binary)
                    else:
                        binary.size = len(elf())
                        archive.addfile(binary, io.BytesIO(elf()))
                    unit = tarfile.TarInfo("./systemd/example.service")
                    unit.size = 4
                    archive.addfile(unit, io.BytesIO(b"unit"))
                if mode == 0o755 and not link:
                    verify_tar(path, expected)
                else:
                    with self.assertRaises(ValueError):
                        verify_tar(path, expected)


if __name__ == "__main__":
    unittest.main()
