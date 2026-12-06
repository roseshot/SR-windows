"""Prepare an isolated benchmark using the current production DAT index verbatim."""
import hashlib
import pathlib
import re
import shutil
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORK = pathlib.Path(sys.argv[1])
REV = "f056ef9baa0cfd2709f941d1eeabb72a136ca9a3"
FILES = {
    "geoip-only-cn-private.dat": "8cc05efb91e81b1a66ed0bc133393fd3228ea4d6",
    "Country-only-cn-private.mmdb": "faff26b2b576ab1960ec3de57a7aa73e7e596d5b",
    "geoip.dat": "84f9ef97b4e7321d1eef3811c95fe6801870daf4",
    "Country-without-asn.mmdb": "dbc1d8dbda9ec614caf7210604879d683e7afbdc",
}

for name, expected in FILES.items():
    url = f"https://raw.githubusercontent.com/Loyalsoldier/geoip/{REV}/{name}"
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read()
    blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
    if blob != expected:
        raise RuntimeError(f"Unexpected Git blob for {name}: {blob}")
    (WORK / name).write_bytes(data)
    print(f"{name}: {len(data)} bytes; SHA256 {hashlib.sha256(data).hexdigest()}")

src = WORK / "src"
src.mkdir()
routing = (ROOT / "src/routing.rs").read_text()
constants = "\n".join(re.findall(r"^const MAX_(?:DATA|ENTRY):.*;$", routing, re.M))
assert constants.count("const ") == 2
parser = routing[routing.index("fn read_varint("):routing.index("fn domain_rule(")]
(src / "routing.rs").write_text("use std::io::{self, Read};\n" + constants + "\n" + parser)
geoip = (ROOT / "src/geoip.rs").read_text()
index = geoip[geoip.index("#[derive(Clone, PartialEq, Message)]"):geoip.index("pub fn validate_data(")]
(src / "dat_index.rs").write_text(index)
shutil.copyfile(ROOT / "scripts/geoip-comparison.rs", src / "main.rs")
(WORK / "Cargo.toml").write_text("""[package]
name = "geoip-comparison"
version = "0.1.0"
edition = "2024"

[dependencies]
prost = "0.14"
maxminddb = "=0.33.0"
memmap2 = "0.9"

[profile.release]
lto = "thin"
codegen-units = 1
""")
