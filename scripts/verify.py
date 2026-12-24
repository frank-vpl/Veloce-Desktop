"""Validate release layouts and architecture, including the bundled core.

Checks every expected release asset exists, has the right magic bytes
and architecture (PE machine type, ELF, universal Mach-O), and that
archives contain the bundled cores and licenses where they belong.
"""

import hashlib
import struct
import sys
import tarfile
import zipfile
from pathlib import Path

root = Path(sys.argv[1])
expected = {
    "Veloce-windows-setup.exe": b"MZ",
    "Veloce-windows-portable.zip": b"PK",
    "Veloce-linux-x86_64.deb": b"!<arch>\n",
    "Veloce-linux-x86_64.rpm": b"\xed\xab\xee\xdb",
    "Veloce-linux-x86_64.AppImage": b"\x7fELF",
    "Veloce-linux.tar.gz": b"\x1f\x8b",
    "Veloce-macos-universal.dmg": b"",
    "Veloce-macos-universal.zip": b"PK",
}
local = "--without-mac" in sys.argv


def verify(value, label):
    """Raise with the given label unless the check holds."""
    if not value:
        raise ValueError(label)


def pe(stream, gui=False):
    """Check a Windows PE image is x64, and GUI-subsystem if asked.

    The subsystem field sits 68 bytes into the optional header:
    2 is Windows GUI (no console window), 3 is Windows console.
    Veloce.exe and the veloce-tor launcher must be GUI; a console
    launcher is exactly the black Tor window users saw in 0.3.11.
    """
    verify(stream.read(2) == b"MZ", "Invalid Windows image")
    stream.seek(60)
    pos = struct.unpack("<I", stream.read(4))[0]
    stream.seek(pos)
    verify(stream.read(6) == b"PE\x00\x00\x64\x86", "Not x64")
    if gui:
        stream.seek(pos + 4 + 20 + 68)
        subsystem = struct.unpack("<H", stream.read(2))[0]
        verify(subsystem == 2, "Not GUI-subsystem (console window)")


def universal(buf):
    """Return the architectures inside a universal Mach-O binary."""
    magic, count = struct.unpack_from(">II", buf)
    verify(magic in (0xCAFEBABE, 0xCAFEBABF) and count == 2, "Not a universal image")
    stride = 20 if magic == 0xCAFEBABE else 32
    verify(
        {struct.unpack_from(">I", buf, 8 + i * stride)[0] for i in range(2)}
        == {0x1000007, 0x100000C},
        "Missing macOS architecture",
    )


for name, magic in expected.items():
    if "macos" in name and local:
        continue
    path = root / name
    verify(path.stat().st_size > 30_000_000, name)
    with path.open("rb") as f:
        verify(f.read(len(magic)) == magic, name)
        if name.endswith(".dmg"):
            f.seek(-512, 2)
            verify(f.read(4) == b"koly", name)
        if name.endswith(".AppImage"):
            f.seek(8)
            verify(f.read(3) == b"AI\x02", name)
    print("OK", name)
with zipfile.ZipFile(root / "Veloce-windows-portable.zip") as archive:
    verify(archive.testzip() is None, "damaged portable ZIP")
    verify("portable.flag" in archive.namelist(), "no portable marker")
    for name in [
        "Veloce.exe",
        "resources/hiddify-core.dll",
        "resources/libcronet.dll",
        "resources/aether.exe",
        "resources/pt/psiphon-tunnel-core.exe",
        "resources/tor/tor.exe",
        "resources/tor/veloce-tor.exe",
        "resources/tor/pluggable_transports/lyrebird.exe",
    ]:
        with archive.open(name) as f:
            pe(f, gui=name in ("Veloce.exe", "resources/tor/veloce-tor.exe"))
    verify(
        hashlib.sha256(archive.read("resources/hiddify-core.dll")).hexdigest()
        == "4c9e836089dab46c086d99cf05f464891029335cc4214f178db3c0d334ba7e6d",
        "Windows core",
    )
    verify(
        archive.getinfo("resources/aether.exe").file_size > 10_000_000,
        "Windows Aether core size",
    )
    verify(
        "resources/aether-licenses/aether-LICENSE.txt" in archive.namelist(),
        "Aether license notices",
    )
    verify(
        "resources/aether-licenses/psiphon-tunnel-core-LICENSE.txt"
        in archive.namelist(),
        "Psiphon license notices",
    )
with tarfile.open(root / "Veloce-linux.tar.gz") as archive:
    for name in [
        "Veloce/AppRun",
        "Veloce/usr/bin/veloce",
        "Veloce/usr/lib/veloce/resources/aether",
        "Veloce/usr/lib/veloce/resources/pt/psiphon-tunnel-core",
        "Veloce/usr/lib/veloce/resources/tor/tor",
        "Veloce/usr/lib/veloce/resources/tor/pluggable_transports/lyrebird",
    ]:
        verify(archive.getmember(name).mode & 0o111, name)
    f = archive.extractfile("Veloce/usr/lib/veloce/resources/hiddify-core.so")
    verify(
        hashlib.file_digest(f, "sha256").hexdigest()
        == "bc655f76f19d9989210d826ffe1b93db4a674be0d47a31259845d12f1e547b1f",
        "Linux core",
    )
    aether = archive.extractfile("Veloce/usr/lib/veloce/resources/aether")
    verify(aether.read(4) == b"\x7fELF", "Linux Aether core")
if not local:
    with zipfile.ZipFile(root / "Veloce-macos-universal.zip") as archive:
        verify(
            "Veloce.portable" in archive.namelist() and archive.testzip() is None,
            "macOS portable layout",
        )
        binary = next(
            n
            for n in archive.namelist()
            if n.startswith("Veloce.app/Contents/MacOS/")
            and n.lower().endswith("/veloce")
        )
        for n in [
            binary,
            "Veloce.app/Contents/Resources/resources/hiddify-core.dylib",
            "Veloce.app/Contents/Resources/resources/aether",
            "Veloce.app/Contents/Resources/resources/pt/psiphon-tunnel-core",
        ]:
            with archive.open(n) as f:
                universal(f.read(96))
print("Passed all package checks")
