"""Install only verified cores: sing-box (Hiddify), Aether, Psiphon, Tor.

All are pinned to an exact upstream release and verified against the
archive SHA-256 published with that release before anything is
extracted. Aether (CluvexStudio/Aether, AGPL-3.0) ships as a separate
bundled binary together with the official Psiphon tunnel core
(github.com/psiphon-labs/psiphon-tunnel-core, GPL-3.0) it drives as
its pluggable transport; the Tor helper (lyrebird) in the archive is
not used. License notices for both are installed alongside.
"""

import hashlib
import os
import platform
import shutil
import subprocess
import tarfile
import zipfile
import tempfile
import urllib.request
from pathlib import Path

VERSION = "v6.2.1"
ASSETS = {
    "Windows": (
        "windows-amd64",
        "ac8a029bc76f9b753e758e910ea4e7e485b98aa1cd6b63e253b359449d32636f",
        ["hiddify-core.dll", "libcronet.dll"],
    ),
    "Linux": (
        "linux-amd64",
        "e12d9ab7a8308ed461a1d9425c0f9f62c2887a70724a8a1bb4884e5dfec79035",
        ["hiddify-core.so"],
    ),
    "Darwin": (
        "macos",
        "33371b20a8fbb3c1307fd4c415c1521b976b5902bae476e548b885bb1c551255",
        ["hiddify-core.dylib"],
    ),
}


def obtain(asset, dest):
    """Download the pinned hiddify-core archive for one platform asset."""
    url = f"https://github.com/hiddify/hiddify-core/releases/download/{VERSION}/hiddify-lib-{asset}.tar.gz"
    with urllib.request.urlopen(url, timeout=180) as src, dest.open("wb") as out:
        shutil.copyfileobj(src, out)


def install(root, system):
    """Download, checksum-verify and install the sing-box (Hiddify) core."""
    asset, digest, names = ASSETS[system]
    root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as t:
        path = Path(t) / "core.tar.gz"
        if os.getenv("VELOCE_CORE_TAR"):
            path = Path(os.environ["VELOCE_CORE_TAR"])
        else:
            obtain(asset, path)
        with path.open("rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != digest:
                raise ValueError("Hiddify archive checksum mismatch")
        with tarfile.open(path, "r:gz") as archive:
            for name in names:
                (item,) = [
                    m for m in archive if m.isfile() and Path(m.name).name == name
                ]
                with archive.extractfile(item) as src, (root / name).open("wb") as dest:
                    shutil.copyfileobj(src, dest)
                print("Installed", name, VERSION)


AETHER_VERSION = "v2.5.0"
# system -> [(archive, sha256, member)] ; macOS merges both arches.
AETHER_ASSETS = {
    "Windows": [
        (
            "aether-windows-x86_64.zip",
            "5e1200abf0c4ad0ed26677d4af8622b08aa4adb8005abd9bd28ed1e03102ed0e",
            "aether.exe",
        )
    ],
    # The musl build on Linux: the glibc build needs GLIBC 2.38+ and
    # does not start on Ubuntu 22.04 / Debian 12, which Veloce targets.
    "Linux": [
        (
            "aether-linux-x86_64-musl.tar.gz",
            "83e4461c42ce063cfa89e0c3ba4bebfbd9509fae539ca9b234c32bc3a574d465",
            "aether",
        )
    ],
    "Darwin": [
        (
            "aether-macos-arm64.tar.gz",
            "5fc34b2d784584434363870ed80532a73c075f9cb8408613cf664ebf42816158",
            "aether",
        ),
        (
            "aether-macos-x86_64.tar.gz",
            "0658c11e825fa57c08476575c26ac6b8b612f9e122e863ff79dc4351796b69a4",
            "aether",
        ),
    ],
}
AETHER_NOTICES = [
    "LICENSES/aether-LICENSE.txt",
    "LICENSES/THIRD-PARTY-NOTICES.txt",
    "LICENSES/psiphon-tunnel-core-LICENSE.txt",
    "LICENSES/psiphon-tunnel-core-THIRD-PARTY-NOTICES.txt",
]


def obtain_aether(archive, dest):
    """Download one pinned Aether release archive."""
    url = (
        "https://github.com/CluvexStudio/Aether/releases/download/"
        f"{AETHER_VERSION}/{archive}"
    )
    with urllib.request.urlopen(url, timeout=300) as src, dest.open("wb") as out:
        shutil.copyfileobj(src, out)


def extract_member(archive_path, member):
    """Read one member out of a .zip or .tar.gz archive as bytes."""
    if archive_path.suffix == ".zip":
        with zipfile.ZipFile(archive_path) as archive:
            return archive.read(member)
    with tarfile.open(archive_path, "r:gz") as archive:
        (item,) = [m for m in archive if m.isfile() and m.name == member]
        return archive.extractfile(item).read()


def install_aether(root, system):
    """Verify and install Aether plus the Psiphon core it drives."""
    assets = AETHER_ASSETS[system]
    root.mkdir(parents=True, exist_ok=True)
    notices = root / "aether-licenses"
    notices.mkdir(exist_ok=True)
    binaries = []
    with tempfile.TemporaryDirectory() as t:
        for index, (archive, digest, member) in enumerate(assets):
            path = Path(t) / archive
            override = os.getenv("VELOCE_AETHER_ARCHIVE")
            if override and len(assets) == 1:
                path = Path(override)
            else:
                obtain_aether(archive, path)
            with path.open("rb") as f:
                if hashlib.file_digest(f, "sha256").hexdigest() != digest:
                    raise ValueError(f"Aether archive checksum mismatch: {archive}")
            binary = Path(t) / f"aether-{index}"
            binary.write_bytes(extract_member(path, member))
            binary.chmod(0o755)
            binaries.append(binary)
            if index == 0:
                for notice in AETHER_NOTICES:
                    (notices / Path(notice).name).write_bytes(
                        extract_member(path, notice)
                    )
        dest = root / ("aether.exe" if system == "Windows" else "aether")
        # The official Psiphon tunnel core Aether drives, installed
        # where Aether looks for it: pt/ beside the aether binary.
        psiphon_member = (
            "pt/psiphon-tunnel-core.exe"
            if system == "Windows"
            else "pt/psiphon-tunnel-core"
        )
        psiphons = []
        for index, (archive, digest, member) in enumerate(assets):
            if override and len(assets) == 1:
                path = Path(override)
            else:
                path = Path(t) / archive
            binary = Path(t) / f"psiphon-{index}"
            binary.write_bytes(extract_member(path, psiphon_member))
            binary.chmod(0o755)
            psiphons.append(binary)
        psiphon_dest = root / "pt" / Path(psiphon_member).name
        psiphon_dest.parent.mkdir(parents=True, exist_ok=True)
        if len(binaries) > 1:
            # Universal macOS binaries, ad-hoc signed like the app.
            for sources, target in [(binaries, dest), (psiphons, psiphon_dest)]:
                subprocess.run(
                    ["lipo", "-create", *map(str, sources), "-output", str(target)],
                    check=True,
                )
                target.chmod(0o755)
                subprocess.run(
                    ["codesign", "--force", "--sign", "-", str(target)],
                    check=True,
                )
        else:
            shutil.copyfile(binaries[0], dest)
            dest.chmod(0o755)
            shutil.copyfile(psiphons[0], psiphon_dest)
            psiphon_dest.chmod(0o755)
    print("Installed", dest.name, AETHER_VERSION)
    print("Installed", psiphon_dest.name, "(official Psiphon tunnel core)")


# Tor expert bundle (Tor Browser 16.0.4, Tor daemon 0.4.9.18),
# pinned to the Tor Project archive and verified against the
# published sha256sums-signed-build.txt digests.
TOR_VERSION = "16.0.4"
TOR_ASSETS = {
    "Windows": [
        (
            "tor-expert-bundle-windows-x86_64-16.0.4.tar.gz",
            "a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9",
            "tor",
        )
    ],
    "Linux": [
        (
            "tor-expert-bundle-linux-x86_64-16.0.4.tar.gz",
            "a5ac5838df392c793e98170ff86b4de01d85e9ac11a6471e5c8b6b60c83fc6c7",
            "tor",
        )
    ],
    # macOS ships both arches side by side (tor-arm64 / tor-x86_64);
    # the app picks the matching one at runtime. The daemon and its
    # libraries cannot be lipo-merged as one tree.
    "Darwin": [
        (
            "tor-expert-bundle-macos-aarch64-16.0.4.tar.gz",
            "cad68d130daeaa24a10a6dd3c42174f5c20cbc0a91e84a9e0a88422fafebf0c8",
            "tor-arm64",
        ),
        (
            "tor-expert-bundle-macos-x86_64-16.0.4.tar.gz",
            "ef8d2b4e251b4649816caccac4b1006c0b44aa1d61ee7f08f3e10bb7724a6fd0",
            "tor-x86_64",
        ),
    ],
}
# Members installed from each expert bundle, relative to tor/ in the
# archive; geoip data and license docs ride along. conjure-client is
# not installed (Veloce does not offer Conjure bridges).
TOR_MEMBERS = [
    "tor/tor",
    "tor/tor.exe",
    "tor/libcrypto.so.3",
    "tor/libssl.so.3",
    "tor/libevent-2.1.so.7",
    "tor/libevent-2.1.7.dylib",
    "tor/pluggable_transports/lyrebird",
    "tor/pluggable_transports/lyrebird.exe",
    "data/geoip",
    "data/geoip6",
]


def install_tor(root, system):
    """Verify and install the bundled Tor daemon and lyrebird helper."""
    assets = TOR_ASSETS[system]
    root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as t:
        for archive, digest, dirname in assets:
            path = Path(t) / archive
            override = os.getenv("VELOCE_TOR_ARCHIVE")
            if override and len(assets) == 1:
                path = Path(override)
            else:
                url = (
                    "https://archive.torproject.org/tor-package-archive/"
                    f"torbrowser/{TOR_VERSION}/{archive}"
                )
                with urllib.request.urlopen(url, timeout=300) as src, path.open(
                    "wb"
                ) as out:
                    shutil.copyfileobj(src, out)
            with path.open("rb") as f:
                if hashlib.file_digest(f, "sha256").hexdigest() != digest:
                    raise ValueError(f"Tor archive checksum mismatch: {archive}")
            dest = root / dirname
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(parents=True)
            with tarfile.open(path, "r:gz") as bundle:
                members = {m.name: m for m in bundle if m.isfile()}
                installed = []
                for name in TOR_MEMBERS:
                    member = members.get(name)
                    if member is None:
                        continue
                    relative = Path(name)
                    if relative.parts[0] in ("tor", "data"):
                        relative = Path(*relative.parts[1:])
                    target = dest / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with bundle.extractfile(member) as src, target.open("wb") as out:
                        shutil.copyfileobj(src, out)
                    installed.append(relative.as_posix())
                # License notices from docs/ ship beside the daemon.
                for name, member in sorted(members.items()):
                    if name.startswith("docs/") and name.endswith(".txt"):
                        target = dest / "docs" / Path(name).name
                        target.parent.mkdir(parents=True, exist_ok=True)
                        with bundle.extractfile(member) as src, target.open(
                            "wb"
                        ) as out:
                            shutil.copyfileobj(src, out)
            exe = dest / ("tor.exe" if system == "Windows" else "tor")
            if not exe.is_file():
                raise ValueError(f"Tor executable missing in {archive}: {installed}")
            for binary in [exe, dest / "pluggable_transports" / "lyrebird",
                           dest / "pluggable_transports" / "lyrebird.exe"]:
                if binary.is_file():
                    binary.chmod(0o755)
            if system == "Darwin":
                for binary in [exe, dest / "pluggable_transports" / "lyrebird"]:
                    if binary.is_file():
                        subprocess.run(
                            ["codesign", "--force", "--sign", "-", str(binary)],
                            check=True,
                        )
            print("Installed", dirname, "Tor", TOR_VERSION)


if __name__ == "__main__":
    resources = Path(__file__).resolve().parents[1] / "src-tauri/resources"
    install(resources, platform.system())
    install_aether(resources, platform.system())
    install_tor(resources, platform.system())


