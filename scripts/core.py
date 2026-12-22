"""Install only verified cores: Hiddify (shared library) and Aether.

Both are pinned to an exact upstream release and verified against the
archive SHA-256 published with that release before anything is
extracted. Aether (CluvexStudio/Aether, AGPL-3.0) ships as a separate
bundled binary; only the `aether` executable and its license notices
are installed — the Tor/Psiphon helpers in the archive are not used.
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

VERSION = "v6.1.1"
ASSETS = {
    "Windows": (
        "windows-amd64",
        "1c38da36c25a401c0b17871ddaa7ada6c31f93b9b084a5e85c51642fedb4517a",
        ["hiddify-core.dll", "libcronet.dll"],
    ),
    "Linux": (
        "linux-amd64",
        "4855acbe72cdcb86b95827a718b8c77235b85f244c92488dae78c4e425f5cfe7",
        ["hiddify-core.so"],
    ),
    "Darwin": (
        "macos",
        "f3f366de701a7c1954876dd08f1c15e9ddc0209b97a0bcb83aa79d3ba09ebe17",
        ["hiddify-core.dylib"],
    ),
}


def obtain(asset, dest):
    url = f"https://github.com/hiddify/hiddify-core/releases/download/{VERSION}/hiddify-lib-{asset}.tar.gz"
    with urllib.request.urlopen(url, timeout=180) as src, dest.open("wb") as out:
        shutil.copyfileobj(src, out)


def install(root, system):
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
AETHER_NOTICES = ["LICENSES/aether-LICENSE.txt", "LICENSES/THIRD-PARTY-NOTICES.txt"]


def obtain_aether(archive, dest):
    url = (
        "https://github.com/CluvexStudio/Aether/releases/download/"
        f"{AETHER_VERSION}/{archive}"
    )
    with urllib.request.urlopen(url, timeout=300) as src, dest.open("wb") as out:
        shutil.copyfileobj(src, out)


def extract_member(archive_path, member):
    if archive_path.suffix == ".zip":
        with zipfile.ZipFile(archive_path) as archive:
            return archive.read(member)
    with tarfile.open(archive_path, "r:gz") as archive:
        (item,) = [m for m in archive if m.isfile() and m.name == member]
        return archive.extractfile(item).read()


def install_aether(root, system):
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
        if len(binaries) > 1:
            # Universal macOS binary, ad-hoc signed like the app itself.
            subprocess.run(
                ["lipo", "-create", *map(str, binaries), "-output", str(dest)],
                check=True,
            )
            dest.chmod(0o755)
            subprocess.run(
                ["codesign", "--force", "--sign", "-", str(dest)], check=True
            )
        else:
            shutil.copyfile(binaries[0], dest)
            dest.chmod(0o755)
    print("Installed", dest.name, AETHER_VERSION)


if __name__ == "__main__":
    resources = Path(__file__).resolve().parents[1] / "src-tauri/resources"
    install(resources, platform.system())
    install_aether(resources, platform.system())


