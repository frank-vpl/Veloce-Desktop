"""Install only verified shared libraries from Veloce Android's pinned core."""

import hashlib
import os
import platform
import shutil
import tarfile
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


if __name__ == "__main__":
    install(
        Path(__file__).resolve().parents[1] / "src-tauri/resources", platform.system()
    )
