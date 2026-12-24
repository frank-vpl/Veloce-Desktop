"""Stamp the release version into project metadata.

Validates the semantic version argument, exports it to GITHUB_OUTPUT
when running in CI, and rewrites it into package.json, the lockfile,
tauri.conf.json, Cargo.toml and Cargo.lock so every surface agrees.
"""

import json
import os
import re
import sys
from pathlib import Path

v = sys.argv[1].removeprefix("v")
if (
    not re.fullmatch(r"(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}", v)
    or max(map(int, v.split("."))) > 65535
):
    raise SystemExit("Expected a semantic version such as 0.3.2 or v0.3.2")
if os.environ.get("GITHUB_OUTPUT"):
    with open(os.environ["GITHUB_OUTPUT"], "a") as f:
        print("version=" + v, file=f)
if "--check" in sys.argv:
    sys.exit(0)
for name in ["package.json", "package-lock.json", "src-tauri/tauri.conf.json"]:
    path = Path(name)
    data = json.loads(path.read_text())
    data["version"] = v
    if name == "package-lock.json":
        data["packages"][""]["version"] = v
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
for name, package in [("src-tauri/Cargo.toml", "veloce"), ("src-tauri/Cargo.lock", "veloce"), ("src-tauri/tor-launcher/Cargo.toml", "veloce-tor"), ("src-tauri/tor-launcher/Cargo.lock", "veloce-tor")]:
    path = Path(name)
    text, count = re.subn(
        rf'(name = "{package}"\nversion = ")[^"]+(")',
        lambda m: m[1] + v + m[2],
        path.read_text(),
        count=1,
    )
    if count != 1:
        raise ValueError("Package name not found")
    path.write_text(text)
