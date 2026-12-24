#!/usr/bin/env python3
"""Generate Hiddify-style GitHub release notes for Veloce Desktop.

Usage: release_notes.py <version> <owner/repo>
Prints Markdown: Highlights (from CHANGELOG.md section for the version)
plus a Downloads table with badge links and per-asset download counters.
"""

import re
import sys
from pathlib import Path

# (OS label, [(badge label, badge color, logo, asset filename), ...])
GROUPS = [
    (
        "Windows x64",
        [
            ("Setup-x64", "2d7d9a", "windows", "Veloce-windows-setup.exe"),
            ("Portable-x64", "67b7d1", "windows", "Veloce-windows-portable.zip"),
        ],
    ),
    (
        "Linux x86_64",
        [
            ("AppImage-x86_64", "f84e29", "linux", "Veloce-linux-x86_64.AppImage"),
            ("DEB-x86_64", "a80030", "debian", "Veloce-linux-x86_64.deb"),
            ("RPM-x86_64", "294172", "fedora", "Veloce-linux-x86_64.rpm"),
            ("tar.gz-x86_64", "333333", "linux", "Veloce-linux.tar.gz"),
        ],
    ),
    (
        "macOS (Universal)",
        [
            ("DMG-Universal", "ea005e", "apple", "Veloce-macos-universal.dmg"),
            ("ZIP-Universal", "bc544b", "apple", "Veloce-macos-universal.zip"),
        ],
    ),
]

FOOTER = """\
> [!NOTE]
> Windows builds are unsigned. macOS builds are ad-hoc signed, without
> notarization. Verify downloads against `SHA256SUMS.txt`.

Full changelog: https://github.com/{repo}/blob/main/CHANGELOG.md
"""


def highlights(version):
    """Extract this version's Highlights section from CHANGELOG.md."""
    candidates = [Path("CHANGELOG.md"), Path(__file__).resolve().parent.parent / "CHANGELOG.md"]
    text = next(c for c in candidates if c.exists()).read_text(encoding="utf-8")
    match = re.search(
        rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|\Z)",
        text,
        re.M | re.S,
    )
    if not match:
        return f"Veloce Desktop {version}."
    body = match.group(1).strip()
    body = re.sub(r"^---\s*$", "", body, flags=re.M).strip()
    return body or f"Veloce Desktop {version}."


def row(repo, version, label, color, logo, asset):
    """Render one Downloads-table row with its badge and counter."""
    url = f"https://github.com/{repo}/releases/download/v{version}/{asset}"
    badge = f"https://img.shields.io/badge/{label}-{color}?logo={logo}"
    count = (
        f"https://img.shields.io/github/downloads/{repo}/v{version}/{asset}"
        "?displayAssetName=false&label=%20&color=green"
    )
    return (
        f'  <td><a href="{url}"><img src="{badge}" alt="{label}"></a></td>\n'
        f'  <td><a href="{url}"><img src="{count}" alt="downloads"></a></td>'
    )


def main():
    """Print the release notes Markdown for the given version and repo."""
    version, repo = sys.argv[1].lstrip("v"), sys.argv[2]
    # No source ZIP row: GitHub already provides source archives for
    # every release tag.
    groups = GROUPS + [
        (
            "Checksums",
            [
                ("SHA256-Sums", "00b894", "github", "SHA256SUMS.txt"),
            ],
        )
    ]
    lines = [
        "# Highlights",
        highlights(version),
        "",
        "## Downloads",
        "",
        "**Download based on your OS:**",
        "",
        "**بر اساس سیستم عامل خود دانلود کنید:**",
        "",
        "<table>",
        "<thead><tr><th>OS</th><th>Download</th><th>Downloads</th></tr></thead>",
        "<tbody>",
    ]
    for os_label, assets in groups:
        for index, (label, color, logo, asset) in enumerate(assets):
            lines.append("<tr>")
            if index == 0:
                lines.append(f'  <td rowspan="{len(assets)}">{os_label}</td>')
            lines.append(row(repo, version, label, color, logo, asset))
            lines.append("</tr>")
    lines += ["</tbody>", "</table>", "", FOOTER.format(repo=repo)]
    print("\n".join(lines))


if __name__ == "__main__":
    main()
