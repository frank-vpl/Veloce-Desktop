# Installation

Detailed install, update and uninstall guide for Veloce Desktop on Windows, Linux and
macOS. Download packages from
[GitHub Releases](https://github.com/frank-vpl/Veloce-Desktop/releases/latest) and verify
your download against `SHA256SUMS.txt` from the same release before installing:

```sh
# Linux / macOS
sha256sum -c SHA256SUMS.txt        # or: shasum -a 256 -c SHA256SUMS.txt
```

```powershell
# Windows (PowerShell)
Get-FileHash .\Veloce-windows-setup.exe -Algorithm SHA256
```

Compare the printed hash with the matching line in `SHA256SUMS.txt`. Every package already
bundles the Hiddify (x-ray, sing-box), Aether, Psiphon and Tor cores — nothing else needs
to be installed separately, except the platform requirements noted below.

| Platform | Packages |
| --- | --- |
| Windows x64 | `Veloce-windows-setup.exe`, `Veloce-windows-portable.zip` |
| Linux x86_64 | `Veloce-linux-x86_64.AppImage`, `Veloce-linux-x86_64.deb`, `Veloce-linux-x86_64.rpm`, `Veloce-linux.tar.gz` |
| macOS Intel + Apple Silicon (universal) | `Veloce-macos-universal.dmg`, `Veloce-macos-universal.zip` |

## Windows

Requirement: Windows 10/11 x64 with the
[WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/) (already
included with current Windows 11 and most updated Windows 10 systems). Builds are
unsigned, so SmartScreen may warn on first run: choose **More info → Run anyway** only if
the SHA-256 hash matches `SHA256SUMS.txt`.

### Setup (`Veloce-windows-setup.exe`) — recommended

1. Run `Veloce-windows-setup.exe`. It installs per user into
   `%LOCALAPPDATA%\Programs\Veloce` and needs no administrator rights.
2. On the **Choose Components** page, **Create desktop shortcut** is checked by default.
   Leave it checked to get a `Veloce` shortcut on your desktop, or clear the checkbox to
   install without one. A Start Menu shortcut is always created either way.
3. Optionally change the install folder on the next page, then finish the wizard. The last
   page can launch Veloce right away.

Updating: run the newer setup over the existing install; your profiles and settings are
kept. The desktop shortcut choice is asked again on each install.

Uninstall: **Settings → Apps → Veloce → Uninstall** (or `Uninstall.exe` in the install
folder). The uninstaller removes the program files, the bundled cores under
`resources\` (including `resources\tor`), and both the Start Menu and desktop shortcuts.
Your profiles/settings in the app data folder are not deleted by the uninstaller.

### Portable (`Veloce-windows-portable.zip`)

1. Extract the ZIP anywhere you can write to, for example `C:\Tools\Veloce`.
2. Run `Veloce.exe` from the extracted folder. Keep `Veloce.exe`, `WebView2Loader.dll`
   (when present), `resources\` and `licenses\` together — do not move the executable out
   on its own.
3. The bundled `portable.flag` file makes Veloce keep its data in a `Veloce-Data` folder
   beside the executable instead of the app data folder.

Updating: extract the new ZIP over the old folder (keep your `Veloce-Data` folder).
Uninstall: delete the extracted folder, including `Veloce-Data` if you no longer need
your profiles.

## Linux (x86_64)

Requirements: WebKitGTK 4.1 and GTK 3 (the packages declare their dependencies), plus
`pkexec` (polkit) for TUN/VPN mode, plus `nftables` (or `iptables`) for the WebRTC
firewall guard in TUN mode. The workflow targets Ubuntu 22.04 and compatible
distributions.

### AppImage (`Veloce-linux-x86_64.AppImage`)

No installation needed — one self-contained file:

```sh
chmod +x Veloce-linux-x86_64.AppImage
./Veloce-linux-x86_64.AppImage
```

AppImages need FUSE to mount themselves. Most desktop distributions ship it; on
Ubuntu 22.04+ install it with `sudo apt install libfuse2` if you see a FUSE error. Without
FUSE you can still run it extracted:

```sh
./Veloce-linux-x86_64.AppImage --appimage-extract-and-run
```

Portable data: create an empty file named `Veloce-linux-x86_64.portable` next to the
AppImage and Veloce keeps its data in a `Veloce-Data` folder beside it.

Update: download the new AppImage and replace the old file. Uninstall: delete the
AppImage file (and `Veloce-Data` / the `.portable` file if you used portable mode).

### Debian / Ubuntu (`.deb`)

```sh
sudo apt install ./Veloce-linux-x86_64.deb
veloce            # or launch "Veloce" from your app menu
```

`apt` pulls the declared dependencies (WebKitGTK 4.1, GTK 3, AppIndicator, polkit, nftables/iptables)
automatically. Update by installing the newer `.deb` the same way. Uninstall:

```sh
sudo apt remove veloce
```

### Fedora / RHEL / openSUSE (`.rpm`)

```sh
sudo dnf install ./Veloce-linux-x86_64.rpm     # Fedora / RHEL family
# or: sudo zypper install ./Veloce-linux-x86_64.rpm
veloce            # or launch "Veloce" from your app menu
```

Update by installing the newer `.rpm` the same way. Uninstall:

```sh
sudo dnf remove veloce        # or: sudo zypper remove veloce
```

### tar.gz (`Veloce-linux.tar.gz`)

A plain archive of the same layout as the AppImage contents, for distributions without
`.deb`/`.rpm` or for a manual, user-local install:

```sh
mkdir -p ~/opt && tar -xzf Veloce-linux.tar.gz -C ~/opt
~/opt/Veloce/AppRun
```

Keep the extracted `Veloce` folder together (`AppRun`, `usr/bin/veloce` and
`usr/lib/veloce/resources/` with the bundled cores). To get a menu entry, copy
`~/opt/Veloce/Veloce.desktop` to `~/.local/share/applications/` and adjust its `Exec=`
line to the full `AppRun` path. Update: extract the new archive over the old folder.
Uninstall: delete the extracted folder and the copied `.desktop` file if you made one.

Linux data location: `~/.local/share/com.pira.veloce.desktop` (unless portable mode is
used with the AppImage). Package uninstalls keep this data; delete the folder by hand if
you want profiles and settings gone too.

## macOS (universal: Intel + Apple Silicon)

Requirement: macOS 11.0 or newer. Builds are ad-hoc signed and **not notarized**, so
Gatekeeper warns on first launch. Only continue if the SHA-256 hash matches
`SHA256SUMS.txt`.

### DMG (`Veloce-macos-universal.dmg`) — recommended

1. Open the DMG and drag **Veloce.app** onto the **Applications** shortcut.
2. Eject the DMG and launch Veloce from Applications.
3. First launch: right-click (Control-click) **Veloce.app → Open**, then confirm **Open**
   in the Gatekeeper dialog. If macOS still refuses, go to
   **System Settings → Privacy & Security**, scroll to the blocked-app message and choose
   **Open Anyway**. This is needed once per downloaded build.

### ZIP (`Veloce-macos-universal.zip`)

Extract the ZIP and move `Veloce.app` wherever you like (for example Applications). The
ZIP also contains a `Veloce.portable` marker: while it sits next to `Veloce.app`, Veloce
keeps its data in a `Veloce-Data` folder beside the app; delete the marker to use the
normal app data folder instead. The same Gatekeeper first-launch steps as the DMG apply.

Updating: replace `Veloce.app` with the newer one (profiles and settings are kept;
repeat the Gatekeeper **Open** step for the new download). Uninstall: drag `Veloce.app`
to the Trash. App data in `~/Library/Application Support/com.pira.veloce.desktop` is kept
unless you delete it by hand.

## After installing

Continue with [Getting Started](Getting-Started.md): import a subscription or link, pick a
server, choose VPN (TUN), System Proxy or Proxy mode, and connect. The default delay-test
(URL test) target is `http://captive.apple.com/hotspot-detect.html`, the same as the
Android app; it can be changed in **Settings → Transport → Test URL**.
