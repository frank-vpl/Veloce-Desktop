<div align="center">

[English](README.md) · [فارسی](README.fa.md) · [中文](README.zh.md) · [Русский](README.ru.md)

<img src="public/veloce.svg" width="112" alt="Veloce 标志" />

# Veloce Desktop

**适用于 Windows、Linux 和 macOS 的快速现代 VPN 客户端，由 Hiddify (x-ray, sing-box)、Aether (WARP)、Psiphon 与 Tor 核心驱动。**

[![Latest release](https://img.shields.io/github/v/release/frank-vpl/Veloce-Desktop?style=for-the-badge&label=Latest%20release&color=6d5df6)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/frank-vpl/Veloce-Desktop/total?style=for-the-badge&label=Downloads&color=00b894)](https://github.com/frank-vpl/Veloce-Desktop/releases)
[![Windows](https://img.shields.io/badge/Windows-x64%20%2B%20x86-0078d4?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![Linux](https://img.shields.io/badge/Linux-x86__64-fcc624?style=for-the-badge&logo=linux&logoColor=black)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![macOS](https://img.shields.io/badge/macOS-Universal-000000?style=for-the-badge&logo=apple&logoColor=white)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![License](https://img.shields.io/badge/License-GPL--3.0-blue?style=for-the-badge)](LICENSE)

[下载](https://github.com/frank-vpl/Veloce-Desktop/releases/latest) · [更新日志](CHANGELOG.md) · [文档](docs/README.md) · [功能](#功能) · [协议](#协议) · [从源码构建](#从源码构建) · [开发者](#开发者) · [Android 版](https://github.com/frank-vpl/Veloce)

</div>

---

## 概览

Veloce Desktop 是 [Veloce Android 版](https://github.com/frank-vpl/Veloce) 的桌面伴侣应用，
使用 **Tauri 2 + Rust** 与 **React 19 + TypeScript** 界面构建，在独立工作进程中运行
[Hiddify (x-ray, sing-box) 核心](https://github.com/hiddify/hiddify-core) **v6.2.1**，并内置
[Aether 核心](https://github.com/CluvexStudio/Aether) **v2.5.0** 用于 Cloudflare WARP
配置，并内置 Psiphon 核心与 Tor 核心 **0.4.9.18**（官方 Tor 守护进程，expert bundle）
用于 Tor 配置。无需单独安装任何核心，发布包内含全部核心。

> **状态：** **0.3.35** 版已作为 pre-release 在 GitHub Releases 发布。
> Windows 构建未签名，macOS 构建为 ad-hoc 签名且未公证。

## 功能

- **内置 Hiddify (x-ray, sing-box) 核心 v6.2.1 与 Aether 核心 v2.5.0** — 构建时下载并校验 SHA-256
- **Aether WARP 配置** — 添加配置 → Aether：无需服务器或配置文件即可连接 Cloudflare WARP；Aether 核心会注册免费身份并扫描网关（MASQUE / WireGuard / Gool / Gool classic / MASQUE-in-MASQUE），可通过铅笔按钮编辑
- **通用链式（所有协议）** — 每个手动、VPN、Aether、Psiphon 和 Tor 配置都有**链式**选择，默认**单独（无链式）**：**在伙伴之后**先经过伙伴再从此处出口，**在伙伴之前**通过伙伴出口；伙伴列表显示所有其他配置（任意 generic/endpoint 协议、Aether、Psiphon、Tor——包括已链式的配置，会标注并只作为单独一跳使用，其自身链式不会被使用或更改），伙伴在连接时按 id 解析，因此编辑伙伴会更新链式。Aether 作为出口时经第一跳拨出（MASQUE/Gool/MASQUE-in-MASQUE 走 HTTP/2；WireGuard/Gool classic 无法通过上游代理），Psiphon ↔ Aether 在同一个内置核心内运行，Tor 可位于任意一侧。诚实限制：Bond 无法链式连接（没有 detour 字段），两个 Aether 或两个 Psiphon 配置不能互相链式，链式恰好两跳且无循环，Psiphon/Tor 配置只能使用其内置链式模式或通用链式之一，不能同时使用（在表单中选择一个会明显地将另一个重置为单独）。影响隧道的路由/设置更改现在会在连接时自动重新连接，重置也出现在路由页面且可在连接时使用（以默认值重新连接），编辑已连接配置或其链式伙伴会以编辑后的内容重新连接
- **免费 Psiphon + 链式** — 官方 [Psiphon 隧道核心](https://github.com/psiphon-labs/psiphon-tunnel-core)（GPL-3.0）在内置 Aether 核心中运行；链式仅在 Psiphon 配置中选择（添加配置 → Psiphon，或其铅笔按钮）——任意配置（所有协议）、Aether 或 Tor 置于 Psiphon 之后或之前（**Psiphon 之后的 Tor** / **Tor 之后的 Psiphon**），或单独使用 Psiphon，适用于过滤其中一侧的网络，并可选择出口地区；连接时不会询问 Psiphon
- **订阅与导入** — 订阅链接、分享链接、二维码图片，以及根据内容识别 WireGuard/AmneziaWG `.conf`、OpenVPN `.ovpn`、`.txt` 链接、sing-box JSON、Clash YAML、Base64 和 SIP008 的文件导入（与扩展名无关）；`Ctrl/Cmd+N`；同名服务器只显示其原始名称，不添加任何编号，服务器列表会打开到所选配置所属的订阅
- **本地订阅** — 在配置（来源）页，按钮只有**新建订阅**：**本地**创建没有 URL 的命名分组（逐个或以列表形式添加配置，添加本地配置时可选择目标分组），**外部链接**则打开预设为 URL 类型的添加配置
- **VPN 协议** — WireGuard、AmneziaWG、OpenConnect、OpenVPN、IKEv2、SSTP、自定义 sing-box MASQUE（CONNECT-IP，非 Aether WARP）和 Tailscale 在 Hiddify (x-ray, sing-box) 核心内运行（添加配置 → VPN），支持手动表单、铅笔编辑与删除确认，以及 `.ovpn` 导入——无凭据的 `auth-user-pass` 文件可直接导入，Veloce 会在连接时询问用户名和密码（之后可通过铅笔修改）；无额外二进制。Tailscale 状态由应用管理
- **Tor 配置** — 添加配置 → Tor：仅 Tor、Tor → 服务器、服务器 → Tor、Aether (WARP) → Tor、Tor → Aether、Tor → Psiphon 或 Psiphon → Tor，可选出口国家和网桥行（普通、obfs4、snowflake、meek_lite 和 webtunnel，经捆绑的 lyrebird 传输），可通过铅笔编辑。官方 Tor 守护进程（expert bundle，Tor 0.4.9.18）随应用捆绑，由 Hiddify (x-ray, sing-box) 核心的 tor 出站驱动；Tor 之后的 Aether/Psiphon 通过子核心的 `--upstream` 支持经 Tor 拨出（Aether 需要 MASQUE 系列协议），连接时不会询问串联方式。网桥为可选项——如果你的网络屏蔽了 Tor，可从 Tor 项目的 Telegram 机器人 [@GetBridgesBot](https://t.me/GetBridgesBot)（或 Tor 表单中的 **在 Telegram 打开 @GetBridgesBot** 按钮） 免费获取网桥行，并粘贴到 Tor 配置中，或在 Tor 配置中从 bridges.torproject.org（BridgeDB）自动获取：选择普通、obfs4 或 WebTunnel，切换 IPv6，然后点**获取网桥**——获取到的行会经过验证、去重后加入配置。BridgeDB 有时会要求验证码，Veloce 绝不会绕过它：这时点**打开 BridgeDB**，在那里完成验证，复制网桥行后用**从剪贴板粘贴网桥**（snowflake/meek_lite 仍需手动粘贴）
- **手动添加与编辑** — 完整表单，覆盖 27 种 outbound 与 8 种 endpoint，含专用 WireGuard 表单；每个服务器行都有铅笔按钮，可原地编辑任意协议（VLESS、WireGuard 等），并保留选择、收藏和分组，也可在确认后删除该配置
- **三种延迟测试** — URL 测试（默认；与 Android/Hiddify 相同的 Warm 统一延迟 — 请求在同一连接上运行两次，只报告第二次）、TCP 与 ICMP，可在设置中选择；WireGuard、AmneziaWG、OpenConnect、OpenVPN、IKEv2、SSTP、MASQUE、Tailscale 和 Tor 在任何模式下都没有延迟测试（其行上没有测试按钮，全部测试会跳过它们）；测试默认同时测量 32 台服务器（设置 → 真实延迟，下拉选择 1–32）；概览在连接后显示当前配置的延迟（若该配置支持延迟测试）— 点击延迟指标可重新测试
- **核心日志与手动表单** — 双击 Veloce 名称/标志打开核心日志页面（RAM 中最新 400 行，复制/清除，级别在重新连接后生效）；手动添加/编辑提供 ALPN 预设与自定义 ALPN、传输标头名称/值行（重复值与原始 JSON 模式）以及显式 `allowInsecure` 开关（默认关闭）；远程、引导与直连 DNS 在真实核心配置中相互独立，并提供直连 DNS 地址字段
- **VPN / 系统代理 / Proxy 服务模式** — VPN（TUN，默认）转发所有流量且需要管理员权限；系统代理设置操作系统代理；Proxy 仅在自定义持久端口（默认 10808）提供本地 SOCKS5/HTTP 入站。设置可经确认重置为默认，不删除服务器或配置
- **区域路由** — 伊朗、中国、俄罗斯、阿富汗、印度尼西亚、土耳其、巴西和其他；关闭 / 自动 / 自定义，GeoSite 与 GeoIP 独立开关，规则集随包附带
- **按进程代理** — TUN 模式下按可执行文件名包含/排除
- **自定义路由规则** — 有序的域名/IP/CIDR/端口/进程规则 → 代理/直连/阻止，可逐条启停，在区域路由之前生效，支持添加/编辑/删除/排序
- **WebRTC 路由** — 设置 → 网络：**通过代理**（默认，WebRTC/STUN 经所选服务器/链路）、**直连（绕过）**或**阻止**（拒绝），按嗅探到的 STUN/DTLS 协议及 STUN/TURN 端口匹配，在自定义/区域/分流规则之前生效；在 Windows、Linux 和 macOS 的 VPN（TUN）模式下，防火墙防护还会阻止浏览器试图绕过隧道的 WebRTC（物理网卡上的 STUN）；在系统代理模式下，忽略系统代理的应用不受覆盖
- **局域网/Wi-Fi 共享** — mixed/SOCKS5/HTTP 协议、自定义端口、绑定选择、可选用户名/密码认证、局域网 IP、复制链接与二维码、实时启停与状态
- **出口位置** — 主页服务器卡显示出口旗帜与城市/国家（经隧道/代理查询 ipwho.is，失败时用 freeipapi.com；连接后 2 秒首次尝试，最多 5 次，否则仅显示地球图标；获取后在该连接期间保持不变——切换标签页、打开服务器列表或窗口焦点变化都不会重新加载，只有断开连接或切换服务器才会重置）
- **加密保险库** — AES-GCM，可选 Argon2id 保险库密码
- **7 种界面语言** — 英语、波斯语、阿拉伯语、中文、俄语、德语、土耳其语；波斯语与阿拉伯语为 RTL
- **托盘、开机自启与更新检查**
- **连接状态图标** — 连接时，托盘（通知区域/菜单栏）与任务栏/窗口图标会按服务模式显示彩色圆点（绿色 VPN/TUN、天蓝系统代理、紫色 Proxy），托盘提示显示模式名称；断开后恢复普通图标（macOS：菜单栏图标变化，Dock 保持应用图标）
- **刷新 Maps 位置** — 设置 → 通用 → GPS 模拟：普通浏览器中的短时本地页面请求新鲜位置（零缓存、拒绝过期样本），并给出该位置的明确 Maps 链接，无需扩展。不会清除 Google 站点数据或重置 Maps 蓝点。
- **[GPS 模拟](docs/GPS-Spoofing.md)** — 默认关闭。在设置 → 通用中，将近似 TUN 出口发布到临时 Chromium 浏览器和本地 NMEA 接收端。Linux 支持可选的管理员配置 GeoClue 套接字。开关不会断开 VPN。

## 协议

| 类别 | 支持 |
| --- | --- |
| Outbound | VLESS · VMess · Trojan · Shadowsocks · Hysteria · Hysteria2 · TUIC · AnyTLS · ShadowTLS · SOCKS · HTTP · SSH · Snell · Naive · Tailcat · Juicity · TrustTunnel · Sudoku · Mieru · ShadowQUIC · DNSTT · MasterDNS · GooseRelay · Soar · Call · Bond |
| Endpoint | WireGuard · AmneziaWG · Tailscale · OpenConnect · OpenVPN · IKEv2 · SSTP · MASQUE |
| Psiphon | Psiphon (free, exit-country select, proxy chaining) |
| Tor | Tor (bundled daemon, exit country, obfs4/snowflake/webtunnel bridges, server/Aether/Psiphon chaining) |
| 传输 | Raw (TCP) · WebSocket · HTTP · HTTPUpgrade · gRPC (custom path) · QUIC · XHTTP (Xray) · mKCP · XDrive · FinalMask · Multiplex (smux/yamux/h2mux/RMUX) · Shadowsocks obfs-local |
| Xray | 通过 Hiddify (x-ray, sing-box) 内核支持 Xray 兼容服务器的 XHTTP、FinalMask、mKCP、Raw、XDrive、自定义 gRPC 路径和 VLESS 加密 |
| 安全 | TLS · REALITY · uTLS 指纹 |
| 内置核心 | Hiddify (x-ray, sing-box) v6.2.1（代理）· Aether v2.5.0（Cloudflare WARP） · Psiphon Core v2.0.44 |

## 下载

| 平台 | 软件包 |
| --- | --- |
| Windows x64 | `Veloce-windows-setup.exe`、`Veloce-windows-portable.zip` |
| Windows x86 | `Veloce-windows-x86-setup.exe`、`Veloce-windows-x86-portable.zip` |
| Linux x86_64 | `Veloce-linux-x86_64.deb`、`Veloce-linux-x86_64.rpm`、`Veloce-linux-x86_64.AppImage`、`Veloce-linux.tar.gz` |
| macOS Intel + Apple Silicon | `Veloce-macos-universal.dmg`、`Veloce-macos-universal.zip` |

32 位 Windows 10 用户请选择 [x86 版本](docs/Windows-x86.md) 并安装 WebView2。由于缺少 Windows x86 版 Cronet，此版本无法使用 NaiveProxy。

每个版本还包含 `SHA256SUMS.txt`；源码可从 GitHub 标签归档获取，不再单独发布源码 ZIP。Windows 需要 WebView2，Linux 需要
WebKitGTK 4.1 与 GTK 3，macOS 需要 11.0 或更高版本。每个软件包的逐步安装、更新与卸载说明——包括 Windows 安装程序的
**Create desktop shortcut** 复选框、AppImage 的 `chmod +x`/FUSE 说明以及 macOS Gatekeeper——见
[docs/Installation.md](docs/Installation.md)。

## 从源码构建

安装 Rust stable (1.88+)、Node.js 24、Python 3.11+ 与
[Tauri 2 前置条件](https://v2.tauri.app/start/prerequisites/)。

```sh
npm ci
python3 scripts/core.py
npm run tauri dev
```

详情见[文档](docs/README.md)。重要限制：部分程序会忽略系统代理；核心崩溃后没有持久的
系统级防火墙 kill switch；请自行验证路由与 DNS。

## 开发者

**Hossein Pira** — Telegram：[@h3dev](https://t.me/h3dev) · 邮箱：
[h3dev.pira@gmail.com](mailto:h3dev.pira@gmail.com) · GitHub：
[@frank-vpl](https://github.com/frank-vpl)

## 贡献者

[![Contributors](https://contrib.rocks/image?repo=frank-vpl/Veloce-Desktop)](https://github.com/frank-vpl/Veloce-Desktop/graphs/contributors)

## 许可证

GPL-3.0-only — 见 [LICENSE](LICENSE)。第三方组件（包括 Hiddify (x-ray, sing-box) 与 Aether 核心）许可证见
[licenses/README.md](licenses/README.md)。
