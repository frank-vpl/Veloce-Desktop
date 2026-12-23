<div align="center">

[English](README.md) · [فارسی](README.fa.md) · [中文](README.zh.md) · [Русский](README.ru.md)

<img src="public/veloce.svg" width="112" alt="Veloce 标志" />

# Veloce Desktop

**适用于 Windows、Linux 和 macOS 的快速现代 VPN 客户端，由 sing-box (Hiddify) 、Aether (WARP) 与 Psiphon 核心驱动。**

[![Latest release](https://img.shields.io/github/v/release/frank-vpl/Veloce-Desktop?style=for-the-badge&label=Latest%20release&color=6d5df6)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/frank-vpl/Veloce-Desktop/total?style=for-the-badge&label=Downloads&color=00b894)](https://github.com/frank-vpl/Veloce-Desktop/releases)
[![Windows](https://img.shields.io/badge/Windows-x64-0078d4?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![Linux](https://img.shields.io/badge/Linux-x86__64-fcc624?style=for-the-badge&logo=linux&logoColor=black)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![macOS](https://img.shields.io/badge/macOS-Universal-000000?style=for-the-badge&logo=apple&logoColor=white)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![License](https://img.shields.io/badge/License-GPL--3.0-blue?style=for-the-badge)](LICENSE)

[下载](https://github.com/frank-vpl/Veloce-Desktop/releases/latest) · [更新日志](CHANGELOG.md) · [文档](docs/README.md) · [功能](#功能) · [协议](#协议) · [从源码构建](#从源码构建) · [开发者](#开发者) · [Android 版](https://github.com/frank-vpl/Veloce)

</div>

---

## 概览

Veloce Desktop 是 [Veloce Android 版](https://github.com/frank-vpl/Veloce) 的桌面伴侣应用，
使用 **Tauri 2 + Rust** 与 **React 19 + TypeScript** 界面构建，在独立工作进程中运行
[sing-box (Hiddify) 核心](https://github.com/hiddify/hiddify-core) **v6.2.1**，并内置
[Aether 核心](https://github.com/CluvexStudio/Aether) **v2.5.0** 用于 Cloudflare WARP
配置。无需单独安装 sing-box (Hiddify) 或 Aether，发布包内含两个核心。

> **状态：** **0.3.2** 版已在 GitHub Releases 发布。
> Windows 构建未签名，macOS 构建为 ad-hoc 签名且未公证。

## 功能

- **内置 sing-box (Hiddify) 核心 v6.2.1 与 Aether 核心 v2.5.0** — 构建时下载并校验 SHA-256
- **Aether WARP 配置** — 添加配置 → Aether：无需服务器或配置文件即可连接 Cloudflare WARP；Aether 核心会注册免费身份并扫描网关（MASQUE / WireGuard / Gool / Gool classic / MASQUE-in-MASQUE），可通过铅笔按钮编辑
- **免费 Psiphon + 链式** — 官方 [Psiphon 隧道核心](https://github.com/psiphon-labs/psiphon-tunnel-core)（GPL-3.0）在内置 Aether 核心中运行；链式仅在 Psiphon 配置中选择（添加配置 → Psiphon，或其铅笔按钮）——任意配置（所有协议）或 Aether 置于 Psiphon 之后或之前，或单独使用 Psiphon，适用于过滤其中一侧的网络，并可选择出口地区；连接时不会询问 Psiphon
- **订阅与导入** — 订阅链接、分享链接、二维码图片，以及根据内容识别 WireGuard `.conf`、OpenVPN `.ovpn`、`.txt` 链接、sing-box JSON、Clash YAML、Base64 和 SIP008 的文件导入（与扩展名无关）；`Ctrl/Cmd+N`
- **本地订阅** — 在配置（来源）页，按钮只有**新建订阅**：**本地**创建没有 URL 的命名分组（逐个或以列表形式添加配置，添加本地配置时可选择目标分组），**外部链接**则打开预设为 URL 类型的添加配置
- **VPN 协议** — WireGuard、OpenConnect、OpenVPN 和 IKEv2 在 sing-box (Hiddify) 核心内运行（添加配置 → VPN），支持手动表单和 `.ovpn` 导入——无凭据的 `auth-user-pass` 文件可直接导入，Veloce 会在连接时询问用户名和密码（之后可通过铅笔按钮修改）；无额外二进制
- **手动添加与编辑** — 完整表单，覆盖 15 种 outbound 与 7 种 endpoint，含专用 WireGuard 表单；每个服务器行都有铅笔按钮，可原地编辑任意协议（VLESS、WireGuard 等），并保留选择、收藏和分组，也可在确认后删除该配置
- **三种延迟测试** — URL 测试（默认）、TCP 与 ICMP，可在设置中选择；WireGuard、OpenConnect、OpenVPN 和 IKEv2 在任何模式下都没有延迟测试（其行上没有测试按钮，全部测试会跳过它们）
- **系统代理或 TUN 模式** — TUN 需要管理员权限
- **区域路由** — 伊朗、中国、俄罗斯、阿富汗、印度尼西亚、土耳其、巴西和其他；关闭 / 自动 / 自定义，GeoSite 与 GeoIP 独立开关，规则集随包附带
- **按进程代理** — TUN 模式下按可执行文件名包含/排除
- **局域网共享** — 可选的带密码本地代理共享，仅限可信局域网
- **加密保险库** — AES-GCM，可选 Argon2id 保险库密码
- **7 种界面语言** — 英语、波斯语、阿拉伯语、中文、俄语、德语、土耳其语；波斯语与阿拉伯语为 RTL
- **托盘、开机自启与更新检查**

## 协议

| 类别 | 支持 |
| --- | --- |
| Outbound | VLESS · VMess · Trojan · Shadowsocks · Hysteria · Hysteria2 · TUIC · AnyTLS · ShadowTLS · SOCKS · HTTP · SSH · Snell · Naive · Tailcat |
| Endpoint | WireGuard · Tailscale · OpenConnect · OpenVPN · IKEv2 · SSTP · MASQUE |
| Psiphon | Psiphon (free, exit-country select, proxy chaining) |
| 传输 | TCP · WebSocket · HTTP · HTTPUpgrade · gRPC · QUIC |
| 安全 | TLS · REALITY · uTLS 指纹 |
| 内置核心 | sing-box (Hiddify) v6.2.1（代理）· Aether v2.5.0（Cloudflare WARP） · Psiphon Core v2.0.44 |

## 下载

| 平台 | 软件包 |
| --- | --- |
| Windows x64 | `Veloce-windows-setup.exe`、`Veloce-windows-portable.zip` |
| Linux x86_64 | `Veloce-linux-x86_64.deb`、`Veloce-linux-x86_64.rpm`、`Veloce-linux-x86_64.AppImage`、`Veloce-linux.tar.gz` |
| macOS Intel + Apple Silicon | `Veloce-macos-universal.dmg`、`Veloce-macos-universal.zip` |

每个版本还包含 `SHA256SUMS.txt`；源码可从 GitHub 标签归档获取，不再单独发布源码 ZIP。Windows 需要 WebView2，Linux 需要
WebKitGTK 4.1 与 GTK 3，macOS 需要 11.0 或更高版本。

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

## 许可证

GPL-3.0-only — 见 [LICENSE](LICENSE)。第三方组件（包括 sing-box (Hiddify) 与 Aether 核心）许可证见
[licenses/README.md](licenses/README.md)。
