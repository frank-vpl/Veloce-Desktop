<div align="center">

[English](README.md) · [فارسی](README.fa.md) · [中文](README.zh.md) · [Русский](README.ru.md)

<img src="public/veloce.svg" width="112" alt="لوگوی ولوچه" />

# ولوچه برای دسکتاپ

**کلاینت سریع و مدرن VPN برای ویندوز، لینوکس و macOS، با هستهٔ Hiddify.**

[![Latest release](https://img.shields.io/github/v/release/frank-vpl/Veloce-Desktop?style=for-the-badge&label=Latest%20release&color=6d5df6)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/frank-vpl/Veloce-Desktop/total?style=for-the-badge&label=Downloads&color=00b894)](https://github.com/frank-vpl/Veloce-Desktop/releases)
[![Windows](https://img.shields.io/badge/Windows-x64-0078d4?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![Linux](https://img.shields.io/badge/Linux-x86__64-fcc624?style=for-the-badge&logo=linux&logoColor=black)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![macOS](https://img.shields.io/badge/macOS-Universal-000000?style=for-the-badge&logo=apple&logoColor=white)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![License](https://img.shields.io/badge/License-GPL--3.0-blue?style=for-the-badge)](LICENSE)

[دانلود](https://github.com/frank-vpl/Veloce-Desktop/releases/latest) · [تغییرات](CHANGELOG.md) · [مستندات](docs/README.md) · [امکانات](#امکانات) · [پروتکل‌ها](#پروتکل‌ها) · [ساخت از سورس](#ساخت-از-سورس) · [توسعه‌دهنده](#توسعه‌دهنده) · [نسخهٔ اندروید](https://github.com/frank-vpl/Veloce)

</div>

---

## معرفی

ولوچهٔ دسکتاپ همراهِ [ولوچهٔ اندروید](https://github.com/frank-vpl/Veloce) است؛ با **Tauri 2 و Rust**
و رابط **React 19 و TypeScript** ساخته شده و هستهٔ [Hiddify](https://github.com/hiddify/hiddify-core)
نسخهٔ **۶٫۱٫۱** را در فرایندی جدا اجرا می‌کند. نیازی به نصب جداگانهٔ Hiddify نیست و بسته‌های نهایی
خود هسته را دارند.

> **وضعیت:** سورس نسخهٔ **۰٫۲٫۰** منتشر شده است. گردش‌کار انتشار هنوز در این مخزن اجرا نشده، پس ممکن
> است هنوز ریلیز قابل دانلودی نباشد. خروجی ویندوز بدون امضاست و خروجی macOS امضای ad-hoc دارد و
> notarize نشده است.

## امکانات

- **هستهٔ داخلی Hiddify ۶٫۱٫۱** — هنگام ساخت دریافت و با SHA-256 بررسی می‌شود
- **اشتراک و ورود کانفیگ** — آدرس اشتراک، لینک، فایل متنی، تصویر QR و JSON سینگ‌باکس؛ `Ctrl/Cmd+N`
- **افزودن دستی سرور** — فرم کامل ۱۵ نوع outbound و ۷ نوع endpoint
- **سه نوع تست تأخیر** — تست URL (پیش‌فرض)، TCP و ICMP، قابل انتخاب در تنظیمات
- **پروکسی سیستم یا حالت TUN** — حالت TUN به مجوز مدیر سیستم نیاز دارد
- **مسیریابی منطقه‌ای** — ایران، چین، روسیه، افغانستان، اندونزی، ترکیه، برزیل و سایر؛ خاموش / خودکار / سفارشی با تیک مستقل GeoSite و GeoIP و فایل‌های قوانین همراه برنامه
- **پروکسی بر اساس پردازه** — شامل/حذف با نام فایل اجرایی در حالت TUN
- **اشتراک در شبکهٔ محلی** — پروکسی محلی اختیاری با رمز، فقط در شبکهٔ مورد اعتماد
- **گاوصندوق رمزگذاری‌شده** — AES-GCM و رمز اختیاری با Argon2id
- **۷ زبان رابط** — انگلیسی، فارسی، عربی، چینی، روسی، آلمانی و ترکی؛ راست‌چین برای فارسی و عربی
- **سینی سیستم، اجرای خودکار و بررسی به‌روزرسانی**

## پروتکل‌ها

| دسته | پشتیبانی |
| --- | --- |
| Outbound | VLESS · VMess · Trojan · Shadowsocks · Hysteria · Hysteria2 · TUIC · AnyTLS · ShadowTLS · SOCKS · HTTP · SSH · Snell · Naive · Tailcat |
| Endpoint | WireGuard · Tailscale · OpenConnect · OpenVPN · IKEv2 · SSTP · MASQUE |
| ترنسپورت | TCP · WebSocket · HTTP · HTTPUpgrade · gRPC · QUIC |
| امنیت | TLS · REALITY · اثر انگشت uTLS |

## دانلود

| سکو | بسته‌ها |
| --- | --- |
| ویندوز x64 | `Veloce-windows-setup.exe`، `Veloce-windows-portable.zip` |
| لینوکس x86_64 | `Veloce-linux-x86_64.deb`، `Veloce-linux-x86_64.rpm`، `Veloce-linux-x86_64.AppImage`، `Veloce-linux.tar.gz` |
| macOS اینتل + Apple Silicon | `Veloce-macos-universal.dmg`، `Veloce-macos-universal.zip` |

هر ریلیز سورس زیپ و `SHA256SUMS.txt` هم دارد. ویندوز به WebView2، لینوکس به WebKitGTK 4.1 و
GTK 3 و macOS به نسخهٔ ۱۱٫۰ یا بالاتر نیاز دارد.

## ساخت از سورس

Rust پایدار (۱٫۸۸+)، Node.js 24، پایتون ۳٫۱۱+ و [پیش‌نیازهای Tauri 2](https://v2.tauri.app/start/prerequisites/)
را نصب کنید؛ در ویندوز ابزار ساخت ++C مایکروسافت و WebView2 و در مک Xcode لازم است.

```sh
npm ci
python3 scripts/core.py
npm run tauri dev
```

برای جزئیات، [مستندات](docs/README.md) را ببینید. محدودیت‌های مهم: بعضی برنامه‌ها پروکسی سیستم را
نادیده می‌گیرند و پس از خرابی هسته، قطع اضطراری سراسری با فایروال وجود ندارد؛ مسیریابی و DNS را
خودتان بررسی کنید.

## توسعه‌دهنده

**Hossein Pira** — تلگرام: [@h3dev](https://t.me/h3dev) · ایمیل:
[h3dev.pira@gmail.com](mailto:h3dev.pira@gmail.com) · گیت‌هاب:
[@frank-vpl](https://github.com/frank-vpl)

## مجوز

GPL-3.0-only — فایل [LICENSE](LICENSE). مجوز اجزای شخص ثالث در
[licenses/README.md](licenses/README.md) آمده است.
