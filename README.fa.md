<div align="center">

[English](README.md) · [فارسی](README.fa.md) · [中文](README.zh.md) · [Русский](README.ru.md)

<img src="public/veloce.svg" width="112" alt="لوگوی ولوچه" />

# ولوچه برای دسکتاپ

**کلاینت سریع و مدرن VPN برای ویندوز، لینوکس و macOS، با هسته‌های Hiddify (x-ray, sing-box)، Aether (WARP)، Psiphon و Tor.**

[![Latest release](https://img.shields.io/github/v/release/frank-vpl/Veloce-Desktop?style=for-the-badge&label=Latest%20release&color=6d5df6)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/frank-vpl/Veloce-Desktop/total?style=for-the-badge&label=Downloads&color=00b894)](https://github.com/frank-vpl/Veloce-Desktop/releases)
[![Windows](https://img.shields.io/badge/Windows-x64%20%2B%20x86-0078d4?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![Linux](https://img.shields.io/badge/Linux-x86__64-fcc624?style=for-the-badge&logo=linux&logoColor=black)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![macOS](https://img.shields.io/badge/macOS-Universal-000000?style=for-the-badge&logo=apple&logoColor=white)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![License](https://img.shields.io/badge/License-GPL--3.0-blue?style=for-the-badge)](LICENSE)

[دانلود](https://github.com/frank-vpl/Veloce-Desktop/releases/latest) · [تغییرات](CHANGELOG.md) · [مستندات](docs/README.md) · [امکانات](#امکانات) · [پروتکل‌ها](#پروتکل‌ها) · [ساخت از سورس](#ساخت-از-سورس) · [توسعه‌دهنده](#توسعه‌دهنده) · [نسخهٔ اندروید](https://github.com/frank-vpl/Veloce)

</div>

---

## معرفی

ولوچهٔ دسکتاپ همراهِ [ولوچهٔ اندروید](https://github.com/frank-vpl/Veloce) است؛ با **Tauri 2 و Rust**
و رابط **React 19 و TypeScript** ساخته شده و هستهٔ [Hiddify (x-ray, sing-box)](https://github.com/hiddify/hiddify-core)
نسخهٔ **6.2.1** را در فرایندی جدا و هستهٔ [Aether](https://github.com/CluvexStudio/Aether)
نسخهٔ **2.5.0** را برای پروفایل‌های Cloudflare WARP، هستهٔ Psiphon و هستهٔ Tor
نسخهٔ **0.4.9.18** (دیمن رسمی Tor، expert bundle) را برای پروفایل‌های Tor اجرا می‌کند.
نیازی به نصب جداگانهٔ هیچ هسته‌ای نیست و بسته‌های نهایی همهٔ هسته‌ها را دارند.

> **وضعیت:** نسخهٔ **0.3.35** به‌صورت pre-release در GitHub Releases منتشر شده است. خروجی ویندوز بدون امضاست و خروجی macOS امضای ad-hoc دارد و
> notarize نشده است.

## امکانات

- **هسته‌های داخلی Hiddify (x-ray, sing-box) 6.2.1 و Aether 2.5.0** — هنگام ساخت دریافت و با SHA-256 بررسی می‌شوند
- **پروفایل Aether WARP** — افزودن پروفایل ← Aether: اتصال به Cloudflare WARP بدون سرور یا فایل کانفیگ؛ هستهٔ Aether هویت رایگان ثبت می‌کند و گیت‌وی پیدا می‌کند (MASQUE / WireGuard / Gool / Gool classic / MASQUE-in-MASQUE)، با دکمهٔ مداد قابل ویرایش
- **زنجیره عمومی (همه پروتکل‌ها)** — هر پروفایل دستی، VPN، Aether، Psiphon و Tor یک سلکت **زنجیره** دارد با پیش‌فرض **تنها (بدون زنجیره)**: **بعد از شریک** اول از شریک عبور می‌کند و از اینجا خارج می‌شود، **قبل از شریک** از شریک خارج می‌شود؛ انتخاب شریک همه پروفایل‌های دیگر را نشان می‌دهد (هر پروتکل generic/endpoint، Aether، Psiphon، Tor — از جمله زنجیره‌دارها که با برچسب مشخص و به‌صورت یک hop تنها استفاده می‌شوند و زنجیره خودشان نه استفاده می‌شود نه تغییر می‌کند) و شریک هنگام اتصال با id پیدا می‌شود، پس ویرایش آن زنجیره را به‌روز می‌کند. Aether به‌عنوان خروجی از hop اول عبور می‌کند (MASQUE/Gool/MASQUE-in-MASQUE روی HTTP/2؛ WireGuard و Gool classic از پروکسی بالادستی عبور نمی‌کنند)، Psiphon و Aether داخل همان یک هسته اجرا می‌شوند و Tor می‌تواند هر دو طرف باشد. محدودیت‌های صادقانه: Bond زنجیره نمی‌شود (فیلد detour ندارد)، دو پروفایل Aether یا دو Psiphon با هم زنجیره نمی‌شوند، زنجیره دقیقاً 2 hop است و چرخه ندارد و پروفایل Psiphon/Tor یا حالت زنجیره داخلی خودش را استفاده می‌کند یا زنجیره عمومی را، نه هر دو (انتخاب یکی در فرم، دیگری را آشکارا به «تنها» برمی‌گرداند). تغییرات مسیریابی/تنظیمات مؤثر بر تونل هنگام اتصال خودکار اتصال مجدد می‌گیرند، بازنشانی در صفحه مسیریابی هم هست و هنگام اتصال هم کار می‌کند (با پیش‌فرض‌ها اتصال مجدد) و ویرایش پروفایل متصل یا شریک زنجیره‌اش با ویرایش جدید اتصال مجدد می‌گیرد
- **Psiphon رایگان + زنجیره‌سازی** — هستهٔ رسمی [Psiphon](https://github.com/psiphon-labs/psiphon-tunnel-core) ‏(GPL-3.0) داخل هستهٔ Aether اجرا می‌شود؛ زنجیره‌سازی فقط در پروفایل Psiphon انتخاب می‌شود (افزودن پروفایل ← Psiphon یا مداد آن) — هر کانفیگ (هر پروتکلی)، Aether یا Tor پشت یا جلوی Psiphon (**Tor بعد از Psiphon** / **Psiphon بعد از Tor**)، یا Psiphon به‌تنهایی، برای شبکه‌هایی که یک طرف را فیلتر می‌کنند، با کشور خروجی قابل انتخاب؛ هنگام اتصال هیچ سؤالی دربارهٔ Psiphon پرسیده نمی‌شود
- **اشتراک و ورود کانفیگ** — آدرس اشتراک، لینک، تصویر QR و ورود فایل که WireGuard/AmneziaWG ‏(.conf)، OpenVPN ‏(.ovpn)، لینک‌های .txt، ‏JSON سینگ‌باکس، Clash YAML، ‏Base64 و SIP008 را از محتوای فایل تشخیص می‌دهد، هر پسوندی که باشد؛ `Ctrl/Cmd+N`؛ سرورهای هم‌نام فقط با نام اصلی خودشان و بدون هیچ شماره اضافه‌ای نمایش داده می‌شوند و فهرست سرورها روی اشتراک کانفیگ انتخاب‌شده باز می‌شود
- **اشتراک محلی** — در صفحهٔ پروفایل‌ها (منابع) دکمه فقط **اشتراک جدید** است: **محلی** گروه نام‌دار بدون نشانی می‌سازد (کانفیگ‌ها را یکی‌یکی یا به‌صورت فهرست به آن اضافه کن و هنگام افزودن کانفیگ محلی مقصد را انتخاب کن) و **لینک خارجی** افزودن پروفایل را با نوع URL باز می‌کند
- **پروتکل‌های VPN** — WireGuard و AmneziaWG و OpenConnect و OpenVPN و IKEv2 و SSTP و MASQUE سفارشی sing-box ‏(CONNECT-IP، نه Aether WARP) و Tailscale داخل هستهٔ Hiddify (x-ray, sing-box) اجرا می‌شوند (افزودن پروفایل ← VPN)، با فرم دستی، ویرایش با مداد و حذف با تأیید، به‌همراه ورود .ovpn — فایل auth-user-pass بدون نام کاربری و رمز عبور همان‌طور وارد می‌شود و Veloce هنگام اتصال آن‌ها را می‌پرسد (بعداً با مداد قابل ویرایش‌اند)؛ بدون باینری اضافه. وضعیت Tailscale را خود برنامه مدیریت می‌کند
- **پروفایل Tor** — افزودن پروفایل ← Tor: فقط Tor، Tor ← سرور، سرور ← Tor، Aether ‏(WARP) ← Tor، Tor ← Aether، Tor ← Psiphon یا Psiphon ← Tor، با کشور خروجی و خطوط پل (ساده، obfs4، snowflake، meek_lite و webtunnel با ترابری lyrebird همراه برنامه)، قابل ویرایش با مداد. دیمن رسمی Tor ‏(expert bundle، نسخهٔ 0.4.9.18) همراه برنامه است و با خروجی tor هستهٔ Hiddify (x-ray, sing-box) اجرا می‌شود؛ Aether/Psiphon بعد از Tor با پشتیبانی `--upstream` هسته فرزند از Tor عبور می‌کنند (Aether به پروتکل خانواده MASQUE نیاز دارد) و هنگام اتصال سؤالی پرسیده نمی‌شود. پل‌ها اختیاری‌اند — اگر Tor در شبکهٔ شما فیلتر است، می‌توانید خطوط پل را رایگان از ربات تلگرام پروژهٔ Tor یعنی [@GetBridgesBot](https://t.me/GetBridgesBot) (یا دکمه **باز کردن @GetBridgesBot در تلگرام** در فرم Tor) بگیرید و در پروفایل Tor بچسبانید، یا آن‌ها را خودکار در پروفایل Tor از bridges.torproject.org ‏(BridgeDB) بگیرید: پل ساده، obfs4 یا WebTunnel را انتخاب کنید، IPv6 را روشن/خاموش کنید و **دریافت پل‌ها** را بزنید — خطوط گرفته‌شده اعتبارسنجی و بدون تکرار به پروفایل اضافه می‌شوند. BridgeDB گاهی کپچا می‌خواهد و Veloce هرگز آن را دور نمی‌زند: در آن صورت **باز کردن BridgeDB** را بزنید، کپچا را همان‌جا حل کنید، خطوط را کپی کنید و **چسباندن پل‌ها از کلیپ‌بورد** را بزنید (snowflake/meek_lite دستی می‌مانند)
- **افزودن دستی و ویرایش** — فرم کامل 27 نوع outbound و 8 نوع endpoint، با فرم اختصاصی WireGuard؛ هر ردیف سرور مداد ویرایش دارد و هر پروتکلی (VLESS، WireGuard و…) را درجا ویرایش می‌کند، با حفظ انتخاب، علاقه‌مندی و گروه، و همان‌جا با تأیید می‌توان آن کانفیگ را حذف کرد
- **سه نوع تست تأخیر** — تست URL (پیش‌فرض؛ تأخیر یکپارچه Warm مثل اندروید و Hiddify — درخواست دو بار روی یک اتصال اجرا می‌شود و فقط دومی گزارش می‌شود)، TCP و ICMP، قابل انتخاب در تنظیمات؛ WireGuard و AmneziaWG و OpenConnect و OpenVPN و IKEv2 و SSTP و MASQUE و Tailscale و Tor در هیچ حالتی تست تأخیر ندارند (دکمهٔ تست روی ردیفشان نیست و «تست همه» از آن‌ها رد می‌شود)؛ تست‌ها به‌صورت پیش‌فرض تا 32 سرور را هم‌زمان اندازه می‌گیرند (تنظیمات ← تأخیر واقعی، سلکت‌باکس 1 تا 32)؛ نمای کلی بعد از اتصال پینگ کانفیگ متصل را نشان می‌دهد، اگر آن کانفیگ تست پینگ داشته باشد — با کلیک روی تأخیر دوباره تست می‌شود
- **لاگ هسته و فرم دستی** — با دوبار کلیک روی اسم یا لوگوی Veloce صفحهٔ لاگ هسته باز می‌شود (آخرین 400 خط در RAM، کپی و پاک‌کردن، سطح لاگ هنگام اتصال مجدد اعمال می‌شود)؛ افزودن و ویرایش دستی پریست‌های ALPN و ALPN سفارشی، ردیف‌های نام و مقدار هدر ترنسپورت (مقدارهای تکراری و حالت JSON خام) و تاگل صریح `allowInsecure` دارد (پیش‌فرض خاموش)؛ DNS راه‌دور، بوت‌استرپ و مستقیم در کانفیگ واقعی هسته جدا هستند و فیلد آدرس DNS مستقیم دارد
- **حالت‌های سرویس VPN / پروکسی سیستم / Proxy** — VPN ‏(TUN، پیش‌فرض) همه ترافیک را می‌فرستد و مجوز مدیر سیستم می‌خواهد؛ پروکسی سیستم پروکسی سیستم‌عامل را تنظیم می‌کند؛ Proxy فقط یک ورودی محلی SOCKS5/HTTP روی پورت سفارشی ذخیره‌شونده (پیش‌فرض 10808) می‌دهد. تنظیمات با تأیید به پیش‌فرض برمی‌گردد، بدون حذف سرور یا پروفایل
- **مسیریابی منطقه‌ای** — ایران، چین، روسیه، افغانستان، اندونزی، ترکیه، برزیل و سایر؛ خاموش / خودکار / سفارشی با تیک مستقل GeoSite و GeoIP و فایل‌های قوانین همراه برنامه
- **پروکسی بر اساس پردازه** — شامل/حذف با نام فایل اجرایی در حالت TUN
- **قوانین مسیریابی سفارشی** — قانون مرتب دامنه/IP/CIDR/پورت/فرایند ← پروکسی/مستقیم/مسدود، فعال/غیرفعال هر قانون، پیش از مسیریابی منطقه‌ای، با افزودن/ویرایش/حذف/جابه‌جایی
- **مسیر WebRTC** — تنظیمات ← شبکه: **از طریق پروکسی** (پیش‌فرض، WebRTC/STUN از سرور/زنجیرهٔ انتخاب‌شده می‌رود)، **مستقیم (بدون تونل)** یا **مسدود** (رد کردن)، با تطبیق پروتکل‌های sniffشدهٔ STUN/DTLS و پورت‌های STUN/TURN، پیش از قوانین سفارشی/منطقه‌ای/تقسیم ترافیک؛ در حالت VPN (TUN) در ویندوز، لینوکس و macOS یک گارد فایروال WebRTC مرورگر را که می‌خواهد از کنار تونل رد شود (STUN روی کارت شبکهٔ فیزیکی) هم مسدود می‌کند؛ در حالت پروکسی سیستم برنامه‌هایی که پروکسی سیستم‌عامل را نادیده می‌گیرند پوشش داده نمی‌شوند
- **اشتراک در شبکهٔ محلی/Wi-Fi** — پروتکل mixed/SOCKS5/HTTP، پورت سفارشی، انتخاب bind، احراز هویت اختیاری، IP محلی، کپی لینک و QR، شروع/توقف زنده و وضعیت
- **موقعیت خروجی** — کارت سرور خانه پرچم و شهر/کشور خروجی را نشان می‌دهد (ipwho.is و در صورت خطا freeipapi.com، از داخل تونل/پروکسی؛ اولین تلاش 2 ثانیه بعد از اتصال، تا 5 تلاش، وگرنه فقط آیکن کره؛ وقتی دریافت شد برای همان اتصال می‌ماند — جابه‌جایی بین تب‌ها، فهرست سرورها و تغییر فوکوس پنجره دوباره بارگذاری‌اش نمی‌کند، فقط قطع اتصال یا تعویض سرور بازنشانی‌اش می‌کند)
- **گاوصندوق رمزگذاری‌شده** — AES-GCM و رمز اختیاری با Argon2id
- **7 زبان رابط** — انگلیسی، فارسی، عربی، چینی، روسی، آلمانی و ترکی؛ راست‌چین برای فارسی و عربی
- **سینی سیستم، اجرای خودکار و بررسی به‌روزرسانی**
- **آیکون وضعیت اتصال** — هنگام اتصال، آیکون سینی سیستم (Notification Area / نوار منو) و تسک‌بار/پنجره یک نقطهٔ رنگی بر اساس حالت سرویس نشان می‌دهد (سبز VPN/TUN، آبی آسمانی پروکسی سیستم، بنفش Proxy) و نام حالت در راهنمای سینی می‌آید؛ هنگام قطع، آیکون ساده برمی‌گردد (در macOS آیکون نوار منو تغییر می‌کند و Dock همان آیکون برنامه می‌ماند)
- **تازه‌سازی موقعیت Maps** — تنظیمات ← عمومی ← شبیه‌سازی موقعیت GPS: صفحهٔ محلی کوتاه‌عمر در مرورگر اصلی موقعیت تازه درخواست می‌کند (بدون کش، نمونه‌های کهنه رد می‌شوند) و لینک صریح Maps در همان موقعیت می‌دهد، بدون افزونه. کش داخلی گوگل یا نقطهٔ آبی Maps را پاک نمی‌کند. [راهنما](docs/Maps-Location-Recovery.fa.md)
- **[شبیه‌سازی موقعیت GPS](docs/GPS-Spoofing.fa.md)** — پیش‌فرض خاموش است. در تنظیمات عمومی می‌توانید موقعیت تقریبی خروجی VPN را برای مرورگر موقت و گیرنده‌های محلی NMEA فعال کنید. در لینوکس امکان تنظیم جداگانهٔ GeoClue هم وجود دارد. خاموش کردن گزینه اتصال VPN را قطع نمی‌کند. [گزارش آزمون](docs/GPS-Verification.md)

## پروتکل‌ها

| دسته | پشتیبانی |
| --- | --- |
| Outbound | VLESS · VMess · Trojan · Shadowsocks · Hysteria · Hysteria2 · TUIC · AnyTLS · ShadowTLS · SOCKS · HTTP · SSH · Snell · Naive · Tailcat · Juicity · TrustTunnel · Sudoku · Mieru · ShadowQUIC · DNSTT · MasterDNS · GooseRelay · Soar · Call · Bond |
| Endpoint | WireGuard · AmneziaWG · Tailscale · OpenConnect · OpenVPN · IKEv2 · SSTP · MASQUE |
| Psiphon | Psiphon (free, exit-country select, proxy chaining) |
| Tor | Tor (bundled daemon, exit country, obfs4/snowflake/webtunnel bridges, server/Aether/Psiphon chaining) |
| ترنسپورت | Raw (TCP) · WebSocket · HTTP · HTTPUpgrade · gRPC (custom path) · QUIC · XHTTP (Xray) · mKCP · XDrive · FinalMask · Multiplex (smux/yamux/h2mux/RMUX) · Shadowsocks obfs-local |
| Xray | XHTTP، FinalMask، mKCP، Raw، XDrive، مسیر سفارشی gRPC و رمزگذاری VLESS برای سرورهای سازگار با Xray، از طریق هسته Hiddify (x-ray, sing-box) |
| امنیت | TLS · REALITY · اثر انگشت uTLS |
| هسته‌های داخلی | Hiddify (x-ray, sing-box) 6.2.1 (پروکسی) · Aether 2.5.0 (Cloudflare WARP) · Psiphon Core v2.0.44 |

## دانلود

| سکو | بسته‌ها |
| --- | --- |
| ویندوز x64 | `Veloce-windows-setup.exe`، `Veloce-windows-portable.zip` |
| ویندوز x86 | `Veloce-windows-x86-setup.exe`، `Veloce-windows-x86-portable.zip` |
| لینوکس x86_64 | `Veloce-linux-x86_64.deb`، `Veloce-linux-x86_64.rpm`، `Veloce-linux-x86_64.AppImage`، `Veloce-linux.tar.gz` |
| macOS اینتل + Apple Silicon | `Veloce-macos-universal.dmg`، `Veloce-macos-universal.zip` |

برای ویندوز ۱۰ نسخهٔ ۳۲ بیتی، بستهٔ x86 را همراه WebView2 استفاده کنید. در این نسخه به‌دلیل نبود Cronet برای ویندوز ۳۲ بیتی، NaiveProxy در دسترس نیست. [راهنمای نصب و آزمون](docs/Windows-x86.fa.md)

هر ریلیز `SHA256SUMS.txt` هم دارد؛ سورس‌کد از آرشیو تگ‌های گیت‌هاب در دسترس است و زیپ سورس جداگانه منتشر نمی‌شود. ویندوز به WebView2، لینوکس به WebKitGTK 4.1 و
GTK 3 و macOS به نسخهٔ 11.0 یا بالاتر نیاز دارد. راهنمای گام‌به‌گام نصب، به‌روزرسانی و حذف همهٔ بسته‌ها — از جمله چک‌باکس
**Create desktop shortcut** در نصب‌کنندهٔ ویندوز، نکته‌های `chmod +x` و FUSE برای AppImage و Gatekeeper در macOS — در
[docs/Installation.md](docs/Installation.md) آمده است.

## ساخت از سورس

Rust پایدار (1.88+)، Node.js 24، پایتون 3.11+ و [پیش‌نیازهای Tauri 2](https://v2.tauri.app/start/prerequisites/)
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

## مشارکت کنندگان

[![Contributors](https://contrib.rocks/image?repo=frank-vpl/Veloce-Desktop)](https://github.com/frank-vpl/Veloce-Desktop/graphs/contributors)

## مجوز

GPL-3.0-only — فایل [LICENSE](LICENSE). مجوز اجزای شخص ثالث، از جمله هسته‌های Hiddify (x-ray, sing-box) و Aether، در
[licenses/README.md](licenses/README.md) آمده است.
