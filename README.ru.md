<div align="center">

[English](README.md) · [فارسی](README.fa.md) · [中文](README.zh.md) · [Русский](README.ru.md)

<img src="public/veloce.svg" width="112" alt="Логотип Veloce" />

# Veloce Desktop

**Быстрый современный VPN-клиент для Windows, Linux и macOS на ядрах Hiddify (x-ray, sing-box), Aether (WARP), Psiphon и Tor.**

[![Latest release](https://img.shields.io/github/v/release/frank-vpl/Veloce-Desktop?style=for-the-badge&label=Latest%20release&color=6d5df6)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/frank-vpl/Veloce-Desktop/total?style=for-the-badge&label=Downloads&color=00b894)](https://github.com/frank-vpl/Veloce-Desktop/releases)
[![Windows](https://img.shields.io/badge/Windows-x64-0078d4?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![Linux](https://img.shields.io/badge/Linux-x86__64-fcc624?style=for-the-badge&logo=linux&logoColor=black)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![macOS](https://img.shields.io/badge/macOS-Universal-000000?style=for-the-badge&logo=apple&logoColor=white)](https://github.com/frank-vpl/Veloce-Desktop/releases/latest)
[![License](https://img.shields.io/badge/License-GPL--3.0-blue?style=for-the-badge)](LICENSE)

[Скачать](https://github.com/frank-vpl/Veloce-Desktop/releases/latest) · [Изменения](CHANGELOG.md) · [Документация](docs/README.md) · [Возможности](#возможности) · [Протоколы](#протоколы) · [Сборка из исходников](#сборка-из-исходников) · [Разработчик](#разработчик) · [Версия для Android](https://github.com/frank-vpl/Veloce)

</div>

---

## Обзор

Veloce Desktop — настольный спутник [Veloce для Android](https://github.com/frank-vpl/Veloce).
Собран на **Tauri 2 + Rust** с интерфейсом **React 19 + TypeScript** и запускает
[ядро Hiddify (x-ray, sing-box)](https://github.com/hiddify/hiddify-core) **v6.2.1** в отдельном рабочем процессе
и встроенное [ядро Aether](https://github.com/CluvexStudio/Aether) **v2.5.0** для профилей
Cloudflare WARP, ядро Psiphon и встроенное ядро Tor **0.4.9.18** (официальный демон Tor,
expert bundle) для профилей Tor. Отдельная установка ядер не нужна: все ядра входят в пакеты.

> **Статус:** версия **0.3.21** опубликована в GitHub Releases. Сборки Windows не подписаны,
> сборки macOS подписаны ad-hoc и не нотаризованы.

## Возможности

- **Встроенные ядра Hiddify (x-ray, sing-box) v6.2.1 и Aether v2.5.0** — скачиваются при сборке и проверяются по SHA-256
- **Профили Aether WARP** — Добавить профиль → Aether: подключение к Cloudflare WARP без сервера и файла конфигурации; ядро Aether регистрирует бесплатную личность и ищет шлюз (MASQUE / WireGuard / Gool / Gool classic / MASQUE-in-MASQUE), редактирование кнопкой-карандашом
- **Бесплатный Psiphon + цепочки** — официальное [туннельное ядро Psiphon](https://github.com/psiphon-labs/psiphon-tunnel-core) (GPL-3.0) работает внутри встроенного ядра Aether; цепочка выбирается только в профиле Psiphon (Добавить профиль → Psiphon или его карандаш) — любая конфигурация (все протоколы) или Aether за Psiphon или перед ним, либо только Psiphon, для сетей, где одна сторона заблокирована, с выбором региона выхода; при подключении о Psiphon не спрашивают
- **Подписки и импорт** — URL подписки, ссылки, QR-изображение и импорт файла, который определяет WireGuard/AmneziaWG `.conf`, OpenVPN `.ovpn`, ссылки `.txt`, JSON sing-box, Clash YAML, Base64 и SIP008 по содержимому, независимо от расширения; `Ctrl/Cmd+N`; серверы с одинаковым именем показываются только с исходным именем, без добавленных номеров, а список серверов открывается на подписке выбранной конфигурации
- **Локальные подписки** — на странице профилей (источников) кнопка только **Новая подписка**: **Локальный** создаёт именованную группу без URL (добавляйте конфигурации по одной или списком и выбирайте группу при добавлении локальной конфигурации), а **Внешняя ссылка** открывает добавление профиля с предустановленным типом URL
- **VPN-протоколы** — WireGuard, AmneziaWG, OpenConnect, OpenVPN, IKEv2, SSTP, пользовательский MASQUE sing-box (CONNECT-IP, не Aether WARP) и Tailscale работают внутри ядра Hiddify (x-ray, sing-box) (Добавить профиль → VPN), с ручными формами, редактированием карандашом и удалением с подтверждением, а также импортом `.ovpn` — файл с `auth-user-pass` без учётных данных импортируется как есть, а Veloce спрашивает имя пользователя и пароль при подключении (позже меняются карандашом); без дополнительного бинарника. Состоянием Tailscale управляет приложение
- **Профили Tor** — Добавить профиль → Tor: только Tor, Tor → сервер, сервер → Tor или Aether (WARP) → Tor, с выбором страны выхода и строками мостов (обычные, obfs4, snowflake, meek_lite и webtunnel через встроенный транспорт lyrebird), редактирование карандашом. Официальный демон Tor (expert bundle, Tor 0.4.9.18) входит в поставку и управляется исходящим tor ядра Hiddify (x-ray, sing-box); Aether после Tor не предлагается, при подключении о цепочке не спрашивают. Мосты необязательны: если Tor фильтруется в вашей сети, бесплатные строки мостов можно получить у Telegram-бота проекта Tor [@GetBridgesBot](https://t.me/GetBridgesBot) (или кнопка **Открыть @GetBridgesBot в Telegram** в форме Tor) и вставить в профиль Tor или получить автоматически в профиле Tor с bridges.torproject.org (BridgeDB): выберите обычный мост, obfs4 или WebTunnel, включите или выключите IPv6 и нажмите **Получить мосты** — полученные строки проверяются, очищаются от дублей и добавляются в профиль. BridgeDB иногда просит капчу, и Veloce никогда её не обходит: тогда нажмите **Открыть BridgeDB**, решите капчу там, скопируйте строки и используйте **Вставить мосты из буфера обмена** (snowflake/meek_lite остаются ручной вставкой)
- **Ручное добавление и редактирование** — полная форма: 27 типов outbound и 8 типов endpoint, включая отдельную форму WireGuard; у каждой строки сервера есть карандаш, редактирующий любой протокол (VLESS, WireGuard, …) на месте с сохранением выбора, избранного и группы, и там же можно удалить эту конфигурацию после подтверждения
- **Три теста задержки** — URL-тест (по умолчанию; тёплая унифицированная задержка, как в Android/Hiddify — запрос выполняется дважды по одному соединению, показывается только второй), TCP и ICMP, выбор в настройках; у WireGuard, OpenConnect, OpenVPN, IKEv2, SSTP, MASQUE, Tailscale и Tor нет теста задержки ни в одном режиме (нет кнопки теста в их строках, а «Тест всех» их пропускает); тесты по умолчанию измеряют 32 сервера одновременно (Настройки → Реальная задержка, выпадающий список 1–32); обзор после подключения показывает пинг текущего конфига, если у него есть тест задержки — нажмите на задержку, чтобы измерить снова
- **Режимы службы VPN / Системный прокси / Proxy** — VPN (TUN, по умолчанию) направляет весь трафик и требует прав администратора; Системный прокси задаёт прокси ОС; Proxy только обслуживает локальный SOCKS5/HTTP-вход на пользовательском сохраняемом порту (по умолчанию 10808). Настройки сбрасываются к значениям по умолчанию с подтверждением, без удаления серверов и профилей
- **Региональная маршрутизация** — Иран, Китай, Россия, Афганистан, Индонезия, Турция, Бразилия и «Другие»; Выкл / Авто / Своя, независимые GeoSite и GeoIP, наборы правил в комплекте
- **Прокси по процессам** — включение/исключение по имени исполняемого файла в режиме TUN
- **Пользовательские правила маршрутизации** — упорядоченные правила домен/IP/CIDR/порт/процесс → прокси/прямое/блокировка, включение каждой, до региональной маршрутизации, с добавлением/редактированием/удалением/порядком
- **Маршрут WebRTC** — Настройки → Сеть: **Через прокси** (по умолчанию, WebRTC/STUN идёт через выбранный сервер/цепочку), **Напрямую (в обход)** или **Блокировать** (отклонение), по распознанным протоколам STUN/DTLS и портам STUN/TURN, до пользовательских/региональных/раздельных правил; в режиме VPN (TUN) на Windows, Linux и macOS межсетевой экран также блокирует WebRTC браузера, пытающийся обойти туннель (STUN с физического адаптера); в режиме системного прокси приложения, игнорирующие прокси ОС, не охватываются
- **Общий доступ в LAN/Wi-Fi** — протокол mixed/SOCKS5/HTTP, пользовательский порт, выбор привязки, необязательная аутентификация, LAN IP, копирование ссылки и QR, живой старт/стоп и статус
- **Местоположение выхода** — карточка сервера на главной показывает флаг и город/страну выхода (ipwho.is, при ошибке freeipapi.com, через туннель/прокси; первая попытка через 2 секунды после подключения, до 5 попыток, иначе только значок глобуса; получив результат, он сохраняется на всё соединение — переключение вкладок, список серверов и смена фокуса окна не перезагружают его, сброс только при отключении или смене сервера)
- **Зашифрованное хранилище** — AES-GCM, необязательный пароль Argon2id
- **7 языков интерфейса** — английский, персидский, арабский, китайский, русский, немецкий, турецкий; RTL для персидского и арабского
- **Трей, автозапуск и проверка обновлений**
- **Значок состояния подключения** — при подключении значок в трее (область уведомлений / строка меню) и на панели задач/окне показывает цветную точку по режиму службы (зелёная VPN/TUN, голубая системный прокси, фиолетовая Proxy), а подсказка трея называет режим; при отключении возвращается обычный значок (macOS: меняется значок строки меню, Dock сохраняет значок приложения)

## Протоколы

| Категория | Поддержка |
| --- | --- |
| Outbound | VLESS · VMess · Trojan · Shadowsocks · Hysteria · Hysteria2 · TUIC · AnyTLS · ShadowTLS · SOCKS · HTTP · SSH · Snell · Naive · Tailcat · Juicity · TrustTunnel · Sudoku · Mieru · ShadowQUIC · DNSTT · MasterDNS · GooseRelay · Soar · Call · Bond |
| Endpoint | WireGuard · AmneziaWG · Tailscale · OpenConnect · OpenVPN · IKEv2 · SSTP · MASQUE |
| Psiphon | Psiphon (free, exit-country select, proxy chaining) |
| Tor | Tor (bundled daemon, exit country, obfs4/snowflake/webtunnel bridges, server/Aether chaining) |
| Транспорты | Raw (TCP) · WebSocket · HTTP · HTTPUpgrade · gRPC (custom path) · QUIC · XHTTP (Xray) · mKCP · XDrive · FinalMask · Multiplex (smux/yamux/h2mux/RMUX) · Shadowsocks obfs-local |
| Xray | XHTTP, FinalMask, mKCP, Raw, XDrive, пользовательские пути gRPC и шифрование VLESS для Xray-совместимых серверов через ядро Hiddify (x-ray, sing-box) |
| Безопасность | TLS · REALITY · отпечаток uTLS |
| Встроенные ядра | Hiddify (x-ray, sing-box) v6.2.1 (прокси) · Aether v2.5.0 (Cloudflare WARP) · Psiphon Core v2.0.44 |

## Скачать

| Платформа | Пакеты |
| --- | --- |
| Windows x64 | `Veloce-windows-setup.exe`, `Veloce-windows-portable.zip` |
| Linux x86_64 | `Veloce-linux-x86_64.deb`, `Veloce-linux-x86_64.rpm`, `Veloce-linux-x86_64.AppImage`, `Veloce-linux.tar.gz` |
| macOS Intel + Apple Silicon | `Veloce-macos-universal.dmg`, `Veloce-macos-universal.zip` |

Каждый релиз также содержит `SHA256SUMS.txt`; исходный код доступен в архивах тегов GitHub, отдельный ZIP с исходниками не публикуется. Windows требует WebView2,
Linux — WebKitGTK 4.1 и GTK 3, macOS — 11.0 или новее. Пошаговые инструкции по установке, обновлению и удалению каждого пакета —
включая флажок **Create desktop shortcut** в установщике Windows, заметки о `chmod +x`/FUSE для AppImage и Gatekeeper в macOS —
находятся в [docs/Installation.md](docs/Installation.md).

## Сборка из исходников

Установите Rust stable (1.88+), Node.js 24, Python 3.11+ и
[предварительные требования Tauri 2](https://v2.tauri.app/start/prerequisites/).

```sh
npm ci
python3 scripts/core.py
npm run tauri dev
```

Подробности — в [документации](docs/README.md). Важные ограничения: некоторые программы
игнорируют системный прокси; после сбоя ядра нет постоянного системного kill switch на
файрволе; проверяйте маршрутизацию и DNS самостоятельно.

## Разработчик

**Hossein Pira** — Telegram: [@h3dev](https://t.me/h3dev) · почта:
[h3dev.pira@gmail.com](mailto:h3dev.pira@gmail.com) · GitHub:
[@frank-vpl](https://github.com/frank-vpl)

## Лицензия

GPL-3.0-only — см. [LICENSE](LICENSE). Лицензии сторонних компонентов, включая ядра Hiddify (x-ray, sing-box) и Aether, —
в [licenses/README.md](licenses/README.md).
