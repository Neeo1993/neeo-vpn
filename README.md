# Neeo VPN

[Русский](#русский) | [English](#english)

---

<a id="русский"></a>

## Русский

**Neeo VPN** — нативный VPN-клиент для **Windows (x64)** и **Android (7.0+, arm64-v8a)** с единым набором возможностей, гибкой маршрутизацией по правилам и удобным интерфейсом.

### Возможности

- **Поддержка современных протоколов**:
  - `VLESS` (Vision, REALITY, XHTTP + ECH, `fm`/`finalmask`, `vcn`/`pcs`)
  - `Hysteria2`, `TUIC`, `NaiveProxy`, `VMess`, `Trojan`, `Shadowsocks`
  - Импорт подписок в форматах Base64, plain-text и JSON-массивов `Xray-core`.
  - WireGuard пока не поддерживается. При импорте смешанной подписки клиент пропустит такие узлы и покажет предупреждение.
- **Управление подписками и серверами**:
  - Импорт подписок по ссылке (поддержка заголовков `Profile-Title` и `Content-Disposition`), индивидуальное добавление, точечное обновление отдельной подписки и удаление источников.
  - Ручное добавление серверов по URI.
  - Группировка серверов по подпискам и отдельная группа **«Локальные подключения»** для ручных узлов и NaiveProxy, с возможностью сворачивания групп.
  - Потоковая проверка задержки (пинг) тремя методами (**CONNECT** по умолчанию, **TCP**, **ICMP**) — для всех серверов, отдельной группы или конкретного узла, с цветовой шкалой (`≤ 180 мс` — зелёный, `181–350 мс` — оранжевый, `> 350 мс` — красный).
  - Кэширование списка узлов и автоматическое подключение к выбранному серверу при запуске.
- **Гибкая маршрутизация и наборы правил**:
  - Три режима работы: **PROXY** (весь трафик через VPN с настраиваемым Proxy DNS), **CONFIG** (маршрутизация по правилам) и **DIRECT** (прямое подключение).
  - Поддержка наборов правил `.conf` (формат Shadowrocket / Surge, включая `DST-PORT`) и дополнительных модулей (`.sgmodule` / `.conf`) с приоритетом модулей над базовым набором правил.
  - Визуальный конструктор правил (`RULE-SET` и пользовательские правила), редактор `[General]` и текстовый редактор набора правил.
  - Поддержка баз GeoLite2 (`Country.mmdb`, `Country-asn.mmdb`), защита от тихого изменения `FINAL`, неизменяемое хранилище правил с безопасным откатом и раздельное туннелирование (Split Tunneling).
  - Автовосстановление соединения с тем же сервером включено по умолчанию. Его можно отключить в настройках. Ручное отключение прекращает попытки восстановления.
  - Настраиваемое автообновление подписок, наборов правил и баз GeoLite2 (с фолбэком загрузки через активный VPN).
- **Безопасность, диагностика и приватность**:
  - Криптографически подписанные обновления (Ed25519 + SHA-256) из GitHub Releases.
  - Политика HTTPS по умолчанию для внешних источников с явным подтверждением HTTP-ссылок и редиректов.
  - Интерактивные логи в реальном времени с разделением по категориям (прокси-маршруты, DNS, ядро).
  - При ошибке подключения клиент показывает этап сбоя, подсказывает, что проверить, и открывает нужный раздел логов по кнопке.
  - Экспорт обезличенного debug-отчёта (ссылки на подписки, UUID, пароли и токены автоматически вырезаются).
- **Удобство и оформление**:
  - Светлая, тёмная и системная темы оформления.
  - Встроенная проверка и установка подписанных обновлений из GitHub Releases.
  - В Windows боковую панель можно свернуть до значков. Приложение запоминает выбор после перезапуска.
  - Быстрый доступ к поддержке (`@neeo_vpn_support_bot`) из бокового меню.
- **Особенности платформ**:
  - **Windows**: установщик `neeo-vpn-setup.exe` с регистрацией в системе и деинсталлятором, системный трей с цветовой индикацией статуса (зелёная / красная рамка) и быстрым подключением, автозапуск с Windows, сворачивание в трей, опциональные пресеты маршрутизации для РФ (`RU-NET`, `RU-NET allVPN`).
  - **Android**: нативное приложение `neeo-vpn-android-arm64.apk`, плитка быстрых настроек (Quick Settings Tile), постоянное уведомление в шторке с отображением режима, сервера и кнопкой подключения, автозапуск после перезагрузки и управление оптимизацией батареи.

### Структура приложения

1. **Главное** — подключение, список серверов, режим маршрутизации и проверка пинга. Нажмите «+ Добавить» и вставьте одну ссылку на подписку или сервер. Кнопки рядом с заголовком «Серверы» проверяют пинг всех серверов и обновляют все подписки. В заголовке группы можно проверить пинг, обновить только эту подписку, переименовать группу или удалить подписку. Чтобы вернуть исходное название, нажмите на карандаш и сохраните пустое поле. Ручной сервер удаляется из его строки.
2. **Правила** — выбор набора правил маршрутизации (`.conf`), редактирование правил и параметров `[General]` на отдельном экране и управление модулями (`.sgmodule` / `.conf`).
3. **Логи** — журналы работы прокси, DNS и ядра, активные соединения.
4. **Настройки** — оформление, автозапуск, подключение при запуске, обновления, выбор приложений для VPN, параметры сети и диагностика.

### Структура репозитория

```text
neeo-vpn/
├── core/                 # Общее ядро, парсеры, маршрутизация, пингер и встроенный UI
├── android/              # Нативный Android-клиент (Kotlin)
├── installer/windows/    # Установщик и деинсталлятор для Windows
├── assets/               # Логотип и иконки приложения
├── proto/                # Protobuf / gRPC-контракты
├── tools/                # Скрипты сборки и верификации подписанных релизов
└── docs/                 # Документация по архитектуре, требованиям и релизам
```

> Подробное описание архитектуры и инструкции по сборке находятся в [`AGENTS.md`](AGENTS.md) и [`docs/requirements_and_architecture.md`](docs/requirements_and_architecture.md).

### Установка

Скачайте актуальный релиз из раздела [Releases](https://github.com/Neeo1993/neeo-vpn/releases):
- **Windows (x64)**: `neeo-vpn-setup.exe`
- **Android (arm64-v8a)**: `neeo-vpn-android-arm64.apk`

### Лицензия

Проект распространяется под лицензией **GNU General Public License v2.0 (GPLv2)** — см. [`LICENSE`](LICENSE).

---

<a id="english"></a>

## English

**Neeo VPN** is a native VPN client for **Windows (x64)** and **Android (7.0+, arm64-v8a)** featuring unified functionality, flexible rule-based routing, and a clean native interface.

### Capabilities

- **Modern Protocol Support**:
  - `VLESS` (Vision, REALITY, XHTTP + ECH, `fm`/`finalmask`, `vcn`/`pcs`)
  - `Hysteria2`, `TUIC`, `NaiveProxy`, `VMess`, `Trojan`, `Shadowsocks`
  - Subscription import in Base64, plain-text, and `Xray-core` JSON array formats.
  - WireGuard is currently unsupported. The client skips WireGuard entries in mixed subscriptions and shows a warning.
- **Subscriptions & Server Management**:
  - Import subscriptions via URL (with `Profile-Title` and `Content-Disposition` support), individual add/remove actions, and per-subscription refresh.
  - Manual server addition via URI.
  - Automatic grouping by subscription plus a dedicated **Local Connections** group for manual nodes and NaiveProxy, with collapsible groups.
  - Streaming latency testing (ping) using three methods (**CONNECT** by default, **TCP**, **ICMP**) — for all servers, a single group, or an individual node, with color indicators (`≤ 180 ms` green, `181–350 ms` orange, `> 350 ms` red).
  - Node list caching and automatic connection to the selected server on startup.
- **Flexible Routing & Rule Sets**:
  - Three routing modes: **PROXY** (all traffic via VPN with configurable Proxy DNS), **CONFIG** (rule-based routing), and **DIRECT** (direct connection).
  - Support for `.conf` rule sets (Shadowrocket / Surge format, including `DST-PORT`) and additional modules (`.sgmodule` / `.conf`) with module priority over the base rule set.
  - Visual rule builder (`RULE-SET` and custom rules), `[General]` settings editor, and raw text rule set editor.
  - GeoLite2 database support (`Country.mmdb`, `Country-asn.mmdb`), protection against silent `FINAL` policy changes, immutable route storage with safe rollback, and Split Tunneling.
  - Automatic recovery uses the same server and is enabled by default. You can turn it off in Settings. Disconnecting manually cancels recovery.
  - Configurable auto-updates for subscriptions, rule sets, and GeoLite2 databases (with active VPN tunnel fallback).
- **Security, Diagnostics & Privacy**:
  - Cryptographically signed updates (Ed25519 + SHA-256) via GitHub Releases.
  - HTTPS-by-default policy for external sources with explicit user consent for plain HTTP URLs and redirects.
  - Live interactive logs separated by category (proxy routes, DNS, core).
  - When a connection fails, the client shows which step failed, suggests what to check, and offers a shortcut to the relevant logs.
  - Anonymized debug report export (subscription URLs, UUIDs, passwords, and tokens are automatically stripped).
- **Usability & Appearance**:
  - Light, dark, and system themes.
  - Built-in signed update check and installation from GitHub Releases.
  - On Windows, collapse the sidebar to icons. The app remembers your preference after a restart.
  - Quick support link (`@neeo_vpn_support_bot`) in the sidebar.
- **Platform-Specific Features**:
  - **Windows**: `neeo-vpn-setup.exe` installer with system registration and uninstaller, system tray icon with connection status indicator (green / red border) and quick connect menu, launch on Windows startup, minimize to tray, and optional RF routing presets (`RU-NET`, `RU-NET allVPN`).
  - **Android**: native `neeo-vpn-android-arm64.apk` app, Quick Settings Tile, persistent notification showing status, mode, active server, and a connect/disconnect button, auto-start on boot, and battery optimization management.

### Application Structure

The interface is organized into 4 main sections:

1. **Home** — connection toggle, server list, routing mode selector, and latency checks. Click "+ Add" to add a subscription or manual server URI. The icons beside Servers check latency for all servers and refresh all subscriptions. Each group header lets you check latency, refresh just that subscription, rename the group, or remove the subscription. To restore the original name, click the pencil and save an empty field. Remove a manual server from its row.
2. **Rules** — select a routing rule set (`.conf`), edit rules and `[General]` settings on a dedicated screen, and manage extra modules (`.sgmodule` / `.conf`).
3. **Logs** — viewing live Proxy, DNS, and Core logs, active connections, and exporting an anonymized debug report.
4. **Settings** — theme selection, autostart, auto-connect, signed updates, split tunneling / app picker, GeoLite2 databases, network options, and diagnostics.

### Repository Structure

```text
neeo-vpn/
├── core/                 # Shared core, parsers, routing, pinger, and built-in UI
├── android/              # Native Android client (Kotlin)
├── installer/windows/    # Windows installer and uninstaller
├── assets/               # Application logo and icons
├── proto/                # Protobuf / gRPC contracts
├── tools/                # Signed release build and verification scripts
└── docs/                 # Architecture, requirements, and release documentation
```

> For architecture details and build instructions, see [`AGENTS.md`](AGENTS.md) and [`docs/requirements_and_architecture.md`](docs/requirements_and_architecture.md).

### Installation

Download the latest release from [Releases](https://github.com/Neeo1993/neeo-vpn/releases):
- **Windows (x64)**: `neeo-vpn-setup.exe`
- **Android (arm64-v8a)**: `neeo-vpn-android-arm64.apk`

### License

Distributed under the **GNU General Public License v2.0 (GPLv2)** — see [`LICENSE`](LICENSE).
