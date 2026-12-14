# Neeo VPN

[Русский](#русский) | [English](#english)

---

<a id="русский"></a>

## Русский

**Neeo VPN** — VPN-клиент для **Windows (x64)** и **Android (7.0+, arm64-v8a)** с общим ядром на Go, встроенным интерфейсом и маршрутизацией по правилам.

README описывает текущую ветку. Список изменений опубликованных сборок доступен в [Releases](https://github.com/Neeo1993/neeo-vpn/releases).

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
  - Базы GeoLite2 Country и ASN, подтверждение изменения `FINAL`, возврат к предыдущему набору правил и раздельное туннелирование.
  - Автовосстановление соединения с тем же сервером включено по умолчанию. Ручное отключение прекращает попытки. Восстановление можно выключить независимо от автоподключения при запуске. Во время разрыва VPN эта функция не блокирует трафик.
  - Настраиваемое автообновление подписок, наборов правил и баз GeoLite2. Для списков `RULE-SET` и баз MMDB предусмотрена резервная загрузка через активный VPN.
- **Безопасность, диагностика и приватность**:
  - Криптографически подписанные обновления (Ed25519 + SHA-256) из GitHub Releases.
  - Политика HTTPS по умолчанию для внешних источников с явным подтверждением HTTP-ссылок и редиректов.
  - Интерактивные логи в реальном времени с разделением по категориям (прокси-маршруты, DNS, ядро).
  - При ошибке подключения клиент показывает этап сбоя, подсказывает, что проверить, и открывает нужный раздел логов по кнопке.
  - В отчёте для поддержки скрываются ссылки на подписки, UUID, пароли и токены. Домены, IP-адреса, имена узлов и ответы DNS остаются видимыми. Проверьте отчёт перед отправкой.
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
4. **Настройки** — оформление, автозапуск, автоподключение, восстановление, обновления, выбор приложений для VPN, базы GeoLite2 и параметры сети. Отчёт для поддержки доступен в разделе «Логи и диагностика».

### Структура репозитория

```text
neeo-vpn/
├── core/                 # Общее ядро, парсеры, маршрутизация, пингер и встроенный UI
├── android/              # Нативный Android-клиент (Kotlin)
├── installer/windows/    # Установщик и деинсталлятор для Windows
├── assets/               # Логотип и иконки приложения
├── proto/                # Схема Protobuf вне рабочего API клиентов
├── tools/                # Скрипты сборки и верификации подписанных релизов
└── docs/                 # Архитектура, тестирование и выпуск
```

Для разработчиков — [архитектура](docs/requirements_and_architecture.md), [инженерные правила](AGENTS.md), [тестирование](docs/testing.md), [сборка и выпуск](docs/releases.md).

### Установка

Скачайте актуальный релиз из раздела [Releases](https://github.com/Neeo1993/neeo-vpn/releases):
- **Windows (x64)**: `neeo-vpn-setup.exe`
- **Android (arm64-v8a)**: `neeo-vpn-android-arm64.apk`

### Лицензия

Проект распространяется под лицензией **GNU General Public License v2.0 (GPLv2)** — см. [`LICENSE`](LICENSE).

---

<a id="english"></a>

## English

**Neeo VPN** is a VPN client for **Windows (x64)** and **Android (7.0+, arm64-v8a)** with a shared Go core, an embedded interface, and rule-based routing.

This README describes the current branch. See [Releases](https://github.com/Neeo1993/neeo-vpn/releases) for changes in published builds.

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
  - GeoLite2 Country and ASN databases, confirmation of `FINAL` changes, rollback to the previous rule set, and split tunneling.
  - Automatic recovery uses the same server and is enabled by default. Disconnecting manually cancels recovery. You can disable recovery independently of auto-connect on launch. Recovery does not block traffic while the VPN is down.
  - Configurable automatic updates for subscriptions, rule sets, and GeoLite2 databases. Downloads of `RULE-SET` lists and MMDB databases can fall back to the active VPN.
- **Security, Diagnostics & Privacy**:
  - Cryptographically signed updates (Ed25519 + SHA-256) via GitHub Releases.
  - HTTPS-by-default policy for external sources with explicit user consent for plain HTTP URLs and redirects.
  - Live interactive logs separated by category (proxy routes, DNS, core).
  - When a connection fails, the client shows which step failed, suggests what to check, and offers a shortcut to the relevant logs.
  - Support reports mask subscription URLs, UUIDs, passwords, and tokens. Domains, IP addresses, node names, and DNS responses remain visible. Review the report before sharing it.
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
3. **Logs** — live Proxy, DNS, and Core logs and active connections.
4. **Settings** — theme, autostart, auto-connect, recovery, updates, app selection, GeoLite2 databases, and network options. The support report is available under Logs and Diagnostics.

### Repository Structure

```text
neeo-vpn/
├── core/                 # Shared core, parsers, routing, pinger, and built-in UI
├── android/              # Native Android client (Kotlin)
├── installer/windows/    # Windows installer and uninstaller
├── assets/               # Application logo and icons
├── proto/                # Protobuf schema outside the clients' runtime API
├── tools/                # Signed release build and verification scripts
└── docs/                 # Architecture, testing, and releases
```

Developer resources include [architecture](docs/requirements_and_architecture.md), [engineering guidelines](AGENTS.md), [testing](docs/testing.md), and [builds and releases](docs/releases.md).

### Installation

Download the latest release from [Releases](https://github.com/Neeo1993/neeo-vpn/releases):
- **Windows (x64)**: `neeo-vpn-setup.exe`
- **Android (arm64-v8a)**: `neeo-vpn-android-arm64.apk`

### License

Distributed under the **GNU General Public License v2.0 (GPLv2)** — see [`LICENSE`](LICENSE).
