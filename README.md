# Neeo VPN

[Русский](#русский) | [English](#english)

---

<a id="русский"></a>

## Русский

**Neeo VPN** — нативный VPN-клиент для **Windows (x64)** и **Android (7.0+, arm64-v8a)** с единым набором возможностей, гибкой маршрутизацией по правилам и удобным интерфейсом.

### Возможности

- **Поддержка современных протоколов**:
  - `VLESS` (Vision, REALITY, XHTTP + ECH)
  - `Hysteria2`, `TUIC`, `NaiveProxy`, `VMess`, `Trojan`, `Shadowsocks`
  - WireGuard пока не поддерживается. При импорте смешанной подписки клиент пропустит такие узлы и покажет предупреждение.
- **Управление подписками и серверами**:
  - Импорт подписок по ссылке (Base64 и plain-text, поддержка заголовков `Profile-Title` и `Content-Disposition`).
  - Ручное добавление серверов по URI.
  - Группировка серверов по подпискам и отдельная группа **«Локальные подключения»** для ручных узлов и NaiveProxy, с возможностью сворачивания групп.
  - Проверка задержки (пинг) тремя методами (**TCP**, **ICMP**, **CONNECT**) — для всех серверов, отдельной группы или конкретного узла.
  - Кэширование списка узлов и автоматическое подключение к выбранному серверу при запуске.
- **Гибкая маршрутизация и профили конфигов**:
  - Три режима работы: **PROXY** (весь трафик через VPN), **CONFIG** (маршрутизация по правилам) и **DIRECT** (прямое подключение).
  - Поддержка профилей конфигов `.conf` (формат Shadowrocket / Surge) и дополнительных модулей (`.sgmodule` / `.conf`) с приоритетом модулей над базовым конфигом.
  - Визуальный конструктор правил (`RULE-SET` и пользовательские правила), редактор `[General]` и прямой текстовый редактор профиля.
  - Поддержка баз GeoLite2 (`Country.mmdb`, `Country-asn.mmdb`) и раздельного туннелирования (Split Tunneling).
  - Настраиваемое автообновление подписок, конфигов и баз GeoLite2.
- **Диагностика и приватность**:
  - Интерактивные логи в реальном времени с разделением по категориям (прокси-маршруты, DNS, ядро).
  - Экспорт обезличенного debug-отчёта (ссылки на подписки, UUID, пароли и токены автоматически вырезаются).
- **Удобство и оформление**:
  - Светлая, тёмная и системная темы оформления.
  - Встроенная проверка и установка обновлений из GitHub Releases.
  - Быстрый доступ к поддержке (`@neeo_vpn_support_bot`) из бокового меню.
- **Особенности платформ**:
  - **Windows**: установщик `neeo-vpn-setup.exe` с регистрацией в системе и деинсталлятором, системный трей с цветовой индикацией статуса (зелёная / красная рамка) и быстрым подключением, автозапуск с Windows, сворачивание в трей, опциональные пресеты маршрутизации для РФ (`RU-NET`, `RU-NET allVPN`).
  - **Android**: нативное приложение `neeo-vpn-android-arm64.apk`, плитка быстрых настроек (Quick Settings Tile), постоянное уведомление в шторке с отображением режима, сервера и кнопкой подключения, автозапуск после перезагрузки и управление оптимизацией батареи.

### Структура приложения

1. **Обзор** — подключение, список серверов, режим маршрутизации и проверка пинга. Нажмите «+ Добавить» и вставьте одну ссылку на подписку или сервер. Чтобы удалить подписку, нажмите корзину рядом с названием группы. Для ручного сервера корзина находится в его строке.
2. **Конфиги** — выбор профиля маршрутизации, редактирование правил и управление модулями.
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
└── docs/                 # Документация по архитектуре и требованиям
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
  - `VLESS` (Vision, REALITY, XHTTP + ECH)
  - `Hysteria2`, `TUIC`, `NaiveProxy`, `VMess`, `Trojan`, `Shadowsocks`
  - WireGuard is currently unsupported. The client skips WireGuard entries in mixed subscriptions and shows a warning.
- **Subscriptions & Server Management**:
  - Import subscriptions via URL (Base64 and plain-text, with `Profile-Title` and `Content-Disposition` support).
  - Manual server addition via URI.
  - Automatic grouping by subscription plus a dedicated **Local Connections** group for manual nodes and NaiveProxy, with collapsible groups.
  - Latency testing (ping) using three methods (**TCP**, **ICMP**, **CONNECT**) — for all servers, a single group, or an individual node.
  - Node list caching and automatic connection to the selected server on startup.
- **Flexible Routing & Config Profiles**:
  - Three routing modes: **PROXY** (all traffic via VPN), **CONFIG** (rule-based routing), and **DIRECT** (direct connection).
  - Support for `.conf` routing profiles (Shadowrocket / Surge format) and additional modules (`.sgmodule` / `.conf`) with module priority over the base config.
  - Visual rule builder (`RULE-SET` and custom rules), `[General]` settings editor, and raw text profile editor.
  - GeoLite2 database support (`Country.mmdb`, `Country-asn.mmdb`) and Split Tunneling.
  - Configurable auto-updates for subscriptions, configs, and GeoLite2 databases.
- **Diagnostics & Privacy**:
  - Live interactive logs separated by category (proxy routes, DNS, core).
  - Anonymized debug report export (subscription URLs, UUIDs, passwords, and tokens are automatically stripped).
- **Usability & Appearance**:
  - Light, dark, and system themes.
  - Built-in update check and installation from GitHub Releases.
  - Quick support link (`@neeo_vpn_support_bot`) in the sidebar.
- **Platform-Specific Features**:
  - **Windows**: `neeo-vpn-setup.exe` installer with system registration and uninstaller, system tray icon with connection status indicator (green / red border) and quick connect menu, launch on Windows startup, minimize to tray, and optional RF routing presets (`RU-NET`, `RU-NET allVPN`).
  - **Android**: native `neeo-vpn-android-arm64.apk` app, Quick Settings Tile, persistent notification showing status, mode, active server, and a connect/disconnect button, auto-start on boot, and battery optimization management.

### Application Structure

The interface is organized into 5 main sections:

1. **Overview** — connection toggle, routing mode selector (`PROXY` / `CONFIG` / `DIRECT`), active config and server, and quick server list.
2. **Servers** — adding and updating subscriptions, manual node entry, server grouping, collapsible groups, and latency checks.
3. **Configs** — managing routing profiles (`.conf`) and extra modules (`.sgmodule` / `.conf`), with a dedicated profile screen for editing rules and settings.
4. **Logs** — viewing Proxy, DNS, and Core logs, configuring retention, and exporting an anonymized debug report.
5. **Settings** — theme selection, default ping method, auto-connect, autostart, update checks, and platform-specific options.

### Repository Structure

```text
neeo-vpn/
├── core/                 # Shared core, parsers, routing, pinger, and built-in UI
├── android/              # Native Android client (Kotlin)
├── installer/windows/    # Windows installer and uninstaller
├── assets/               # Application logo and icons
├── proto/                # Protobuf / gRPC contracts
└── docs/                 # Architecture and requirements documentation
```

> For architecture details and build instructions, see [`AGENTS.md`](AGENTS.md) and [`docs/requirements_and_architecture.md`](docs/requirements_and_architecture.md).

### Installation

Download the latest release from [Releases](https://github.com/Neeo1993/neeo-vpn/releases):
- **Windows (x64)**: `neeo-vpn-setup.exe`
- **Android (arm64-v8a)**: `neeo-vpn-android-arm64.apk`

### License

Distributed under the **GNU General Public License v2.0 (GPLv2)** — see [`LICENSE`](LICENSE).
