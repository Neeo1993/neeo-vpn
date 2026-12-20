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
  - Смена режима маршрутизации, выбор и редактирование набора правил сохраняют адрес работающего сервера. Если адрес изменился в подписке, клиент использует новый адрес при следующем подключении.
  - Автовосстановление соединения с тем же сервером включено по умолчанию. Ручное отключение прекращает попытки. Восстановление можно выключить независимо от автоподключения при запуске. Во время разрыва VPN эта функция не блокирует трафик.
  - Настраиваемое автообновление подписок, наборов правил и баз GeoLite2. Для списков `RULE-SET` и баз MMDB предусмотрена резервная загрузка через активный VPN.
- **Безопасность, диагностика и приватность**:
  - Криптографически подписанные обновления (Ed25519 + SHA-256) из GitHub Releases.
  - Политика HTTPS по умолчанию для внешних источников с явным подтверждением HTTP-ссылок и редиректов.
  - Интерактивные логи в реальном времени с разделением по категориям (прокси-маршруты, DNS, ядро).
  - При ошибке подключения клиент показывает этап сбоя, подсказывает, что проверить, и открывает нужный раздел логов по кнопке.
  - В отчёте для поддержки скрываются ссылки на подписки, UUID, пароли и токены. Домены, IP-адреса, имена узлов и ответы DNS остаются видимыми. Проверьте отчёт перед отправкой.
- **Удобство и оформление**:
  - Светлая, тёмная и системная темы оформления; русский и английский язык интерфейса (автоопределение по системе или выбор вручную).
  - Встроенная проверка и установка подписанных обновлений из GitHub Releases.
  - В Windows боковую панель можно свернуть до значков. Приложение запоминает выбор после перезапуска.
  - Быстрый доступ к поддержке (`@neeo_vpn_support_bot`) из бокового меню.
- **Особенности платформ**:
  - **Windows**: установщик `neeo-vpn-setup.exe` с регистрацией в системе и деинсталлятором, системный трей с цветовой индикацией статуса (зелёная / красная рамка) и быстрым подключением, автозапуск с Windows, сворачивание в трей, опциональные пресеты маршрутизации для РФ (`RU-NET`, `RU-NET allVPN`).
  - **Android**: нативное приложение `neeo-vpn-android-arm64.apk`, плитка быстрых настроек (Quick Settings Tile), постоянное уведомление в шторке с отображением режима, сервера и кнопкой подключения, автозапуск после перезагрузки и управление оптимизацией батареи.

### AntiDPI для Windows · тестовая версия

При обновлении Neeo сохраняет совпадающие файлы WinDivert. Если Windows использует драйвер и требуется его замена, установщик подготовит обновление к следующей перезагрузке. VPN можно использовать сразу. Если появится подсказка, перезагрузите Windows перед включением AntiDPI. Установщик не перезагружает компьютер и не останавливает общую службу WinDivert.

На главной выберите VPN или AntiDPI. Для смены режима сначала отключитесь. AntiDPI работает без туннеля. В стандартном списке три сервиса — YouTube, Discord и Telegram. Обновление сохраняет изменённые и добавленные сервисы.

«Управлять стратегиями автоматически» включено по умолчанию. При запуске AntiDPI, раз в час и после смены сети Neeo проверяет сервисы, сохраняет результаты по сети и применяет рабочие варианты. На HTTPS проверяются отмеченные домены, на HTTP/3 — первый отмеченный домен. Быстрый подбор длится до четырёх минут. Затем Neeo проверяет оставшиеся варианты по одному в фоне и перепроверяет действующую стратегию перед заменой. Для Discord проверяется загрузка стандартного аватара с CDN. Если HTTPS работает, а соединение по HTTP/3 не установилось за отведённое время, статус HTTP/3 будет «Не подтверждён». На общий результат диагностики влияют только активные варианты.

Если выбранная стратегия работает, Neeo реже повторяет неудачные проверки на этой сети. После двух серий тайм-аутов всего каталога QUIC при рабочем HTTPS Neeo временно проверяет только прямое подключение и текущую стратегию QUIC. Ручная проверка охватывает весь каталог.

В «Стратегиях» можно начать полную проверку и посмотреть замеры по каждому сервису. Чтобы самому выбрать вариант, отключите автоматическое управление в настройках AntiDPI. Откройте сервис, выберите HTTPS или QUIC и нажмите «Применить» в строке стратегии. «Закрепить стратегию» сохраняет выбор для всех сетей. Можно изменить ресурсы сервиса и отдельно включить периодические проверки. При обновлении установок с ручными закреплениями или отключённым автоподбором остаётся ручное управление.

Включая контроль без обработки, доступны 58 вариантов TCP и 14 QUIC. Из [Flowseal 2.0.0](https://github.com/Flowseal/zapret-discord-youtube/releases/tag/2.0.0) взяты 45 вариантов TLS и 13 QUIC. Одинаковые правила объединены.

В режиме AntiDPI настройка «Голосовые вызовы» по умолчанию включена. Она помогает установить голосовое соединение в Discord и Telegram Desktop. Если вы уже отключили эту настройку, обновление оставит её выключенной. В браузерах для Discord обрабатываются только отдельные сигналы. Открытие страницы не подтверждает воспроизведение видео или звук в звонке. Проверьте их отдельно.

Помощь для VPN также включена по умолчанию. Она касается только внешнего TLS-соединения совместимого сервера sing-box и HTTPS-загрузки подписок. В режиме VPN клиент не запускает winws2. В «Настройках» обе функции можно отключить независимо.

При автоматическом выборе каждое новое подключение VPN начинается с обычного TLS. Если при установлении соединения произошёл обрыв или тайм-аут, клиент пробует доступные варианты с тем же сервером. Получив ответ, Neeo запоминает рабочий вариант для этой сети и сервера. Для подписки повторная попытка допустима только при сбое TLS до отправки HTTP-запроса. Явно закреплённая стратегия имеет приоритет.

Для приложения Telegram действуют отдельные правила по 11 сетям IPv4 и 5 сетям IPv6. На Windows они применяются к Telegram.exe, на Android 10 и новее — к распознанному приложению Telegram. При прямом подключении на порты TCP 80, 443 и 5222 Neeo разделяет начало первого сообщения. Проверка Telegram Web не подтверждает работу приложения.

На Windows и Android откройте «Логи» → «Выгрузить AntiDPI» сразу после воспроизведения проблемы. JSON содержит последние события текущего процесса, выбор стратегий и сохранённые результаты проверок без адресов сайтов и ссылок на подписки. На Windows в «Настройки» → «Логи и диагностика» → «Журнал AntiDPI» доступна кнопка «Проверить и скачать» для свежих проб. На Android системное меню позволяет выбрать, куда отправить файл.

Для дополнительной проверки воспроизведения на Windows можно запустить `Test-Neeo.cmd` из соответствующего комплекта. В стандартном профиле YouTube приложение проверяет загрузку миниатюры, а скрипт дополнительно запрашивает первые 64 КиБ видео [Big Buck Bunny](https://www.youtube.com/watch?v=YE7VzlLtp-4). Если прямую загрузку подтвердить нельзя, скрипт может открыть отдельное окно YouTube без звука на срок до 25 секунд. Окно использует временный профиль WebView2. Его можно закрыть, чтобы пропустить воспроизведение. Успешная проба не гарантирует плавного воспроизведения. [Описание проверок и отчёта](docs/testing.md#диагностика-windows) приведено в руководстве по тестированию.

### AntiDPI для Android · тестовая версия

На главной отключите VPN, выберите AntiDPI и разрешите Android создать локальное VPN-подключение. Root, подписка и удалённый VPN-сервер для этого режима не нужны. Android показывает значок VPN. Одновременно запустить другой VPN в этом профиле нельзя.

Для YouTube, Discord и Telegram Web клиент отдельно выбирает стратегии HTTPS и HTTP/3. Доступны от 47 до 53 вариантов TCP и 8 UDP, включая прямое соединение в каждой группе. По методам [ByeDPI](https://github.com/hufrea/byedpi) и [ByeDPIAndroid](https://github.com/dovecoteescapee/ByeDPIAndroid) реализованы до 46 профилей TCP и 5 профилей QUIC без root. При запуске ядра локальная проверка определяет, доступны ли TCP Fake и Drop SACK. Совместимые варианты добавляются в автоподбор. Названия стратегий содержат источник, например ByeDPI или Flowseal. Откройте стратегию, чтобы посмотреть её параметры. Отдельный прокси не запускается. Из [Flowseal 2.0.0](https://github.com/Flowseal/zapret-discord-youtube/releases/tag/2.0.0) адаптированы три схемы деления начального сообщения TLS и два профиля QUIC. При включённом автоматическом управлении проверка идёт при запуске режима, раз в час и при смене сети. Если сервис стабильно доступен, быстрый проход завершается после шести вариантов TCP и трёх UDP. Остальные чередуются при следующих проверках. Результаты доступны в «Стратегиях». Отключите автоматическое управление, чтобы выбрать вариант вручную или изменить список ресурсов.

Для сравнения маршрутов включите AntiDPI, откройте «Логи» → «Диагностика Telegram» и нажмите «Начать проверку». Откройте Telegram и отправьте сообщение. Neeo ждёт новое подключение до минуты. Вернитесь в «Логи», оставаясь в той же сети. Для последнего замера нажмите «Отключить и сравнить» и подтвердите остановку AntiDPI. Режим останется выключенным. Нажмите «Выгрузить AntiDPI». В JSON сохраняется только последнее сравнение. Для сравнения двух сетей выгрузите отдельный отчёт в каждой. Таймауты сами по себе не доказывают блокировку.

В «Стратегиях» откройте Telegram. В блоке «Приложение Telegram» видны подключения по IPv4 и IPv6, ошибки и первые ответы. В разделе «Прошлые сеансы» и выгрузке AntiDPI остаются до 16 предыдущих непустых сеансов после смены сети и перезапуска режима. История хранится в памяти до очистки логов, истечения срока хранения или завершения процесса Neeo. Для распознанного приложения видны также подключения вне списка сетей, другие порты TCP, TLS/HTTP и UDP. При высокой нагрузке часть дополнительных проверок владельца пропускается.

На Android карточка сервиса отдельно показывает соединение с основным сайтом и результат проверки сохранённой стратегии. Telegram Web проверяет загрузку [WebA и WebK](https://telegram.org/apps) без авторизации. Успешная загрузка страницы и получение данных приложением сами по себе не подтверждают доставку сообщений.

Веб-проверка пробует до двух адресов IPv4 и двух IPv6. Если в первых двух раундах все варианты не смогли установить TCP-соединение с основным сайтом, автоматический перебор HTTPS для этого сервиса останавливается до следующей проверки. Выбор сохраняется. На автоматическую серию отводится до четырёх минут. При ручном запуске доступен весь каталог.

Для выбранных доменов обработка применяется к новым соединениям на TCP и UDP 443 при доступном имени сайта. Проверка HTTP/3 не переходит на TCP. Если сайт не поддерживает HTTP/3, ориентируйтесь на результат HTTPS.

«Голосовые вызовы» включены по умолчанию. На Android 10 и новее Neeo помогает установить звонок, когда распознаёт приложение Discord или Telegram и служебный пакет UDP. Если владельца соединения определить нельзя, UDP проходит без изменений. Звук в обе стороны и воспроизведение видео проверяйте отдельно. В режиме VPN доступны помощь при установке совместимых TLS-соединений и обновление подписок по HTTPS.

### Структура приложения

1. **Главное** — подключение, список серверов, режим маршрутизации и проверка пинга. Нажмите «+ Добавить» и вставьте одну ссылку на подписку или сервер. Кнопки рядом с заголовком «Серверы» проверяют пинг всех серверов и обновляют все подписки. В заголовке группы можно проверить пинг, обновить только эту подписку, переименовать группу или удалить подписку. Чтобы вернуть исходное название, нажмите на карандаш и сохраните пустое поле. Ручной сервер удаляется из его строки.
2. **Правила** — выбор набора правил маршрутизации (`.conf`), редактирование правил и параметров `[General]` на отдельном экране и управление модулями (`.sgmodule` / `.conf`).
3. **Логи** — журналы работы прокси, DNS и ядра, активные соединения.
4. **Настройки** — оформление, язык интерфейса, автозапуск, автоподключение, восстановление, обновления, выбор приложений для VPN, базы GeoLite2 и параметры сети. Отчёт для поддержки доступен в разделе «Логи и диагностика».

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

### Сторонние компоненты и благодарности

- **[zapret2 v1.0.9](https://github.com/bol-van/zapret2/releases/tag/v1.0.9)** — winws2, Lua и библиотека [Cygwin](https://cygwin.com/). Пакеты в Windows перехватывает [WinDivert](https://github.com/basil00/WinDivert).

Neeo VPN построен на базе открытых библиотек и проектов сообщества — спасибо их авторам и мейнтейнерам:

- **[sing-box](https://github.com/SagerNet/sing-box)** (`sing`, `sing-tun`) — универсальное прокси-ядро, маршрутизация и TUN-стек.
- **[Xray-core](https://github.com/XTLS/Xray-core)** — встроенный мост для `VLESS + XHTTP + ECH`.
- **[cronet-go](https://github.com/SagerNet/cronet-go)** и **[NaiveProxy](https://github.com/klzgrad/naiveproxy)** — реализация протокола NaiveProxy поверх Chromium Cronet (`libcronet`).
- **[Wintun](https://www.wintun.net/)** ([исходный код](https://git.zx2c4.com/wintun)) — сетевой TUN-драйвер уровня L3 для Windows.
- **[go-webview2](https://github.com/jchv/go-webview2)** — интеграция Microsoft Edge WebView2 для клиента, установщика и деинсталлятора Windows.
- **[maxminddb-golang](https://github.com/oschwald/maxminddb-golang)** — чтение баз GeoLite2 (`.mmdb`) для правил `GEOIP` и `IP-ASN`.
- **[miekg/dns](https://github.com/miekg/dns)** — работа с DNS в Go.
- **[go-winio](https://github.com/tailscale/go-winio)** — защищённый обмен между службой Windows и интерфейсом по Named Pipe.
- **[winres](https://github.com/tc-hib/winres)** — генерация и встраивание ресурсов и иконок Windows.
- **[P3TERX/GeoLite.mmdb](https://github.com/P3TERX/GeoLite.mmdb)** и **[Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip)** — публичные базы GeoLite2 Country и GeoLite2 ASN по умолчанию.
- **[AndroidX](https://developer.android.com/jetpack/androidx)** и иконки в стиле **[Lucide](https://lucide.dev/)** — нативная оболочка Android и графические элементы интерфейса.

### Поддержать разработку

Neeo VPN — бесплатный проект с открытым исходным кодом. Это абсолютно не обязательно, но если приложение оказалось полезным и вы желаете поблагодарить автора, можно поддержать разработку:

| Сеть | Адрес |
| --- | --- |
| **USDT (TON)** | `UQDLjbi_MfbXsfdAIfHU2lVsT_GNbHpzoroaH9VIx1_qAGem` |
| **USDT (TRC20)** | `TFQavtqzQeEeybX3iAfsnuX1aZBNoFqMhS` |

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
  - Changing the routing mode, selecting a rule set, or editing rules keeps the current server address. If the subscription updates that address, the client uses the new one on the next connection.
  - Automatic recovery uses the same server and is enabled by default. Disconnecting manually cancels recovery. You can disable recovery independently of auto-connect on launch. Recovery does not block traffic while the VPN is down.
  - Configurable automatic updates for subscriptions, rule sets, and GeoLite2 databases. Downloads of `RULE-SET` lists and MMDB databases can fall back to the active VPN.
- **Security, Diagnostics & Privacy**:
  - Cryptographically signed updates (Ed25519 + SHA-256) via GitHub Releases.
  - HTTPS-by-default policy for external sources with explicit user consent for plain HTTP URLs and redirects.
  - Live interactive logs separated by category (proxy routes, DNS, core).
  - When a connection fails, the client shows which step failed, suggests what to check, and offers a shortcut to the relevant logs.
  - Support reports mask subscription URLs, UUIDs, passwords, and tokens. Domains, IP addresses, node names, and DNS responses remain visible. Review the report before sharing it.
- **Usability & Appearance**:
  - Light, dark, and system themes; Russian and English UI localization (system auto-detection or manual switch).
  - Built-in signed update check and installation from GitHub Releases.
  - On Windows, collapse the sidebar to icons. The app remembers your preference after a restart.
  - Quick support link (`@neeo_vpn_support_bot`) in the sidebar.
- **Platform-Specific Features**:
  - **Windows**: `neeo-vpn-setup.exe` installer with system registration and uninstaller, system tray icon with connection status indicator (green / red border) and quick connect menu, launch on Windows startup, minimize to tray, and optional RF routing presets (`RU-NET`, `RU-NET allVPN`).
  - **Android**: native `neeo-vpn-android-arm64.apk` app, Quick Settings Tile, persistent notification showing status, mode, active server, and a connect/disconnect button, auto-start on boot, and battery optimization management.

### AntiDPI for Windows · test version

Neeo keeps identical WinDivert files during updates. If Windows is using the driver and it needs replacing, setup stages the update for the next restart. VPN is available immediately. If prompted, restart Windows before enabling AntiDPI. Setup does not restart the computer or stop the shared WinDivert service.

Select VPN or AntiDPI on Home. Disconnect before switching modes. AntiDPI works without a tunnel. The three default services are YouTube, Discord and Telegram. Updates preserve edited and custom services.

Manage strategies automatically is on by default. When AntiDPI starts, every hour and after a network change, Neeo checks services, saves results per network and applies working options. HTTPS tests cover all marked hosts. HTTP/3 tests use the first marked host. The initial check runs for up to four minutes. Neeo then tests remaining options one at a time in the background and retests the current strategy before switching. The Discord check downloads a default avatar from the CDN. When HTTPS works and the HTTP/3 handshake times out, HTTP/3 is marked Unconfirmed. Only active options affect the overall diagnostic result.

When the selected strategy works, Neeo retries repeated failures less often on that network. If all QUIC options time out twice in a row while HTTPS works, Neeo temporarily checks only the direct connection and the current QUIC strategy. Manual checks cover the full catalog.

Open Strategies to run a full check and see measurements by service. For manual selection, turn off automatic management in AntiDPI settings. Open a service, choose HTTPS or QUIC and click Apply next to a strategy. Pin strategy keeps it on all networks. You can edit service resources and enable periodic checks separately. Upgrades keep manual management for installations with existing pins or automatic selection turned off.

Including the untreated control, there are 58 TCP and 14 QUIC options. These include 45 TLS and 13 QUIC profiles from [Flowseal 2.0.0](https://github.com/Flowseal/zapret-discord-youtube/releases/tag/2.0.0), with duplicates merged.

The Voice calls option is on by default in AntiDPI mode. It handles call setup for Discord and Telegram Desktop. Upgrades keep your saved setting. Browser support covers only specific Discord signals. Loading the site cannot verify video playback or audio in calls. Check those separately.

VPN assistance is also on by default. It applies only to the outer TLS connection of compatible sing-box servers and HTTPS subscription downloads. VPN mode does not start winws2. You can turn off either feature independently in Settings.

In automatic mode, each new VPN session starts with standard TLS. If connection setup is reset or times out, the client tries available alternatives with the same server. Once it receives a response, Neeo remembers the working option for that network and server. A subscription download can retry only after a TLS failure before the HTTP request is sent. A manually pinned strategy takes priority.

The Telegram app has separate rules for 11 IPv4 and 5 IPv6 networks. They apply to Telegram.exe on Windows and to identified Telegram apps on Android 10 or later. For direct connections on TCP ports 80, 443 and 5222, Neeo splits the start of the first message. A successful Telegram Web test does not confirm that the app works.

On Windows and Android, open Logs → Export AntiDPI log immediately after reproducing the issue. The JSON file contains recent events from the current process, strategy selections and saved test results without site addresses or subscription URLs. On Windows, Settings → Logs and diagnostics → AntiDPI log offers Check and download for fresh probes. Android opens the system share sheet so you can choose where to send the file.

For an additional Windows playback check, you can run `Test-Neeo.cmd` from the matching test kit. In the default YouTube profile, the app checks a thumbnail, and the script also requests the first 64 KiB of [Big Buck Bunny](https://www.youtube.com/watch?v=YE7VzlLtp-4). If the direct download cannot be confirmed, the script may open a separate muted YouTube window for up to 25 seconds. The window uses a temporary WebView2 profile. Close it to skip playback. A successful probe does not guarantee smooth playback. The [testing guide](docs/testing.md#диагностика-windows) describes the checks and the report.

### AntiDPI for Android · test version

Disconnect the VPN on Home, select AntiDPI and allow Android to create a local VPN connection. This mode requires no root access, subscription or remote VPN server. Android shows a VPN icon. Another VPN cannot run concurrently in the same profile.

The client selects HTTPS and HTTP/3 strategies independently for YouTube, Discord and Telegram Web. There are 47 to 53 TCP and 8 UDP options, each group including a direct connection. Methods from [ByeDPI](https://github.com/hufrea/byedpi) and [ByeDPIAndroid](https://github.com/dovecoteescapee/ByeDPIAndroid) are adapted into up to 46 TCP and 5 QUIC presets without root. A local check when the core starts determines whether TCP Fake and Drop SACK are supported. Compatible presets enter automatic selection. Strategy names include their source, such as ByeDPI or Flowseal. Open a strategy to inspect its parameters. No separate proxy is started. Three TLS splitting patterns and two QUIC profiles are adapted from [Flowseal 2.0.0](https://github.com/Flowseal/zapret-discord-youtube/releases/tag/2.0.0). Automatic management runs checks at startup, hourly and on network changes. With stable service access, the quick pass stops after six TCP and three UDP options. Other presets rotate through subsequent checks. Open Strategies to view results. Disable automatic management to select a strategy manually or edit the list of resources.

To compare routes, enable AntiDPI, open Logs → Telegram diagnostics and tap Start check. Open Telegram and send a message. Neeo waits up to one minute for a fresh connection. Return to Logs on the same network. For the last measurement tap Disconnect and compare and confirm stopping AntiDPI. It will stay off. Tap Export AntiDPI log. The JSON includes only the latest comparison. Export a separate report for each network before switching. Timeouts alone do not prove blocking.

Open Telegram in Strategies. The Telegram app section shows IPv4 and IPv6 connections, errors and first replies. Previous sessions and the AntiDPI export retain up to 16 non-empty intervals across network changes and mode restarts. History stays in memory until logs are cleared, the retention period expires or the Neeo process exits. For identified Telegram apps, counters also cover destinations outside the configured ranges, other TCP ports, TLS/HTTP and UDP. Under heavy load some additional owner checks are skipped.

On Android each service shows connectivity to the primary site separately from validation of the saved strategy. Telegram Web checks [WebA and WebK](https://telegram.org/apps) without signing in. Loading a page or receiving data in the app does not verify message delivery.

A web check tries up to two IPv4 and two IPv6 addresses. If every candidate in the first two rounds fails to establish TCP to the primary site, automatic HTTPS selection pauses for that service until the next check. The current selection is kept. Each automatic sweep has a four-minute budget. Manual testing still covers the full catalog.

For selected domains, processing applies to new TCP and UDP connections on port 443 with a visible server name. The HTTP/3 check does not fall back to TCP. If a site does not support HTTP/3, refer to the HTTPS result.

Voice calls are enabled by default. On Android 10 and later, Neeo assists with call setup when it identifies a Discord or Telegram app and a matching UDP signaling packet. When the connection owner is unknown, UDP passes through unchanged. Check two-way audio and video playback separately. VPN mode supports assistance for compatible TLS connections and HTTPS subscription updates.

### Application Structure

The interface is organized into 4 main sections:

1. **Home** — connection toggle, server list, routing mode selector, and latency checks. Click "+ Add" to add a subscription or manual server URI. The icons beside Servers check latency for all servers and refresh all subscriptions. Each group header lets you check latency, refresh just that subscription, rename the group, or remove the subscription. To restore the original name, click the pencil and save an empty field. Remove a manual server from its row.
2. **Rules** — select a routing rule set (`.conf`), edit rules and `[General]` settings on a dedicated screen, and manage extra modules (`.sgmodule` / `.conf`).
3. **Logs** — live Proxy, DNS, and Core logs and active connections.
4. **Settings** — theme, interface language, autostart, auto-connect, recovery, updates, app selection, GeoLite2 databases, and network options. The support report is available under Logs and Diagnostics.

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

### Third-Party Components & Acknowledgments

- **[zapret2 v1.0.9](https://github.com/bol-van/zapret2/releases/tag/v1.0.9)** provides winws2, Lua and the [Cygwin](https://cygwin.com/) runtime. [WinDivert](https://github.com/basil00/WinDivert) handles packet interception on Windows.

Neeo VPN is built on top of open-source projects and community tools — many thanks to their authors and maintainers:

- **[sing-box](https://github.com/SagerNet/sing-box)** (`sing`, `sing-tun`) — universal proxy core, routing engine, and TUN stack.
- **[Xray-core](https://github.com/XTLS/Xray-core)** — embedded bridge for `VLESS + XHTTP + ECH`.
- **[cronet-go](https://github.com/SagerNet/cronet-go)** and **[NaiveProxy](https://github.com/klzgrad/naiveproxy)** — NaiveProxy outbound powered by Chromium Cronet (`libcronet`).
- **[Wintun](https://www.wintun.net/)** ([source](https://git.zx2c4.com/wintun)) — Layer 3 TUN driver for Windows.
- **[go-webview2](https://github.com/jchv/go-webview2)** — Microsoft Edge WebView2 bindings for the Windows client, installer, and uninstaller.
- **[maxminddb-golang](https://github.com/oschwald/maxminddb-golang)** — MaxMind DB (`.mmdb`) reader for `GEOIP` and `IP-ASN` rules.
- **[miekg/dns](https://github.com/miekg/dns)** — DNS library for Go.
- **[go-winio](https://github.com/tailscale/go-winio)** — Named Pipe IPC between the Windows Service and desktop UI.
- **[winres](https://github.com/tc-hib/winres)** — Windows resource and icon embedding.
- **[P3TERX/GeoLite.mmdb](https://github.com/P3TERX/GeoLite.mmdb)** and **[Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip)** — default public GeoLite2 Country and GeoLite2 ASN databases.
- **[AndroidX](https://developer.android.com/jetpack/androidx)** and **[Lucide](https://lucide.dev/)**-style icons — native Android shell and UI iconography.

### Support Development

Neeo VPN is free and open-source. Donations are completely optional, but if you find the app useful and wish to thank the author, you can support development:

| Network | Address |
| --- | --- |
| **USDT (TON)** | `UQDLjbi_MfbXsfdAIfHU2lVsT_GNbHpzoroaH9VIx1_qAGem` |
| **USDT (TRC20)** | `TFQavtqzQeEeybX3iAfsnuX1aZBNoFqMhS` |

### License

Distributed under the **GNU General Public License v2.0 (GPLv2)** — see [`LICENSE`](LICENSE).
