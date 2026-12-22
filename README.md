# Neeo VPN

[Русский](#русский) | [English](#english)

---

<a id="русский"></a>

## Русский

**Neeo VPN** — VPN-клиент для **Windows (x64)** и **Android 7.0+ (телефоны, Android TV и Google TV на ARMv7/ARM64)** с общим ядром на Go, встроенным интерфейсом и маршрутизацией по правилам.

README описывает текущую ветку. Список изменений опубликованных сборок доступен в [Releases](https://github.com/Neeo1993/neeo-vpn/releases).

### Возможности

- **[Локальный режим AntiDPI](#antidpi-ru)** для Windows и Android с автоматическим подбором стратегий по сервисам и сетям.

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
  - **Android TV и Google TV**. Установите `neeo-vpn-android-tv.apk`. Обе версии Android поддерживают 32-битные и 64-битные ARM-устройства. Стрелки пульта перемещают фокус, OK выбирает действие, «Назад» закрывает диалог или возвращает на главный экран.
  - **Постоянный VPN в Android**. После первого успешного подключения на телефоне или ТВ Neeo один раз предложит открыть системные настройки VPN, если они доступны. Выберите Neeo VPN и включите «Постоянный VPN». После «Позже» повторно открыть системный раздел можно в настройках Neeo, на ТВ — через «Работа в фоне» → «Настроить». Блокировку соединений без VPN приложение не включает.
  - **Видео YouTube на Android и Android TV**. В «Настройки» → «AntiDPI» выберите «Автоматически», «Только TCP» или «Без ограничений». После смены режима перезапустите AntiDPI и YouTube. Если включено автоматическое управление, в авторежиме Neeo подбирает стратегии QUIC и TCP для видеосерверов отдельно от сайта и миниатюр. Подбор идёт во время загрузки. Устойчивый вариант для этой сети проверяется первым при следующем запуске. Стратегия меняется при новом соединении плеера. При повторных сбоях QUIC плеер может временно попробовать TCP. «Только TCP» отклоняет распознанные подключения QUIC к видеосерверам, «Без ограничений» оставляет выбор протокола плееру. Режим VPN эта настройка не меняет.
  - **Виджет телефона 2×2**. Добавьте на рабочий стол светлый или тёмный виджет Neeo VPN. Под логотипом показаны имя сервера и режим маршрутизации. Внизу расположены индикатор состояния и переключатель. На узкой сетке виджет сокращает текст статуса. Переключатель управляет выбранным подключением, нажатие на остальную область открывает приложение. При первом подключении подтвердите запрос Android. Имя сервера будет видно на рабочем столе.
  - **Автозапуск на ТВ** включён по умолчанию. При первом подключении подтвердите запрос Android на VPN. Для ранее сохранённой настройки приложение сохраняет ваш выбор. В разделе «Настройки» → «Работа в фоне» → «Настроить» доступны параметры энергосбережения, карточка приложения и, если прошивка позволяет, системные настройки VPN. Статус фоновой работы и режим энергосбережения показаны отдельно. Автозапуск Neeo не гарантирует постоянного подключения.
  - **Передача подписки или локального сервера на ТВ**. Подключите устройства к одной локальной сети. На ТВ откройте «Добавить» → «Получить с телефона по QR-коду». На телефоне нажмите ⋮ рядом с подпиской или локальным сервером → «Передать на ТВ», разрешите доступ к камере и отсканируйте код со своего ТВ. Сверьте домен подписки или тип сервера и подтвердите добавление. Отдельно переданный сервер NaiveProxy из подписки сохраняется на ТВ как локальная копия без автообновления из исходной подписки. Код действует две минуты. Ссылка с данными доступа передаётся по TLS напрямую между устройствами. Нужна доступность по локальному IPv4 без изоляции клиентов.

<a id="antidpi-ru"></a>

### AntiDPI (0.9.0)

В Neeo два режима. **VPN** подключается к выбранному серверу. **AntiDPI** обрабатывает соединения выбранных сервисов на устройстве. Для него не нужны подписка и удалённый сервер. Трафик идёт через вашего провайдера.

1. На главной отключитесь, выберите **AntiDPI** и нажмите кнопку подключения. На Android подтвердите системный запрос VPN.
2. Откройте YouTube, Discord или Telegram. Для этих трёх сервисов уже есть правила. При запуске режима, раз в час и после смены сети Neeo проверяет варианты и автоматически применяет подходящие для этой сети.
3. В **«Стратегиях»** откройте сервис. Для HTTPS по TCP и HTTP/3 по QUIC видны отдельные результаты. Если сайт не поддерживает HTTP/3, ориентируйтесь на HTTPS. Новые настройки применяются к новым соединениям.

**Ручной выбор.** Раскройте «Настройки» → AntiDPI и выключите «Управлять стратегиями автоматически». В «Стратегиях» откройте сервис и протокол, посмотрите параметры и замеры, нажмите «Применить» для текущей сети или «Закрепить стратегию» для всех сетей. Можно изменить список ресурсов, выбрать сайты для проверки, запустить полный тест и отдельно настроить периодические проверки. В автоматическом режиме ручное редактирование заблокировано, закрепления сохраняются. Обновление сохраняет ваши сервисы и настройки.

**Помощь при подключении VPN.** Опция «Использовать AntiDPI для VPN-соединения» включена по умолчанию. Она относится к внешнему TLS-соединению совместимых узлов sing-box и загрузке подписок по HTTPS. В автоматическом режиме Neeo начинает с обычного TLS. При обрыве или тайм-ауте на этапе подключения клиент пробует другие варианты с тем же сервером и запоминает рабочий вариант для этой сети. Ручное закрепление имеет приоритет при выключенном автоматическом управлении. Уже отправленный запрос подписки не повторяется. Эта настройка не меняет работу Xray, REALITY, ECH, NaiveProxy и QUIC-серверов.

#### Windows x64

Для локальной обработки Neeo использует winws2 и Lua из [zapret2](https://github.com/bol-van/zapret2) v1.0.9 и драйвер [WinDivert](https://github.com/basil00/WinDivert). В режиме VPN winws2 не запускается. В каталоге 58 вариантов TCP и 14 QUIC с учётом прямого подключения. Из [Flowseal / zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube) 2.0.0 взяты 45 профилей TLS и 13 QUIC после объединения одинаковых правил.

Быстрый подбор занимает до четырёх минут. При нехватке времени Neeo проверяет оставшиеся варианты по одному в фоне и перепроверяет действующую стратегию перед заменой. При рабочем HTTPS после двух серий тайм-аутов всего каталога QUIC клиент временно проверяет только прямое подключение и текущую стратегию QUIC. Ручной тест охватывает весь каталог.

Если во время автоматического подбора сеть ненадолго пропала, Neeo повторит проверку после двух стабильных опросов сети с интервалом в четыре секунды. Ручную проверку после обрыва можно запустить заново.

Перед остановкой службы установщик распаковывает новый комплект. Если замена файлов или запуск службы завершаются ошибкой, он пытается восстановить прежние файлы и вернуть работавшую службу. При обновлении установщик сохраняет совпадающие файлы WinDivert. Если Windows использует драйвер и требуется его замена, установщик подготовит обновление к следующей перезагрузке. VPN можно использовать сразу. Если появится подсказка, перезагрузите Windows перед включением AntiDPI. Установщик не перезагружает компьютер и не останавливает общую службу WinDivert.

#### Android ARMv7 / ARM64

Режим работает без root. Neeo использует локальный Android VpnService, поэтому система показывает значок VPN. Одновременно запустить другой VPN в этом профиле нельзя. Для выбранных доменов обработка применяется к новым соединениям TCP и UDP на порту 443, когда доступно имя сайта.

Доступны 47–53 варианта TCP и 8 UDP, включая прямое подключение. По методам [ByeDPI](https://github.com/hufrea/byedpi) и [ByeDPIAndroid](https://github.com/dovecoteescapee/ByeDPIAndroid) реализованы до 46 профилей TCP и 5 UDP. При запуске ядро проверяет поддержку TCP Fake и Drop SACK на устройстве. Из [Flowseal](https://github.com/Flowseal/zapret-discord-youtube) адаптированы три схемы деления начального сообщения TLS и два профиля QUIC. Отдельный прокси не запускается.

Автоматическая проверка занимает до четырёх минут. При стабильном доступе хватает шести вариантов HTTPS и трёх HTTP/3. Остальные чередуются в следующих сериях. Веб-проверка пробует до двух адресов IPv4 и двух IPv6. Если в обоих раундах все первые кандидаты не смогли установить TCP-соединение с основным сайтом, подбор HTTPS для этого сервиса приостанавливается до следующей серии. Выбор сохраняется, проверка QUIC продолжается.

#### Telegram, звонки и журнал

- **Telegram Web и приложение.** На Android Neeo проверяет загрузку [WebA и WebK](https://telegram.org/apps) без авторизации. Для Telegram.exe на Windows и распознанного приложения на Android 10+ действует отдельное правило для 11 подсетей IPv4 и 5 подсетей IPv6 на TCP 80, 443 и 5222. Обработка первого сообщения возможна после установления TCP-соединения. Если сеть не даёт установить его, веб-версия может работать, а приложение оставаться без связи.
- **Голосовые вызовы** включены по умолчанию. Neeo обрабатывает установление звонка в Discord и Telegram. На Android 10+ нужны распознанное приложение и служебный пакет UDP. В браузерах Windows поддерживаются отдельные сигналы Discord. Проверка миниатюры YouTube или аватара Discord не подтверждает воспроизведение видео или звук в звонке.
- **«Логи» → «Выгрузить AntiDPI»** сохраняет JSON на Windows или открывает меню отправки на Android. В отчёте есть события, выбранные стратегии и замеры без адресов сайтов и ссылок на подписки. Выгрузка не запускает новые проверки. На Android в «Стратегиях» → Telegram видны счётчики подключений и первых ответов по IPv4 и IPv6. До 16 прошлых непустых сеансов хранятся в памяти до очистки логов, истечения срока хранения или завершения процесса.
- На Windows для свежих проб откройте «Настройки» → «Логи и диагностика» → «Журнал AntiDPI» → «Проверить и скачать». Дополнительная [диагностика Windows](docs/testing.md#диагностика-windows) через `Test-Neeo.cmd` из соответствующего комплекта проверяет загрузку фрагмента видео и может открыть временное окно YouTube без звука на срок до 25 секунд.

### Структура приложения

1. **Главное** — выбор VPN или AntiDPI, подключение, список серверов, режим маршрутизации и проверка пинга. Нажмите «+ Добавить» и вставьте одну ссылку на подписку или сервер. Кнопки рядом с заголовком «Серверы» проверяют пинг всех серверов и обновляют все подписки. В заголовке группы можно проверить пинг, обновить только эту подписку, переименовать группу или удалить подписку. На телефоне пинг и обновление доступны сразу, а передача на ТВ, переименование и удаление находятся в меню ⋮ («Ещё»). Меню работает и у свёрнутой группы. Чтобы вернуть название из подписки, при переименовании сохраните пустое поле. Ручной сервер удаляется из его строки.
2. **Правила** — выбор набора правил маршрутизации (`.conf`), редактирование правил и параметров `[General]` на отдельном экране и управление модулями (`.sgmodule` / `.conf`).
3. **Стратегии** — выбор и проверка стратегий AntiDPI для каждого сервиса, настройка ресурсов и просмотр замеров.
4. **Логи** — журналы работы прокси, DNS и ядра, активные соединения и выгрузка отчёта AntiDPI.
5. **Настройки** — управление AntiDPI, оформление, язык интерфейса, автозапуск, автоподключение, восстановление, обновления, выбор приложений для VPN, базы GeoLite2 и параметры сети. Отчёт для поддержки доступен в разделе «Логи и диагностика».

### Структура репозитория

```text
neeo-vpn/
├── core/                 # Общее ядро, парсеры, маршрутизация, пингер и встроенный UI
├── android/              # Общая оболочка Kotlin и варианты phone и tv
├── installer/windows/    # Установщик и деинсталлятор для Windows
├── assets/               # Логотип и иконки приложения
├── proto/                # Схема Protobuf вне рабочего API клиентов
├── tools/                # Скрипты сборки и верификации подписанных релизов
└── docs/                 # Архитектура, тестирование и выпуск
```

Для разработчиков — [архитектура](docs/requirements_and_architecture.md), [инженерные правила](AGENTS.md), [тестирование](docs/testing.md), [сборка и выпуск](docs/releases.md).

### Установка

Выберите файл для своего устройства. В [Releases](https://github.com/Neeo1993/neeo-vpn/releases) доступны только опубликованные сборки. Состав старых выпусков может отличаться. Имена в последнем столбце относятся к [локальным тестовым сборкам](docs/releases.md#тестирование-на-основном-устройстве).

| Устройство | Файл релиза | Тестовая сборка |
| --- | --- | --- |
| Windows x64 | `neeo-vpn-setup.exe` | `neeo-vpn-setup-test.exe` |
| Телефон Android | `neeo-vpn-android-arm64.apk` | `neeo-vpn-android-phone-test.apk` |
| Android TV / Google TV | `neeo-vpn-android-tv.apk` | `neeo-vpn-android-tv-test.apk` |

Каждый APK текущей ветки содержит ARMv7 и ARM64. Имя `arm64` сохранено для обновления старых клиентов. У телефона и ТВ общий идентификатор приложения, поэтому для обновления поверх установленной версии выбирайте тот же вариант. Тестовые версии Android имеют вид `X.Y.Z.N`.

### Если на Android возникла проблема

- **«Нет связи с ядром»**. Оставьте приложение открытым. Кнопка подключения временно недоступна, пока Neeo заново запрашивает состояние. Если подключение изменилось в фоне, первое нажатие обновит кнопку. Сверьте её подпись перед следующим нажатием.
- **«Источник не ответил» при первом запуске**. Для встроенного набора правил Neeo один раз повторяет загрузку через секунду при временной сетевой ошибке. Если ошибка осталась, проверьте сеть и обновите нужный набор в разделе «Правила». Это сообщение само по себе не указывает на причину сбоя.
- **Телефон не видит ТВ при передаче**. VPN можно оставить включённым, если телефону доступен локальный адрес телевизора. Проверьте, что роутер разрешает обмен между устройствами. Если прошло две минуты, откройте новый QR-код на ТВ. Не отправляйте снимок кода в поддержку.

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
- **[ZXing](https://github.com/zxing/zxing)** формирует QR-код на ТВ, а **[ZXing Android Embedded](https://github.com/journeyapps/zxing-android-embedded)** сканирует его на телефоне.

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

**Neeo VPN** is a VPN client for **Windows (x64)** and **Android 7.0+ (phones, Android TV and Google TV on ARMv7/ARM64)** with a shared Go core, an embedded interface, and rule-based routing.

This README describes the current branch. See [Releases](https://github.com/Neeo1993/neeo-vpn/releases) for changes in published builds.

### Capabilities

- **[Local AntiDPI mode](#antidpi-en)** on Windows and Android with automatic strategy selection per service and network.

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
  - **Android TV and Google TV**. Install `neeo-vpn-android-tv.apk`. Both Android versions support 32-bit and 64-bit ARM devices. Use the D-pad to move focus, OK to select an action, and Back to close a dialog or return to Home.
  - **Android always-on VPN**. After the first successful VPN connection on a phone or TV, Neeo offers to open Android VPN settings once if available. Select Neeo VPN and enable Always-on VPN. If you choose Later, you can reopen the panel from Neeo settings. On TV, use Background activity → Configure. Neeo does not enable blocking connections without VPN.
  - **YouTube video on Android and Android TV**. Open Settings → AntiDPI and select Automatic, TCP only or Unrestricted. Restart AntiDPI and YouTube after changing modes. With automatic management enabled, Automatic mode selects QUIC and TCP strategies for video servers independently of the website and thumbnails. Neeo learns from ongoing downloads and tries the last sustained option for that network first on the next launch. Strategy changes apply to new player connections. Repeated QUIC stalls let the player try TCP temporarily. TCP only rejects detected QUIC connections to video servers. Unrestricted leaves the transport choice to the player. These settings do not affect VPN mode.
  - **2×2 phone widget**. Add the light or dark Neeo VPN widget to your home screen. The server name and routing mode appear below the logo. The status indicator and switch share the bottom row. Narrow grids use a shorter status label. Tap the switch to start or stop the selected connection. Tap anywhere else to open the app. Approve the Android prompt on first use. Your server name will be visible on the home screen.
  - **Start on device boot** defaults to on for TV. Approve the Android VPN request when you first connect. Existing preferences are preserved. Open Settings → Background activity → Configure to access battery optimization, app details and Android VPN settings if supported by the firmware. Background restrictions and power management are shown separately. Starting Neeo on boot does not guarantee a continuous VPN connection.
  - **Send a subscription or a local server to TV**. Connect both devices to the same local network. On your TV choose Add → Receive from phone via QR code. On your phone tap ⋮ next to a subscription or local server → Send to TV, allow camera access and scan the code on your own TV. Check the subscription domain or server protocol on the TV and confirm the import. Sending a single NaiveProxy server from a subscription creates a local copy on the TV without automatic updates from that subscription. The single-use code expires after two minutes. The link and credentials travel directly between devices over TLS. Local IPv4 connectivity without client isolation is required.

<a id="antidpi-en"></a>

### AntiDPI (0.9.0)

Neeo has two modes. **VPN** connects to a server you select. **AntiDPI** handles connections to selected services on your device. It needs no subscription or remote server. Traffic goes through your internet provider.

1. Disconnect on Home, select **AntiDPI** and connect. On Android, approve the system VPN prompt.
2. Open YouTube, Discord or Telegram. These three services have built-in rules. At startup, every hour and after a network change, Neeo checks the available options and automatically applies suitable strategies for that network.
3. Open a service in **Strategies**. Results are separate for HTTPS over TCP and HTTP/3 over QUIC. If the site does not support HTTP/3, use the HTTPS result. Changes apply to new connections.

**Manual selection.** Expand Settings → AntiDPI and turn off Manage strategies automatically. In Strategies, open a service and protocol, inspect the settings and measurements, then choose Apply for the current network or Pin strategy for all networks. You can edit resources, select sites to test, run a full check and configure periodic checks separately. Automatic management locks manual editing and retains your pins. Updates preserve your services and settings.

**VPN connection assistance.** Use AntiDPI for the VPN connection is on by default. It applies to the outer TLS connection of compatible sing-box servers and HTTPS subscription downloads. In automatic mode, Neeo starts with standard TLS. If connection setup is reset or times out, it tries alternatives with the same server and remembers a working option for that network. A manual pin takes priority when automatic management is off. It never replays a subscription request that has already been sent. This setting leaves Xray, REALITY, ECH, NaiveProxy and QUIC servers unchanged.

#### Windows x64

Local mode uses winws2 and Lua from [zapret2](https://github.com/bol-van/zapret2) v1.0.9 and the [WinDivert](https://github.com/basil00/WinDivert) driver. VPN mode does not start winws2. The catalog has 58 TCP and 14 QUIC options including direct connections. [Flowseal / zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube) 2.0.0 contributes 45 TLS and 13 QUIC profiles after merging identical rules.

Quick selection takes up to four minutes. If time runs out, Neeo checks the remaining options one at a time in the background and retests the current strategy before switching. If HTTPS works and the entire QUIC catalog times out twice in a row, Neeo temporarily checks only the direct connection and the current QUIC strategy. Manual tests cover the full catalog.

If the network drops during automatic selection, Neeo retries after two stable network checks four seconds apart. You can restart an interrupted manual check yourself.

Setup unpacks the new files before stopping the service. If file replacement or service startup fails, setup attempts to restore the previous files and restart a previously running service. Setup keeps identical WinDivert files. If Windows is using the driver and it needs replacing, setup stages the update for the next restart. VPN is available immediately. If prompted, restart Windows before enabling AntiDPI. Setup does not restart the computer or stop the shared WinDivert service.

#### Android ARMv7 / ARM64

No root access is required. Neeo uses a local Android VpnService, so the system shows a VPN icon. You cannot run a second VPN in the same profile at the same time. For selected domains, processing applies to new TCP and UDP connections on port 443 when the server name is visible.

There are 47–53 TCP and 8 UDP options including direct connections. Methods from [ByeDPI](https://github.com/hufrea/byedpi) and [ByeDPIAndroid](https://github.com/dovecoteescapee/ByeDPIAndroid) are adapted into up to 46 TCP and 5 UDP profiles. At startup the core checks device support for TCP Fake and Drop SACK. Three TLS splitting patterns and two QUIC profiles are adapted from [Flowseal](https://github.com/Flowseal/zapret-discord-youtube). No separate proxy is started.

Automatic checks take up to four minutes. With stable access, six HTTPS and three HTTP/3 options suffice. Other profiles rotate through subsequent checks. A web check tries up to two IPv4 and two IPv6 addresses. If every initial candidate fails to establish TCP to the primary site in both rounds, automatic HTTPS selection pauses for that service until the next sweep. The current choice is kept and QUIC checks continue.

#### Telegram, calls and logs

- **Telegram Web and the app.** On Android, Neeo checks [WebA and WebK](https://telegram.org/apps) without signing in. Telegram.exe on Windows and recognized Telegram apps on Android 10+ have a separate rule covering 11 IPv4 and 5 IPv6 subnets on TCP ports 80, 443 and 5222. First-message processing requires an established TCP connection. If the network prevents that connection, the web client may work while the app stays offline.
- **Voice calls** are enabled by default. Neeo handles call setup for Discord and Telegram. Android 10+ requires a recognized app and a matching UDP signaling packet. Windows browsers support specific Discord signals. A successful YouTube thumbnail or Discord avatar check cannot confirm video playback or audio in calls.
- **Logs → Export AntiDPI log** saves JSON on Windows or opens the Android share sheet. It includes events, selected strategies and measurements without site addresses or subscription URLs. Exporting does not trigger new checks. On Android, Strategies → Telegram shows connection and first-response counts for IPv4 and IPv6. Up to 16 previous non-empty sessions remain in memory until logs are cleared, the retention period expires or the process exits.
- For fresh Windows probes, open Settings → Logs and diagnostics → AntiDPI log → Check and download. Optional [Windows diagnostics](docs/testing.md#диагностика-windows) via `Test-Neeo.cmd` from the matching kit check a video fragment and may open a temporary muted YouTube window for up to 25 seconds.

### Application Structure

1. **Home** — VPN or AntiDPI mode, connection toggle, server list, routing mode selector, and latency checks. Click "+ Add" to add a subscription or manual server URI. The icons beside Servers check latency for all servers and refresh all subscriptions. Each group header lets you check latency, refresh just that subscription, rename the group, or remove the subscription. On phones, latency and refresh have dedicated buttons. Open ⋮ (More) to send to TV, rename or delete, even when the group is collapsed. To restore the subscription name, save an empty name when renaming. Remove a manual server from its row.
2. **Rules** — select a routing rule set (`.conf`), edit rules and `[General]` settings on a dedicated screen, and manage extra modules (`.sgmodule` / `.conf`).
3. **Strategies** — select and test AntiDPI strategies per service, edit resources and inspect measurements.
4. **Logs** — live Proxy, DNS, and Core logs, active connections and AntiDPI log export.
5. **Settings** — AntiDPI controls, theme, interface language, autostart, auto-connect, recovery, updates, app selection, GeoLite2 databases, and network options. The support report is available under Logs and Diagnostics.

### Repository Structure

```text
neeo-vpn/
├── core/                 # Shared core, parsers, routing, pinger, and built-in UI
├── android/              # Shared Kotlin host and phone and tv variants
├── installer/windows/    # Windows installer and uninstaller
├── assets/               # Application logo and icons
├── proto/                # Protobuf schema outside the clients' runtime API
├── tools/                # Signed release build and verification scripts
└── docs/                 # Architecture, testing, and releases
```

Developer resources include [architecture](docs/requirements_and_architecture.md), [engineering guidelines](AGENTS.md), [testing](docs/testing.md), and [builds and releases](docs/releases.md).

### Installation

Choose the file for your device. [Releases](https://github.com/Neeo1993/neeo-vpn/releases) lists published builds only. Older releases may contain different files. The last column shows the names used for [local test builds](docs/releases.md#тестирование-на-основном-устройстве).

| Device | Release file | Test build |
| --- | --- | --- |
| Windows x64 | `neeo-vpn-setup.exe` | `neeo-vpn-setup-test.exe` |
| Android phone | `neeo-vpn-android-arm64.apk` | `neeo-vpn-android-phone-test.apk` |
| Android TV / Google TV | `neeo-vpn-android-tv.apk` | `neeo-vpn-android-tv-test.apk` |

Each APK on this branch includes ARMv7 and ARM64. The phone APK keeps `arm64` in its name for compatibility with older updaters. The phone and TV variants share an application ID, so choose the same variant when updating an existing installation. Android test versions use the format `X.Y.Z.N`.

### Android troubleshooting

- **“No connection to core”**. Keep the app open. The connection button is temporarily disabled while Neeo requests a fresh status. If the connection changed in the background, the first tap updates the button. Check its label before tapping again.
- **“The source did not respond” on first launch**. For a transient network failure, Neeo retries the built-in rule set download once after one second. If the error persists, check your network and refresh the affected set under Rules. The message alone does not identify the cause.
- **The phone cannot reach the TV during transfer**. You can leave the VPN on if the phone can reach the TV’s local address. Check that the router allows devices to communicate. After two minutes, open a fresh QR code on the TV. Never send a screenshot of the code to support.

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
- **[ZXing](https://github.com/zxing/zxing)** generates the QR code on TV, and **[ZXing Android Embedded](https://github.com/journeyapps/zxing-android-embedded)** scans it on the phone.

### Support Development

Neeo VPN is free and open-source. Donations are completely optional, but if you find the app useful and wish to thank the author, you can support development:

| Network | Address |
| --- | --- |
| **USDT (TON)** | `UQDLjbi_MfbXsfdAIfHU2lVsT_GNbHpzoroaH9VIx1_qAGem` |
| **USDT (TRC20)** | `TFQavtqzQeEeybX3iAfsnuX1aZBNoFqMhS` |

### License

Distributed under the **GNU General Public License v2.0 (GPLv2)** — see [`LICENSE`](LICENSE).
