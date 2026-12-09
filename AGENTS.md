# AGENTS.md — Инженерное руководство Neeo VPN

Этот файл определяет архитектуру, критические инварианты, команды сборки и тестирования, правила UI/UX, гигиену безопасности и правила работы с Git для всех AI-агентов и разработчиков проекта **Neeo VPN**.

> **Язык документации**: этот файл (`AGENTS.md`) всегда ведётся и обновляется строго **на русском языке**.

## 1. Безопасность и гигиена репозитория

- **Никаких секретов в git**: никогда не коммитить реальные ссылки на подписки, VLESS UUID, пароли Hysteria2/NaiveProxy, приватные ключи, `*.jks`, `*.keystore`, `android/keystore.properties` или debug-логи с трафиком пользователя.
- **В git хранится только исходный код**: никогда не коммитить собранные бинарники (`*.exe`, `*.dll`, `*.gz`, `*.apk`, `*.so`, `dist/`, `bin/`). Собранные релизные файлы (`neeo-vpn-setup.exe` и `neeo-vpn-android-arm64.apk`) публикуются исключительно в GitHub Releases.
- Лицензия проекта: **GNU General Public License v2.0 (GPLv2)**.

## 2. Структура репозитория

- `core/` — кросс-платформенное Go-ядро (`module github.com/neeo-vpn/neeo-vpn/core`):
  - `cmd/neeo-service/` — основная точка входа десктопного клиента и CLI (`neeo-vpn.exe` на Windows).
  - `cmd/neeo-android/` — CGO-мост (`libneeocore.so`, `jni_bridge.c/h`, `platform_android.go`) для нативного Android-клиента.
  - `cmd/genicons/` — генератор иконок приложения, статусных иконок трея (зелёная рамка = подключено, красная = отключено) и Windows-ресурсов `.syso`.
  - `pkg/subparser/` — парсер подписок (Base64/plain, `Profile-Title`, RFC 5987 `Content-Disposition`) и URI узлов (`vless://`, `hysteria2://`, `naive+https://`, `naive+quic://`, `vmess://`, `trojan://`, `ss://`, `tuic://`, `wireguard://`).
  - `pkg/confparser/` — парсер Shadowrocket / Surge `.conf` и `.sgmodule` + объединитель с приоритетами (`модули > пользовательские правила > базовый .conf`).
  - `pkg/ruleset/` — конвертер `RULE-SET` в формат `sing-box` v3 JSON, дисковый кэш и экстракторы GeoLite2 MMDB (`Country.mmdb`, `Country-asn.mmdb`).
  - `pkg/compiler/` — компилятор активного узла + режима маршрутизации (`proxy` | `config` | `direct`) + объединённых правил в план для `sing-box` и встроенного `Xray-core` (включая `AndroidMode`).
  - `pkg/engine/` — двухъядерный оркестратор (`sing-box` + встроенный `Xray-core`), `LogBus` с разделением логов Proxy/DNS/Core и выделенным кольцевым буфером для Xray.
  - `pkg/pinger/` — тестер задержки узлов в трёх режимах (`tcp`, `icmp`, `connect`) с предварительным IPv4-резолвом и прямым ICMP для UDP-протоколов.
  - `pkg/runner/` — `Manager` (профили конфигов, группировка узлов, автоподключение при старте, фоновые планировщики автообновления, проверка и применение обновлений через GitHub Releases API, обезличивание debug-отчётов), служба Windows `NeeoVPNService` с защищённым Named Pipe IPC (`service_windows.go`), локальный HTTP API + встроенный WebView2/WebView UI (`webui.go`), клиентский UI-прокси без прав администратора, single-instance lock и системный трей (`desktop_windows.go`), автозапуск через Win32 Registry API (`autostart_windows.go`).
- `android/` — нативный Android-клиент на Kotlin (Android 7.0+, `arm64-v8a`): `NeeoApp`, `CoreRuntime`, `NeeoCoreBridge`, `NeeoVpnService`, `NeeoTileService`, `BootReceiver`, `MainActivity`.
- `installer/windows/` — нативный установщик Windows на WebView2 (`neeo-vpn-setup.exe`), пакет чистых Win32/COM-утилит (`winutil/`) и деинсталлятор (`installer/windows/uninstaller/` → `uninstall.exe`).
- `assets/` — логотип и сгенерированные `.ico` / `.png`.
- `proto/` — Protobuf/gRPC-контракты для будущего межплатформенного IPC.
- `docs/` — спецификация требований и архитектуры.

## 3. Команды сборки и тестирования

Всегда запускать тесты Go с полным набором тегов боевого ядра:

```bash
make test-core
```

Сборка Windows-клиента, деинсталлятора и установщика (требует локально размещённые `wintun.dll` и `libcronet.dll` в `installer/windows/assets/` — они намеренно исключены из git):

```bash
make build-installer-windows
```

Артефакты сборки сохраняются в `dist/neeo-vpn.exe`, `dist/uninstall.exe` и `dist/neeo-vpn-setup.exe`.

Сборка Android-ядра (`libneeocore.so`) и подписанного APK (`arm64-v8a`, требует Android SDK + NDK r29+ с LLVM 21 для статической линковки `cronet-go` / relocation 315 и 16KB page size):

```bash
make build-android-core
make build-android-apk
```

Артефакт сохраняется в `dist/neeo-vpn-android-arm64.apk`. Release-подпись читается из локального `android/keystore.properties` (или переменных окружения `NEEO_KEYSTORE_*`), с автоматическим fallback на `debug` при отсутствии локального ключа.

Перегенерация иконок приложения, трея и Windows `.syso` после изменения исходного логотипа:

```bash
cd core && go run ./cmd/genicons <путь-к-логотипу> ..
```

## 4. Критические инварианты ядра и протоколов (не ломать)

1. **VLESS + XHTTP + ECH (встроенный мост `Xray-core`)**:
   - Узлы XHTTP направляются из `sing-box` (`tun-in`) через локальный `socks`-outbound во встроенный `Xray-core` (`127.0.0.1:<ephemeral-port>`).
   - **Никогда** не использовать постквантовый ClientHello-фингерпринт с ML-KEM768 (например, `chrome` / `HelloChrome_133` ~1850 байт) при активном ECH — фрагментированный ClientHello режется DPI/MTU. В `normalizeXrayFingerprint` всегда использовать **`hellochrome_120`** (классический `X25519` + `BoringGREASEECH`, один TCP-пакет).
   - Сохранять дефолтный `xmux` (`maxConcurrency: "16-32"`, `hMaxRequestTimes: "600-900"`, `hMaxReusableSecs: "1800-3000"`), если URI не задаёт `xmux`, чтобы браузер не открывал десятки параллельных рукопожатий.
   - Всегда исключать резолвленные IP прокси-сервера и сам процесс клиента из TUN-маршрутизации во избежание петли.
   - Сохранять символы `+` в Base64-параметре `?ech=...` (стандартный `url.QueryUnescape` превращает `+` в пробелы).
2. **Hysteria2 / QUIC-протоколы**:
   - **Не** подключать `utls` к QUIC-outbound (`hysteria2`, `tuic`) — `sing-box` отклоняет `utls` для QUIC.
3. **NaiveProxy (`cronet-go` через `with_naive_outbound,with_purego`)**:
   - Отклонять `quic` и `udp:443` до прокси-правил, чтобы Chromium-браузеры мгновенно переходили на HTTP/2 поверх TCP без спама таймаутами UDP.
   - `libcronet.dll` должна находиться рядом с `neeo-vpn.exe`.
4. **Режимы маршрутизации (`PROXY` / `CONFIG` / `DIRECT`)**:
   - Правила `.conf` и модули применяются **только** в режиме `config`.
   - `proxy` направляет весь трафик в активный прокси; `direct` — напрямую.
5. **Логи и диагностика**:
   - Держать `sing-box` на уровне `info` на обеих платформах (все маршруты `PROXY`/`DIRECT`, ответы DNS и ошибки уже логируются на `info`) и `Xray` на уровне `warning` в отдельном кольцевом буфере — не включать `debug`-спам по пакетам (`XtlsPadding`, `pre-match`, `writing back UDP response`), а в `LogBus.Ingest` сохранять быстрый pre-filter до regex/мьютекса.
   - Сбор диагностических логов в приложении всегда включён (`DebugMode: true`) с автоочисткой по `log_retention_days`.
   - Обязательно вырезать UUID, пароли, токены и ссылки на подписки в `/api/debug-report`.
6. **Пингер (`pkg/pinger/`)**:
   - Предварительно резолвить IPv4 хостов до старта замера (`FallbackDelay: -1`), чтобы задержки DNS/IPv6 не завышали пинг.
   - Для UDP-протоколов (`hysteria2`, `tuic`, `wireguard`) в режиме `tcp` сразу использовать ICMP без ожидания 4-секундного TCP-таймаута; в режиме `connect` ограничивать TCP:443-пробу таймаутом `1.5s`.
   - Поддерживать пинг всех узлов, отдельной группы и одного узла (`node_ids` в `POST /api/ping`).
7. **Обновления, кэш узлов и автоподключение**:
   - Проверка обновлений включена по умолчанию (`auto_check_updates: true`, интервал `daily` | `weekly` | `monthly`) и обращается к публичному GitHub Releases API (`https://api.github.com/repos/Neeo1993/neeo-vpn/releases/latest`).
   - Применение обновления на Windows скачивает `neeo-vpn-setup.exe`, запускает с `--update-dir "<installDir>"`, закрывает клиент, обновляет файлы (сохраняя `data/`) и автоматически перезапускает клиент; на Android скачивает `.apk` и передаёт в системный установщик через `FileProvider`.
   - Загруженные узлы кэшируются в `data/nodes_cache.json` и восстанавливаются при запуске/обновлении без повторного опроса подписок.
   - Активный узел (`ActiveNodeID` / `ActiveNodeName`) сохраняется при выборе и подключении, не затирается при `SaveConfig` и перепривязывается по имени при обновлении подписок.
   - Настройка `auto_connect` («Подключаться к выбранному серверу при запуске приложения») включена по умолчанию (включая миграцию старых `user_config.json`) и восстанавливает подключение при запуске приложения и после обновления (`POST /api/auto-connect`).

## 5. Правила UI / UX дизайн-системы

- **Спокойная нативная эстетика (`unslop` + `ui-ux-pro-max`)**:
  - Нейтральная графитовая палитра в светлой (`#fafafa` / `#ffffff`) и тёмной (`#0f0f10` / `#141415`) темах, волосяные границы 8% и единый кобальтовый акцент (`#2563eb` / `#3b82f6`).
  - **Без** сине-фиолетовых градиентов, неоновых свечений, радиальных заливок фона и эмодзи в интерфейсе клиента, установщика и деинсталлятора. Использовать единый набор SVG-иконок (`16px`, `stroke-width="1.5"`, `aria-hidden="true"`).
  - Подписи в обычном регистре (sentence-case), начертания `400–600`, `tabular-nums` для метрик и пинга, сетка отступов `4px`.
- **Навигация и экраны**:
  - 5 разделов верхнего уровня: `Обзор`, `Серверы`, `Конфиги`, `Логи`, `Настройки`.
  - На вкладках `Обзор` и `Серверы` серверы сгруппированы по подпискам (отдельная группа на каждую подписку, с разделением дубликатов `#1`/`#2`), а все узлы NaiveProxy и ручные подключения вынесены в отдельную группу **`Локальные подключения`**.
  - Группы серверов сворачиваемые по клику на заголовок с сохранением состояния в `localStorage` и `user_config.json` (`POST /api/collapsed-groups`); кнопка «Пинг группы» работает независимо (`stopPropagation`).
  - Редактирование профиля конфига и конструктора `RULE-SET` / пользовательских правил открывается на отдельном экране (`view-config-detail`) с кнопкой возврата `← К списку конфигов`, а не inline в списке.
  - Выбор активного конфига находится только в разделе `Конфиги` (не дублируется в `Настройках`).
  - В сайдбаре над версией расположены кнопка поддержки `@neeo_vpn_support_bot` и кнопка доступного обновления (`applyUpdateFromSidebar`), которая сразу запускает обновление.
- **Валидация JS**:
  - После правок `core/pkg/runner/webui.go`, `installer/windows/main_windows.go` или `installer/windows/uninstaller/main_windows.go` обязательно проверять синтаксис встроенного `<script>`, соответствие всех `getElementById`, обработчиков событий и `/api/*` маршрутов.

## 6. Соглашения Windows-клиента и установщика

- ID иконок в `core/cmd/neeo-service/rsrc_windows_amd64.syso`:
  - `1` — основная иконка приложения (Проводник, ярлык, панель задач, заголовок окна).
  - `2` — иконка трея в состоянии «Подключено» (зелёная рамка).
  - `3` — иконка трея в состоянии «Отключено» (красная рамка).
- **Архитектура Windows Service + нативные Win32 API (без триггеров Defender)**:
  - Ядро работает в фоновой службе `NeeoVPNService` (`neeo-vpn.exe --service`, `NT AUTHORITY\SYSTEM`) и общается с непривилегированным UI (`asInvoker`, без UAC) по защищённому Named Pipe `\\.\pipe\neeo-vpn-service` (`SDDL: D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)`).
  - Никогда не вызывать `schtasks.exe`, `sc.exe`, `reg.exe`, `taskkill.exe`, `powershell.exe`, `cmd.exe` или `.vbs`-лаунчеры из установщика/деинсталлятора/клиента — использовать нативные Win32/COM API (`svc/mgr`, `windows/registry`, `IShellLinkW`, `CreateToolhelp32Snapshot`, `WTSQueryUserToken` + `CreateProcessAsUserW`, `MoveFileExW`).
  - Single-instance защита UI: при старте `LaunchDesktopWindow` захватывается Win32-мьютекс `Local\NeeoVPNDesktopUI`; повторный запуск не создаёт дубликат окна/иконки в трее, а пробуждает существующий экземпляр через `FindWindowW("NeeoVPNTrayHost")` + `AllowSetForegroundWindow` + `wmAppShowWindow`.
- При каждом релизе синхронизировать версию во всех 5 местах: `core/pkg/runner/runner.go`, `core/pkg/runner/webui.go`, `installer/windows/main_windows.go`, `installer/windows/uninstaller/main_windows.go` и `android/app/build.gradle.kts` (`versionName` и `versionCode`).
- Опция установщика «Установить пресеты для РФ» может включать только публичные конфиги маршрутизации (`RU-NET`, `RU-NET allVPN`) и публичные базы GeoLite2 MMDB — **никогда** не добавлять подписки или приватные ключи.
- Обновление поверх установленной версии должно сохранять существующий `data/user_config.json` (подписки, ручные узлы, кастомные правила).
- Перед тегированием релиза всегда выполнять `make test-core`, `make build-installer-windows` и `make build-android-apk` (проверяя подпись APK через `apksigner verify`).

## 7. Соглашения Android-клиента (`android/` + `core/cmd/neeo-android/`)

- **Записываемая ФС**: корень `/` на Android read-only, поэтому при инициализации ядра обязательно вызывать `os.Chdir(dataDir)` и задавать `experimental.cache_file.path = <dataDir>/cache.db`.
- **JNI-мост**: не определять `JNI_OnLoad` в `jni_bridge.c` (конфликтует с Go `c-shared` runtime) — захватывать `JavaVM*` через `(*env)->GetJavaVM()` внутри `nativeStartCore`.
- **Оптимизации задержки и CPU (не ломать)**:
  - В `CoreRuntime.getSystemDns()` всегда исключать `TRANSPORT_VPN` и `172.19.0.*`, чтобы при переключении серверов не получить DNS-петлю; в `compiler.go` использовать `dns-local` как bootstrap/default resolver на Android вместо `1.1.1.1:53` UDP (который фильтруется провайдерами).
  - В `platform_android.go` / `backend_runtime.go` отключать JNI/Binder-вызовы `FindConnectionOwner` (возвращая `&adapter.ConnectionOwner{UserId: -1}, nil`), когда в конфиге нет правил `package_name`; при наличии правил кэшировать `uid → package_names` в `CoreRuntime.kt`.
  - На Android `gVisor` TUN использовать локальный `MTU = 9000` (стандарт sing-box для Android, снижает число TUN-сисколлов в ~6 раз).
- **Системная интеграция и UX**:
  - Kill Switch на Android убран из UI (пользователь включает системный «Блокировать подключения без VPN»).
  - Постоянное foreground-уведомление в шторке отображает статус, режим/конфиг (`CONFIG`-имя или `PROXY`/`DIRECT`), активный сервер и кнопку подключения/отключения; синхронизировано с `NeeoTileService` (Quick Settings Tile).
  - При первом запуске (после `POST_NOTIFICATIONS` на Android 13+) однократно запрашивается `ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` (флаг в `SharedPreferences`); статус и повторный запрос доступны в «Настройках».
  - Автоподключение (`maybeAutoConnectOnLaunch`) выполняется строго 1 раз за жизнь процесса при уже выданном VPN-разрешении, а `BootReceiver` восстанавливает туннель на `ACTION_MY_PACKAGE_REPLACED` (если `auto_connect: true`) и на `ACTION_BOOT_COMPLETED` (если `auto_start: true`).
