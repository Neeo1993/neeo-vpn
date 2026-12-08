# AGENTS.md — Инженерное руководство Neeo VPN

Этот файл определяет архитектуру, критические инварианты, команды сборки и тестирования, правила UI/UX, гигиену безопасности и правила работы с Git для всех AI-агентов и разработчиков проекта **Neeo VPN**.

> **Язык документации**: этот файл (`AGENTS.md`) всегда ведётся и обновляется строго **на русском языке**.

## 1. Безопасность и гигиена репозитория

- **Никаких секретов в git**: никогда не коммитить реальные ссылки на подписки, VLESS UUID, пароли Hysteria2/NaiveProxy, приватные ключи или debug-логи с трафиком пользователя.
- **В git хранится только исходный код**: никогда не коммитить собранные бинарники (`*.exe`, `*.dll`, `*.gz`, `dist/`, `bin/`). Собранный установщик `neeo-vpn-setup.exe` публикуется исключительно в GitHub Releases.
- Лицензия проекта: **GNU General Public License v2.0 (GPLv2)**.

## 2. Структура репозитория

- `core/` — кросс-платформенное Go-ядро (`module github.com/neeo-vpn/neeo-vpn/core`):
  - `cmd/neeo-service/` — основная точка входа десктопного клиента и CLI (`neeo-vpn.exe` на Windows).
  - `cmd/genicons/` — генератор иконок приложения, статусных иконок трея (зелёная рамка = подключено, красная = отключено) и Windows-ресурсов `.syso`.
  - `pkg/subparser/` — парсер подписок (Base64/plain) и URI узлов (`vless://`, `hysteria2://`, `naive+https://`, `naive+quic://`, `vmess://`, `trojan://`, `ss://`, `tuic://`, `wireguard://`).
  - `pkg/confparser/` — парсер Shadowrocket / Surge `.conf` и `.sgmodule` + объединитель с приоритетами (`модули > пользовательские правила > базовый .conf`).
  - `pkg/ruleset/` — конвертер `RULE-SET` в формат `sing-box` v3 JSON, дисковый кэш и экстракторы GeoLite2 MMDB (`Country.mmdb`, `Country-asn.mmdb`).
  - `pkg/compiler/` — компилятор активного узла + режима маршрутизации (`proxy` | `config` | `direct`) + объединённых правил в план для `sing-box` и встроенного `Xray-core`.
  - `pkg/engine/` — двухъядерный оркестратор (`sing-box` + встроенный `Xray-core`), `LogBus` с разделением логов Proxy/DNS/Core и выделенным кольцевым буфером для Xray.
  - `pkg/pinger/` — тестер задержки узлов в трёх режимах (`tcp`, `icmp`, `connect`).
  - `pkg/runner/` — `Manager` (профили конфигов, фоновые планировщики автообновления, проверка и применение обновлений через GitHub Releases API, обезличивание debug-отчётов), служба Windows `NeeoVPNService` с защищённым Named Pipe IPC (`service_windows.go`), локальный HTTP API + встроенный WebView2 UI (`webui.go`), клиентский UI-прокси без прав администратора и системный трей (`desktop_windows.go`), автозапуск через Win32 Registry API (`autostart_windows.go`).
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
   - Держать логи `Xray` в отдельном кольцевом буфере, чтобы поток логов `sing-box` не вытеснял ошибки Xray.
   - Обязательно вырезать UUID, пароли, токены и ссылки на подписки в `/api/debug-report`.
6. **Обновления и кэш узлов**:
   - Проверка обновлений включена по умолчанию (`auto_check_updates: true`, интервал `daily` | `weekly` | `monthly`) и обращается к публичному GitHub Releases API (`https://api.github.com/repos/Neeo1993/neeo-vpn/releases/latest`).
   - Применение обновления выполняется по кнопке «Обновить» внутри приложения: скачивается `neeo-vpn-setup.exe`, запускается с флагом `--update-dir "<installDir>"`, приложение закрывается, установщик обновляет файлы (сохраняя `data/`) и перезапускает клиент.
   - Загруженные узлы кэшируются в `data/nodes_cache.json` и восстанавливаются при запуске/обновлении без повторного опроса подписок.

## 5. Правила UI / UX дизайн-системы

- **Спокойная нативная эстетика (`unslop` + `ui-ux-pro-max`)**:
  - Нейтральная графитовая палитра в светлой (`#fafafa` / `#ffffff`) и тёмной (`#0f0f10` / `#141415`) темах, волосяные границы 8% и единый кобальтовый акцент (`#2563eb` / `#3b82f6`).
  - **Без** сине-фиолетовых градиентов, неоновых свечений, радиальных заливок фона и эмодзи в интерфейсе клиента, установщика и деинсталлятора. Использовать единый набор SVG-иконок (`16px`, `stroke-width="1.5"`, `aria-hidden="true"`).
  - Подписи в обычном регистре (sentence-case), начертания `400–600`, `tabular-nums` для метрик и пинга, сетка отступов `4px`.
- **Навигация и экраны**:
  - 5 разделов верхнего уровня: `Обзор`, `Серверы`, `Конфиги`, `Логи`, `Настройки`.
  - Редактирование профиля конфига и конструктора `RULE-SET` / пользовательских правил открывается на отдельном экране (`view-config-detail`) с кнопкой возврата `← К списку конфигов`, а не inline в списке.
  - Выбор активного конфига находится только в разделе `Конфиги` (не дублируется в `Настройках`).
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
- При каждом релизе синхронизировать `AppVersion` в `core/pkg/runner/runner.go`, `installer/windows/main_windows.go` и `installer/windows/uninstaller/main_windows.go`.
- Опция установщика «Установить пресеты для РФ» может включать только публичные конфиги маршрутизации (`RU-NET`, `RU-NET allVPN`) и публичные базы GeoLite2 MMDB — **никогда** не добавлять подписки или приватные ключи.
- Обновление поверх установленной версии должно сохранять существующий `data/user_config.json` (подписки, ручные узлы, кастомные правила).
- Перед тегированием релиза всегда выполнять `make test-core` и `make build-installer-windows`.
