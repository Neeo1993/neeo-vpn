# Neeo VPN — Flutter Client (`apps/client`)

Кросс-платформенный UI (релиз **v1 — Windows 11**, далее macOS, Linux, Android, iOS).

## Архитектура UI (Этап 4)

- **Дизайн-система**: нативный стиль Windows 11 (`fluent_ui` / Mica-фон + системная светлая/тёмная тема), адаптивная навигация (`NavigationView` слева на десктопе → нижний бар на мобильных).
- **Локальное хранилище**: `Drift` (SQLite) для подписок, ручных узлов, `.conf`-профилей, **Дополнительных модулей**, расписаний обновления и пользовательских настроек.
- **Связь с `neeo-service`**: `grpc` клиент поверх Named Pipe (Windows) / Unix Domain Socket (macOS/Linux) по контракту [`proto/neeo/v1/vpn_service.proto`](../../proto/neeo/v1/vpn_service.proto).
- **Системный трей и ОС**: `tray_manager`, `window_manager`, `launch_at_startup`.
- **Локализация**: `intl` + ARB-словари (`ru`, `en`).

## Экраны v1

1. `home/` — кнопка подключения, активный сервер/задержка, активный `.conf` и модули, скорость и график трафика.
2. `servers/` — подписки (с трафиком/сроком действия), ручные узлы (URI/QR/форма NaiveProxy), тест задержки (`URL-test`).
3. `configs/` — список `.conf`-профилей, расписание автообновления, визуальный и текстовый редактор, статус `RULE-SET`, менеджер **Дополнительных модулей** (тумблеры и приоритет).
4. `inspector/` — таблица активных и недавних соединений (`процесс → домен/IP → правило → PROXY/DIRECT/REJECT`) и живые логи.
5. `settings/` — Split Tunneling по процессам, Kill Switch (WFP), GeoLite2 MMDB URL и расписание, автозапуск/автоподключение, тема, язык, автообновление клиента.

## Инициализация Flutter-проекта (когда будет установлен Flutter SDK)

```bash
cd apps
flutter create --org space.neeo --platforms=windows,macos,linux,android,ios client
```
