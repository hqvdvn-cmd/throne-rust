<p align="right"><a href="./README.md">EN</a> · <b>RU</b></p>

# throne-rust

Единый Windows-клиент VPN, нативный системный трей и CLI на Rust для `sing-box` 1.14+ и L3-обхода Valve SDR.

`throne-sdr.exe` (~8 МБ) включает в себя веб-интерфейс (React + Tailwind + Radix) и нативный Win32-трей в одном исполняемом файле без Node.js, VBS и сторонних рантаймов — на системе нужны только стандартный Windows WebView2 и локальный `sing-box.exe`.

## Возможности

- **Шесть протоколов:** `VLESS`, `Hysteria2`, `Trojan`, `Shadowsocks`, `VMess` и `TUIC` с единой валидацией (`validate_raw_profile`), импортом URI/Base64, автоимпортом из буфера обмена (`importFromClipboard`) и импортом из SQLite-базы `Throne`.
- **Подписки и свои группы:** загрузка HTTPS-подписок с DNS-пинингом против SSRF, парсинг `subscription-userinfo` (трафик и срок действия), полный список всех серверов и пользовательские группы из узлов любых подписок.
- **Многослойная маршрутизация (`sing-box 1.14+`):** независимые включаемые слои (`Default`, `Direct`, `Block`, конкретный узел или группа) для доменов, суффиксов, CIDR, имён процессов `.exe` и L3-обхода Valve SDR, плюс `allowLan` с правилом `logical AND` против внешних подключений.
- **Режимы интерфейса `Lite` и `Advanced`:** по умолчанию открывается компактный `Lite` (3 экрана: VPN, Серверы, Настройки с тумблерами слоёв), а переключатель открывает `Advanced` (5 экранов: + редактор маршрутов и живой Журнал/Подключения). Шесть тем, шесть акцентов, локальный фон (проверка magic bytes, до `15 МиБ`), RU/EN.
- **Движок VPN и защищённый Win32-трей:** запуск `sing-box.exe` внутри Windows Job Object (`KILL_ON_JOB_CLOSE`), автовосстановление резервной копии WinINET-прокси при старте, быстрый пинг (`pingNodes`) и изолированный бенчмарк (`bench` / `hourly`), 5-цветная иконка статуса в трее из того же процесса.
- **Строгий CSP в WebView2:** встроенные ресурсы отдаются через `throne://localhost/` с `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`, без inline-скриптов и inline-стилей; DevTools отключены в релизной сборке.

## Сборка на Windows

Требуются стабильный Rust (MSVC + Visual Studio C++ Build Tools) и Node.js 22+ только при пересборке фронтенда (готовый бандл `crates/throne-cli/ui-dist/` уже лежит в репозитории).

```powershell
# Опционально: пересобрать фронтенд
Set-Location crates\throne-cli\ui-app
npm ci
npm run build
Set-Location ..\..\..

# Прогнать тесты и собрать единый .exe
$env:RUSTFLAGS = "-D warnings"
cargo test --workspace
cargo build --release --bin throne-sdr
```

Релизный бинарник собирается в `target\release\throne-sdr.exe` (или `$env:CARGO_TARGET_DIR\release\throne-sdr.exe`).

## Первый запуск

1. Положите `throne-sdr.exe` в локальную папку с правами записи.
2. Положите `sing-box.exe` (1.14+) в папку `runtime\sing-box.exe` рядом с `throne-sdr.exe` или добавьте в `PATH`.
3. Запустите `.\throne-sdr.exe` для открытия окна либо проверьте окружение через CLI:

```powershell
Copy-Item examples/nodes.example.txt generated/nodes.txt
Copy-Item examples/routing.example.json routing.config.json
.\throne-sdr.exe doctor
```

CLI поддерживает команды `doctor`, `status`, `bench`, `generate`, `hourly`, `update-sdr`, `throne`, `all` и `check-leaks`. Полный список флагов и переменных окружения (`THRONE_SDR_INPUT`, `THRONE_SDR_CONFIG`, `THRONE_SDR_OUT`, `THRONE_SDR_SINGBOX`, `THRONE_SDR_INTERFACE`) доступен по `.\throne-sdr.exe --help`.

## Безопасность и приватные данные

- Не коммитьте `nodes.txt`, `app-settings.json`, сгенерированные конфиги и логи (добавлены в `.gitignore`). Снапшоты UI и логи скрывают прокси-URI, UUID, токены и локальные пути.
- Перед публикацией правок запускайте `.\throne-sdr.exe check-leaks --root . --json`.
- История прежней версии Node.js v1 сохранена в теге `v1-node`.

## Лицензия

[MIT](LICENSE)
