<p align="right"><a href="./README.md">EN</a> · <b>RU</b></p>

# throne-rust

Windows-клиент VPN, нативный системный трей Win32 и CLI на Rust для `sing-box` 1.14+.

`throne-sdr.exe` собирает интерфейс (React + Tailwind + Radix) и хост системного трея в один файл размером ~8 МБ без Node.js и VBS. Клиент пускает игровой трафик Valve SDR (`CS2`, `Dota 2`, `Deadlock`), локальную сеть и Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `*.ts.net`) напрямую, а Discord и остальной трафик — через ваши VPN-серверы.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/screenshots/overview-ru-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="./docs/screenshots/overview-ru-light.png">
    <img src="./docs/screenshots/overview-ru-dark.png" width="100%" alt="Интерфейс throne-rust: статус VPN, живой график трафика, слои маршрутизации и быстрый выбор сервера">
  </picture>
</p>

---

## Установка (для человека)

### 1. Что понадобится

- **Windows 10 / 11** (x64) со встроенным Microsoft Edge WebView2.
- **[`sing-box.exe` 1.14+](https://github.com/SagerNet/sing-box/releases)** (архив `sing-box-*-windows-amd64.zip`).
- **Rust stable (MSVC)** + Visual Studio C++ Build Tools — нужны, чтобы собрать `throne-sdr.exe` из исходников. Node.js **не нужен**, если вы не правите фронтенд: собранный UI уже лежит в `crates/throne-cli/ui-dist/`.

### 2. Сборка `throne-sdr.exe`

```powershell
git clone https://github.com/hqvdvn-cmd/throne-rust.git
cd throne-rust

$env:RUSTFLAGS = "-D warnings"
cargo build --release --bin throne-sdr
```

Скопируйте `target\release\throne-sdr.exe` в любую локальную папку с правами записи (например `C:\Tools\throne-rust\`) и положите рядом `sing-box.exe` по пути `runtime\sing-box.exe`:

```text
C:\Tools\throne-rust\
├── throne-sdr.exe
└── runtime\
    └── sing-box.exe
```

### 3. Первый запуск

1. Запустите `throne-sdr.exe`.
2. Откройте раздел **Серверы** и нажмите **Вставить из буфера** (или **+ Добавить**), чтобы импортировать ссылку подписки, список прокси-ссылок (`VLESS`, `Hysteria2`, `Trojan`, `Shadowsocks`, `VMess`, `TUIC`) или базу SQLite старого Throne.
3. Нажмите **Пинг**, выберите сервер или создайте свою группу во вкладке **Мои группы** и вернитесь на экран **VPN**.
4. Включите **Системный прокси** и/или **TUN** (для TUN нажмите **Запустить от админа**, если окно запущено без прав администратора) и нажмите кнопку подключения.

---

## Гайд для ИИ-агента (Agent Install Guide)

Эту секцию можно скормить любому кодинг-агенту (Claude Code, Codex, Antigravity, Cursor), чтобы он автономно собрал, разложил и проверил `throne-rust` на Windows.

```yaml
target_os: windows-x64
binary_name: throne-sdr.exe
sing_box_min_version: "1.14.0"
frontend_prebuilt: true # crates/throne-cli/ui-dist/ уже собран; Node 22+ нужен только при правках ui-app/
```

### Детерминированный порядок шагов для агента

1. **Проверить тулчейн:**
   ```powershell
   rustc --version
   cargo --version
   ```
   Если Rust MSVC не установлен, запросить разрешение пользователя перед установкой `rustup` и Visual Studio C++ Build Tools.
2. **Клонировать репозиторий, прогнать тесты и собрать релизный `.exe`:**
   ```powershell
   git clone https://github.com/hqvdvn-cmd/throne-rust.git
   Set-Location throne-rust
   $env:RUSTFLAGS = "-D warnings"
   cargo test --workspace
   cargo build --release --bin throne-sdr
   ```
3. **Разложить рабочий каталог вне git-репозитория:**
   ```powershell
   $appDir = "C:\Tools\throne-rust"
   New-Item -ItemType Directory -Force "$appDir\runtime", "$appDir\generated" | Out-Null
   Copy-Item "target\release\throne-sdr.exe" "$appDir\throne-sdr.exe" -Force
   ```
   Найти на машине существующий `sing-box.exe` (1.14+) или скачать официальный релиз Windows amd64 с `https://github.com/SagerNet/sing-box/releases` в `$appDir\runtime\sing-box.exe`.
4. **Проверить окружение через JSON CLI:**
   ```powershell
   & "$appDir\throne-sdr.exe" doctor --json
   ```
   Убедиться, что проверка `sing-box` вернула `OK`. Для обновления базы Valve SDR (при наличии сети) выполнить:
   ```powershell
   & "$appDir\throne-sdr.exe" update-sdr
   ```
5. **Опциональная пересборка UI (только если менялся `crates/throne-cli/ui-app/`):**
   ```powershell
   Set-Location crates\throne-cli\ui-app
   npm ci
   npm run build
   Set-Location ..\..\..
   cargo build --release --bin throne-sdr
   ```
6. **Обязательные ограничения безопасности для агента:**
   - Никогда не коммитьте `nodes.txt`, `app-settings.json`, `runtime-config.json`, `node-sources.json` и логи.
   - Не выводите в чат и историю git прокси-URI, UUID, ключи Reality и ссылки подписок.
   - Перед любым коммитом прогоните `.\target\release\throne-sdr.exe check-leaks --root . --json` и убедитесь, что `"findings": []`.
   - Не убивайте активный VPN-процесс пользователя и не правьте ключи WinINET в реестре вручную — `throne-sdr.exe` сам ведёт резервную копию и восстановление прокси.

---

## Экраны интерфейса

### Серверы, раскрывающиеся коллекции и своё ПКМ-меню

Секции **Подписки** и **Мои группы** раскрываются и управляются прямо из левой колонки в обоих режимах (`Lite` и `Advanced`). По правому клику на строке сервера открывается контекстное меню: подключиться/отключиться, проверить пинг одного узла, добавить в группу или удалить сервер.

<p align="center">
  <img src="./docs/screenshots/servers-ru-dark.png" width="100%" alt="Экран Серверы с раскрытыми Подписками, Моими группами и контекстным меню ПКМ">
</p>

### Слои маршрутизации и выбор процессов

У каждого слоя одно действие (`Через VPN`, `Напрямую` или `Блокировать`), номер приоритета и проверка дубликатов правил. Обход локальной сети и прямой DNS вынесены в общий блок **Базовые правила**, чтобы не дублироваться в каждом слое. Внутри любого слоя кнопка **Выбрать процесс** открывает список запущенных приложений Windows с их нативными иконками `.exe` (открытые приложения сверху, фоновые ниже, поиск, мультивыбор) и кнопку **Выбрать .exe…** для приложений, которые сейчас не запущены.

<p align="center">
  <img src="./docs/screenshots/process-picker-ru-dark.png" width="100%" alt="Окно выбора процессов с поиском, нативными иконками приложений, мультивыбором и кнопкой Выбрать .exe">
</p>

<p align="center">
  <img src="./docs/screenshots/routing-ru-dark.png" width="100%" alt="Экран Маршруты с приоритетами слоёв, редактором слоя и блоком Базовые правила">
</p>

### Темы и кадрирование своего фона

Шесть тем (`Obsidian`, `Midnight`, `Nord`, `Mocha`, `Daylight`, `Paper`), шесть акцентов и локальный фон (PNG/JPEG/WEBP до `15 МиБ` с проверкой magic bytes): можно перетащить область кадра 16:10, изменить масштаб (`100–250%`), размытие, затемнение и прозрачность панелей.

<p align="center">
  <img src="./docs/screenshots/appearance-ru-dark.png" width="100%" alt="Экран Оформление с выбором тем, акцентов и кадрированием фонового изображения">
</p>

---

## Как устроены маршрутизация и защита

- **Протоколы:** `VLESS`, `Hysteria2`, `Trojan`, `Shadowsocks`, `VMess` и `TUIC` с единой валидацией (`validate_raw_profile`) и дедупликацией строго по `config_sig` — подписки с десятками релеев на общих входных IP не схлопываются.
- **Приоритет слоёв и выбор процессов (`sing-box 1.14+`):** правила `Block` всегда выполняются раньше маршрутизирующих слоёв; внутри одного уровня побеждает слой выше по списку, а редактор сразу предупреждает о дубликатах. Выбор процессов (`CreateToolhelp32Snapshot` + `ExtractIconExW`) отдаёт в WebView2 только имена `.exe` и закэшированные 32×32 PNG-иконки через `/proc-icon`, не передавая заголовки окон, полные пути на диске и аргументы командной строки.
- **Совместимость с LAN, Valve SDR и Tailscale:** TUN поднимается на интерфейсе `throne-sdr-tun` (не конфликтует со старым `throne-tun`). При активном обходе LAN приватные подсети и Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `*.ts.net`) исключаются из системного прокси WinINET, из TUN-маршрутов и идут через отдельный outbound `direct-local` без жёсткой привязки к Ethernet — локальные Tailscale-приложения продолжают работать при включённом VPN.
- **Жизненный цикл процесса и прокси:** `sing-box.exe` запускается внутри Windows Job Object (`KILL_ON_JOB_CLOSE`), поэтому при падении окна не остаётся висячих туннелей. Настройки WinINET сохраняются в резервную копию до включения и восстанавливаются при следующем старте после аварийного завершения.
- **Строгий CSP в WebView2:** встроенный интерфейс отдаётся через `throne://localhost/` с `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`, без inline-стилей и inline-скриптов; DevTools отключены в релизе.

---

## Команды CLI

| Команда | Назначение |
|---|---|
| `throne-sdr.exe` | Запуск десктопного окна и нативного трея Win32 |
| `throne-sdr.exe doctor [--json]` | Проверка окружения: `sing-box`, маршруты, узлы, сетевой адаптер, Valve SDR |
| `throne-sdr.exe status` | Сводка последних бенчмарков и почасовых проверок |
| `throne-sdr.exe bench` | Изолированный бенчмарк узлов (HTTPS, скорость загрузки, UDP) |
| `throne-sdr.exe hourly` | Разовый цикл мониторинга с обновлением истории |
| `throne-sdr.exe update-sdr` | Обновление CIDR Valve SDR и сборка `valve-sdr.srs` |
| `throne-sdr.exe generate` | Генерация отдельных конфигов `sing-box` (Gaming / Work) |
| `throne-sdr.exe throne` | Импорт профилей в SQLite-базу старого `Throne` |
| `throne-sdr.exe check-leaks [--root .] [--json]` | Проверка дерева файлов на утечки прокси-ссылок, токенов и локальных путей |

Переменные окружения: `THRONE_SDR_INPUT`, `THRONE_SDR_CONFIG`, `THRONE_SDR_OUT`, `THRONE_SDR_SINGBOX`, `THRONE_SDR_INTERFACE`. Все флаги — по `.\throne-sdr.exe --help`.

История прежней версии на Node.js v1 сохранена в теге [`v1-node`](https://github.com/hqvdvn-cmd/throne-rust/tree/v1-node).

## Лицензия

[MIT](LICENSE)
