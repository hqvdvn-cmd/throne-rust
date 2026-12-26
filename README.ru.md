# throne-sdr-toolkit

[English](README.md) | [Русский](README.ru.md)

CLI-инструмент для Windows на Node.js 22.13+ ESM и встроенном `node:sqlite` без внешних npm-зависимостей. Скачивает актуальные подсети Valve Steam Datagram Relay (SDR), проверяет узлы VLESS и Hysteria2 через изолированный процесс `sing-box` на физическом сетевом интерфейсе, собирает конфиги split-tunneling для `sing-box 1.14+`, обновляет `Throne 1.4.5+` (`throne.db`) без разрыва активной сессии и умеет работать по расписанию через Windows Task Scheduler.

> **Дисклеймер:** независимый проект сообщества без связи с Valve Corporation, SagerNet (`sing-box`) или разработчиками Throne.

## Требования

- **ОС:** Windows 10/11 (PowerShell / cmd)
- **Node.js:** `>= 22.13.0` (встроенные `node:sqlite`, `node:util` `parseArgs`, `node:test`; без внешних пакетов)
- **sing-box:** `>= 1.14.0` (нужен для компиляции `valve-sdr.srs`, `bench`, проверки конфигов в `build`, верификации в `throne` и запуска `hourly`)
- **Throne:** `>= 1.4.5` (опционально; требуется только для `throne` и обновления БД в `hourly`)

## Быстрый старт

### 1. Скачайте официальные бинарники

Скачайте официальные релизы и распакуйте в `./runtime/` (в `.gitignore`), либо держите `sing-box.exe` в `PATH`:

- **sing-box:** сборка Windows amd64 с [SagerNet/sing-box Releases](https://github.com/SagerNet/sing-box/releases) -> `runtime/sing-box/sing-box.exe` (или `--sing-box` / `THRONE_SDR_SINGBOX`).
- **Throne:** сборка для Windows с [throneproj/Throne Releases](https://github.com/throneproj/Throne/releases) -> `runtime/Throne/` так, чтобы `Throne.exe` лежал в `runtime/Throne/` или `runtime/Throne/Throne/` (или `--throne-dir` / `THRONE_SDR_THRONE_DIR`).

### 2. Подготовьте список узлов

Скопируйте `examples/nodes.example.txt` в `nodes.txt` (в `.gitignore`) и вставьте ссылки `vless://` (TCP + Reality/TLS) или `hysteria2://` / `hy2://`. Парсер автоматически распознаёт обычный список (по одной ссылке на строку, строки с `#` пропускаются) и base64-подписку.

```powershell
Copy-Item examples/nodes.example.txt nodes.txt
```

Чтобы читать узлы напрямую из каталога `config/` старого NekoBox 4.x вместо `nodes.txt`:

```powershell
node src/cli.mjs bench --nekobox-dir path/to/nekoray/config --group my-group
```

### 3. Настройте маршрутизацию (опционально)

По умолчанию напрямую идут LAN/RFC1918, подсети Valve SDR и процессы Steam/Valve (`deadlock.exe`, `cs2.exe`, `dota2.exe`, `steam.exe`, `steamwebhelper.exe`); трафик Discord (`discord.exe` и домены Discord) идёт через пул с минимальным UDP-джиттером; прямой DNS — `1.1.1.1`, удалённый DNS — DoH `1.1.1.1` через прокси.

Чтобы добавить свои процессы, домены, оверлейные подсети (например, Tailscale `100.64.0.0/10`) или regex-фильтры узлов, скопируйте пример в `routing.config.json` (в `.gitignore`):

```powershell
Copy-Item examples/routing.example.json routing.config.json
```

Для опционального регионального RU split-tunneling (`geosite-category-ru`, `geoip-ru`, `.ru/.su/.xn--p1ai`, прямой DNS `77.88.8.8`):

```powershell
Copy-Item examples/routing.ru.example.json routing.config.json
```

> **Примечание о `ruleSets`:** пользовательские локальные и сторонние `ruleSets` применяются в сгенерированных `singbox-*.json`. Нативные `route_profiles` в Throne ожидают встроенные теги (`geosite-*` / `geoip-*`) или URL.

### 4. Проверьте окружение и запустите пайплайн

Сначала проверьте окружение локально, без запуска `sing-box` и без сети:

```powershell
npm run doctor
```

`doctor` проверяет Node.js (`>= 22.13.0` и `node:sqlite`), `sing-box.exe`, `nodes.txt` (распознаёт незаменённые шаблоны `REPLACE_ME` и RFC 5737), `routing.config.json`, физический IPv4-адаптер, `Throne.exe` / `throne.db`, свежесть Valve SDR, `hourly-check-state.json` и статус планировщика, выводя конкретную команду исправления для каждой ошибки.

Полный цикл (Valve SDR -> бенчмарк -> конфиги -> Throne DB; флаг `-- --no-db` останавливает цикл после `build`):

```powershell
npm run all
npm run all -- --no-db
```

Отдельные этапы:

```powershell
npm run valve
npm run bench -- --input nodes.txt
npm run build -- --input nodes.txt
npm run throne -- --input nodes.txt
```

Быстрая почасовая проверка (проверяет все узлы включая ранее недоступные, фиксирует ожившие/упавшие серверы, обновляет `generated/status.html`, конфиги и `throne.db` без разрыва активной сессии):

```powershell
npm run hourly
```

Просмотр статуса в терминале и генерация статического HTML-отчёта без JS (`generated/status.html`):

```powershell
npm run status
npm run status:html
```

Установка, проверка статуса и удаление тихой задачи Windows Task Scheduler:

```powershell
npm run schedule:install -- --input nodes.txt
npm run schedule:status
npm run schedule:uninstall
```

Готовые конфиги, ссылки (`throne-top-nodes.txt`, `throne-all-nodes.txt`), состояние (`hourly-check-state.json`), вывод последнего запуска (`hourly-last-run.txt`), ограниченный лог (`hourly-check.log`), статический HTML-отчёт (`status.html`) и `throne-setup-guide.md` записываются в `generated/` (в `.gitignore`).

## Как устроен пайплайн

1. **Valve SDR L3 TUN bypass (`valve`)**
   Запрашивает Steam Web API `ISteamApps/GetSDRConfig/v1` для Deadlock (`1422450`), CS2 (`730`) и Dota 2 (`570`), группирует IPv4 релеев в `/24`, объединяет с префиксами Valve AS32590, схлопывает смежные подсети и компилирует `generated/valve-sdr.srs` через `sing-box rule-set compile`. На этапах `build` и `throne` эти CIDR попадают в `route_exclude_address` у TUN, поэтому игровой трафик обходит виртуальный адаптер на уровне L3.
2. **Изолированный бенчмарк при активном TUN (`bench`)**
   Находит физический IPv4-адаптер Ethernet или Wi-Fi (исключая VirtualBox `192.168.56.x`, VMware, Docker, WSL и TUN/VPN-интерфейсы и предпочитая маршрут по умолчанию Windows; вручную задаётся через `--interface`) и запускает временный `sing-box` с привязкой через `bind_interface` и `inet4_bind_address`. Все кандидаты используют один локальный динамический порт SOCKS5 (`127.0.0.1:<port>`) с маршрутизацией по `auth_user`, плюс отдельного пользователя `u-direct`, который перед замерами обращается к `one.one.one.one/cdn-cgi/trace` и подтверждает прямой выход через физический интерфейс при активном VPN/TUN.
3. **Двухэтапный замер HTTPS, UDP STUN и честная оценка качества (`bench`)**
   На этапе 1 выполняются параллельные HTTPS TTFB-запросы (`one.one.one.one/cdn-cgi/trace`, одновременно считываются `loc` и `colo`). На этапе 2 для доступных узлов идут параллельные STUN Binding-пакеты по 1200 байт через SOCKS5 UDP (`stun.l.google.com:19302`) для замера потерь, p95 RTT и джиттера, затем последовательная загрузка (`speed.cloudflare.com/__down`) без конкуренции за канал. Джиттер вычисляется только при двух и более ответах UDP (`jitterMs: null` при 0 или 1 ответе), поэтому узел с 1/10 ответов не получает `0ms` и грейд `A`. В Throne и share-ссылках используется единый формат метки: `[A <DL>M | JIT <ms>]`, `[B ...]`, `[C <DL>M | LOSS <pct>%]` или `[noUDP <DL>M | HTTPS <ms>]`. Если ни один узел не прошёл UDP-фильтр Discord (`ok >= 2`, `loss <= 10%`), в отчёт пишется `discordFallback: true` с предупреждением.
4. **Сборка конфигов и безопасное обновление `throne.db` (`build`, `throne`)**
   На этапах `build` и `throne` победители бенчмарка сопоставляются с текущим списком узлов по `configSig`, а не по номеру строки. Перестановка строк в `nodes.txt` сохраняет реального победителя; изменение или удаление протестированного победителя останавливает сборку/установку до записи и предлагает заново запустить `bench`. Проверка `sing-box check` явно помечается как `PASS` или `SKIPPED`. Запись в `config/throne.db` идёт в транзакции `BEGIN IMMEDIATE` (`busy_timeout = 10000`), отклоняет коллизии управляемой группы с основной группой и чужими маршрутами, не удаляет пользовательские профили внутри управляемой группы, снимает повторные префиксы метрик с сохранением пользовательских тегов вроде `[DE]` и не трогает параметры живой сессии при запущенном `Throne.exe`. Для верификации база копируется через `VACUUM INTO`, причём статус `DB COMMITTED` отделяется от сбоя пост-проверки.

   > **Ограничение кэша GUI:** интерфейс Throne на Qt загружает группы и профили в память при старте. Обновление `throne.db` при запущенном Throne не разрывает туннель, но новые и ожившие узлы появятся в окне программы после следующего переоткрытия Throne. Команда `npm run status` сравнивает время запуска `Throne.exe` с `hourly-check-state.json` и предупреждает, если открытое окно устарело.

5. **Почасовой мониторинг, защита при сбое сети, статический HTML-отчёт и Task Scheduler (`hourly`, `status`, `schedule:*`)**
   Команда `hourly` ставит PID-лок (`generated/hourly-check.lock`), обновляет Valve SDR раз в 24 часа, проверяет все узлы и разделяет потерю сети (`0` живых и провал прямого `bypassCheck` -> `NO-NETWORK`) от деградации прокси (`0` живых при рабочем прямом соединении -> `DEGRADED`). При `NO-NETWORK` рабочие конфиги, `throne.db` и история живых узлов не перезаписываются. Состояние (`<= 48` запусков) сохраняется атомарно до обновления БД, каждый прогон записывает `generated/hourly-last-run.txt` и обновляет `generated/status.html`, а ранние ошибки разбора аргументов или preflight в `hourly` тоже попадают в `generated/hourly-check.log` (не более 200 записей и 256 КБ). Команда `status --html [path]` собирает автономный HTML-отчёт без скриптов и зависимостей со строгим CSP (`default-src 'none'; style-src 'unsafe-inline';`), тёмной/светлой темой, экранированием имён узлов и без IP-адресов, UUID, URI и локальных путей. `schedule:install` регистрирует тихую задачу через `scripts/run-hourly-silent.vbs`, который пробрасывает реальный код возврата `node` (`WScript.Quit rc`) и не перезаписывает чужую задачу с тем же именем. `schedule:status` разбирает английский и русский вывод `schtasks` в компактную сводку вместе с последним состоянием `hourly` (сырой вывод доступен по `--raw`, машинный — по `--json`).

## Справка по CLI

### Команды

| Команда | Скрипт | Назначение |
|---|---|---|
| `doctor` | `npm run doctor` | Оффлайн-проверка Node.js, `sing-box`, `nodes.txt`, Throne, Valve SDR и планировщика |
| `status` | `npm run status` | Сводка мониторинга, тренд за 48 запусков, топ узлов, планировщик и актуальность GUI Throne |
| `status --html` | `npm run status:html` | Сборка статического HTML-отчёта `generated/status.html` (строгий CSP, без скриптов и IP/UUID) |
| `valve` | `npm run valve` | Скачать актуальные Valve SDR релеи и скомпилировать `valve-sdr.srs` |
| `bench` | `npm run bench` | Протестировать узлы через изолированный `sing-box` |
| `build` | `npm run build` | Собрать и проверить `singbox-gaming.json`, `singbox-work.json`, ссылки и гайд |
| `throne` | `npm run throne` | Установить профили, `AutoSelector` и правила маршрутизации в `throne.db` |
| `hourly` | `npm run hourly` | Быстрая проверка всех узлов, дифф оживших/упавших, ограниченный лог, HTML и безопасное обновление `throne.db` |
| `schedule:install` | `npm run schedule:install` | Установить тихую почасовую задачу Windows Task Scheduler |
| `schedule:status` | `npm run schedule:status` | Компактный статус задачи Task Scheduler и последнего запуска `hourly` (`--raw` для сырого вывода) |
| `schedule:uninstall` | `npm run schedule:uninstall` | Удалить задачу Windows Task Scheduler |
| `all` | `npm run all` | Выполнить `valve` -> `bench` -> `build` -> `throne` (`--no-db` пропускает запись в БД) |
| `check-leaks` | `npm run check-leaks` | Проверить файлы репозитория на реальные URI, UUID, локальные пути, почты и публичные IPv4 |

### Флаги

| Флаг | Короткий | Назначение |
|---|---|---|
| `--input <path>` | `-i` | Файл со списком URI (plain text или base64-подписка) |
| `--nekobox-dir <dir>` | | Каталог `config/` от NekoBox 4.x |
| `--group <name>` | `-g` | Фильтр по имени группы NekoBox (без флага читаются все группы) |
| `--config <path>` | `-c` | JSON-конфиг маршрутизации (по умолчанию `./routing.config.json`, если есть) |
| `--sing-box <path>` | | Путь к `sing-box.exe` (по умолчанию поиск в `./runtime/` и `PATH`) |
| `--throne-dir <dir>` | | Каталог Throne с `Throne.exe` |
| `--out <dir>` | `-o` | Каталог для выходных файлов (по умолчанию `./generated`) |
| `--interface <name>` | | Явное имя физического IPv4-адаптера для изолированного бенчмарка |
| `--direct-dns <ip>` | | Переопределить прямой DNS-сервер (по умолчанию `1.1.1.1`) |
| `--include <regex>` | | Оставить только узлы, имя которых совпадает с regex (можно повторять) |
| `--exclude <regex>` | | Исключить узлы по regex (можно повторять) |
| `--top <n>` | | Максимум узлов в каждом пуле (Discord, General, VLESS; 1–50, по умолчанию `5`) |
| `--all-nodes` | | Установить все живые узлы в управляемую группу Throne при `throne`, `all` или `hourly` |
| `--concurrency <n>` | | Параллельность HTTPS-проб на этапе 1 (1–64) |
| `--hourly` | | Быстрый режим замера для `bench` (2x HTTPS, 10x UDP, 2 МБ DL) |
| `--full` | | Полный режим бенчмарка для `hourly` (4x HTTPS, 16x UDP, 5 МБ DL) |
| `--no-valve` | | Пропустить суточное обновление Valve SDR при `hourly` или `all` |
| `--no-db` | | Пропустить обновление `throne.db` при `hourly` или `all` |
| `--no-verify` | | Пропустить проверку `Throne.exe -dump-configs` в `throne`, `all` и `hourly` |
| `--task-name <name>` | | Имя задачи Windows Task Scheduler (по умолчанию `ThroneSdrToolkitHourlyCheck`) |
| `--interval <iso>` | | Интервал повтора для `schedule:install` в формате ISO-8601 (по умолчанию `PT1H`, например `PT30M`) |
| `--html [path]` | | Сгенерировать статический HTML-отчёт (`status`; по умолчанию `generated/status.html`) |
| `--raw` | | Показать сырой вывод `schtasks` (`schedule:status`) |
| `--json` | | Вывести один JSON-документ в stdout (прогресс идёт в stderr) |
| `--verbose` | | Печатать построчный вывод по каждому узлу |
| `--quiet` | | Скрыть промежуточный прогресс |
| `--no-color` | | Отключить ANSI-цвета (также учитывается `NO_COLOR`) |
| `--help` | `-h` | Показать справку |

### Переменные окружения

| Переменная | Аналог флага |
|---|---|
| `THRONE_SDR_INPUT` | `--input` |
| `THRONE_SDR_NEKOBOX_DIR` | `--nekobox-dir` |
| `THRONE_SDR_CONFIG` | `--config` |
| `THRONE_SDR_SINGBOX` | `--sing-box` |
| `THRONE_SDR_THRONE_DIR` | `--throne-dir` |
| `THRONE_SDR_OUT` | `--out` |
| `THRONE_SDR_INTERFACE` | `--interface` |
| `THRONE_SDR_EXTRA_DENYLIST` | Дополнительные стоп-слова через запятую для `check-leaks` |

## Безопасность и защита от утечек

- Локальные списки узлов (`nodes.txt`), пользовательский конфиг (`routing.config.json`), бинарники (`runtime/`), сгенерированные файлы и логи (`generated/`), базы SQLite (`*.db*`) и `.env` исключены через `.gitignore`.
- Перед коммитом или публикацией запускайте `npm run check-leaks`. Проверка сканирует все неигнорируемые файлы репозитория на учётные данные прокси, реальные UUID, локальные пути, личные адреса почты и публичные IPv4 вне RFC 5737, RFC 1918, RFC 6598, списка публичных DNS и префиксов Valve AS32590 в `src/valve-sdr.mjs`.
- Запуск юнит- и интеграционных тестов (только во временных каталогах, без обращения к живой `throne.db` и Windows Task Scheduler): `npm test`.

## Лицензия

[MIT](LICENSE)
