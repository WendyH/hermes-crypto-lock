# Changelog

Все заметные изменения проекта. Формат — [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/),
версии — [SemVer](https://semver.org/lang/ru/).

## [1.2.5] — 2026-12-16

### Добавлено

- **Серверный fallback заголовка `x-opencode-session`.** Если клиент не прислал
  заголовок, `vault-server` сам подставляет стабильное значение перед отправкой
  на upstream: первые 16 байт `BLAKE3("hcl/opencode-session/v1" || client_id ||
  lease_token_hash)` в форме UUIDv5 (RFC 4122 version/variant). Значение
  одинаково для всех запросов и ретраев одной лизы и меняется вместе с лизой,
  поэтому Go-шлюз OpenCode больше не отвечает `400 Request is missing
  x-opencode-session` старым клиентам и прямым `curl`. Если клиент прислал свой
  заголовок, он проксируется байт в байт. Генерация видна в журнале на уровне
  `DEBUG` (с `client_id` и маршрутом), чтобы находить устаревшие клиенты.
  Покрыто `proxy::tests` и `tests/proxy_flow.rs`.
- **Стабильный `x-opencode-session` в OpenCode relay.** Плагин генерирует UUID
  один раз за процесс relay и переиспользует его для всех запросов и ретраев
  сессии (раньше заголовок фактически не доезжал до клиентов: реализация лежала
  в игнорируемом `dist/` и отсутствовала в чистом клоне). `dist/index.js` теперь
  входит в репозиторий; `HCL_OPENCODE_SESSION` по-прежнему позволяет закрепить
  значение между перезапусками.

### Изменено

- Минимальная версия с исправлением — `1.2.5`; версия workspace, Hermes-плагина,
  OpenCode-плагина и установщиков синхронизирована.

## [1.2.4] — 2026-12-06

### Исправлено

- **Прокси-маршрут с `path_prefix` пропускал запросы с `403 route_not_allowed`.**
  Проверка сравнивала путь запроса (`/v1/chat/completions`) с префиксом
  (`/v1/`) через `starts_with`, то есть `/v1` никогда не начинается с `v1/` —
  любой документированный клиент получал отказ, хотя `GET <prefix>models` (локальный
  ответ каталога) работал. Теперь префикс сравнивается посегментно, с допуском
  ведущего/хвостового `/`; `/v10/...` по-прежнему не матчится. Покрыто
  `proxy::tests`.
- **`upstream_url` без хвостового `/` терял последний сегмент.** `Url::join`
  трактует такой base как файл: `https://api.commandcode.ai/provider` +
  `v1/chat/completions` уходило на `https://api.commandcode.ai/v1/...` (реальный
  `404` от провайдера). Сервер теперь отвергает такой маршрут с понятной
  ошибкой в логе, а `check`/загрузка конфига — на этапе валидации.
- **`SIGHUP` убивал сервер.** `ExecReload=/bin/kill -HUP $MAINPID` и
  документированный `systemctl reload hcl-server` останавливали процесс, потому
  что обработчика не было: конфиг перечитывает watcher, а сигнал завершал
  сервис. Теперь `SIGHUP` перехватывается и логируется, `reload` безопасен.
- **`--write-hermes-config` генерировал нерабочий `key_cmd` на Windows.**
  Пути `C:\Program Files\...` / `C:\ProgramData\...` не были в кавычках, а
  Hermes запускает `key_cmd` через shell — помощник не стартовал. Теперь оба
  пути всегда в кавычках (и на POSIX).
- **`--write-hermes-config` не переносил приватный CA.** При самоподписанном
  сертификате (штатная схема с `lostcut.net`) Hermes падал на TLS-рукопожатии
  и каждый ход выглядел как «провайдер временно недоступен». Генератор пишет
  `ssl_ca_cert` из `tls.ca_file` клиентского `vault.yaml`.
- **Windows-установщик по умолчанию требовал администратора.** Теперь установка
  по умолчанию — пользовательская (`%LOCALAPPDATA%`), без UAC; машинный вариант
  остаётся через `-Dest`/`-ConfigDir`. Автозапуск без прав — запись `HKCU\...\Run`
  вместо задачи планировщика.
- **Windows-установщик клал плагин в несуществующий `%LOCALAPPDATA%\Hermes`.**
  Теперь `$env:HERMES_HOME`, иначе `%LOCALAPPDATA%\hermes`.
- **Windows-установщик не работал без прав администратора** из-за записи в
  машинный `PATH` и ACL: для пользовательской установки путь пишется в `PATH`
  пользователя, а `vault.yaml` получает ACL только на текущего пользователя.
- **Linux-установщик не ставил плагин и не заполнял провайдеров** — это делалось
  руками по документации. Теперь он ставит `plugins/hcl`, включает
  `plugins.hcl`/`secrets.hcl`, запускает брокер, ждёт одобрения и вызывает
  `--write-hermes-config` (флаги `--skip-hermes`, `--skip-hermes-config`,
  `--hermes-home`).

## [1.2.3] — 2026-12-06

### Добавлено

- **Деинсталлятор клиента.** `deploy/uninstall-client.ps1` (Windows, одна
  команда-бутстрап от администратора): снимает задачу `HCL-LeaseBroker` и
  процессы `vault-client.exe`, каталог программы с записью в машинном `PATH`,
  `vault.yaml` с CA (флаг `-KeepData` — оставить), каталог `plugins\hcl`,
  запись `hcl` в `plugins.enabled`, блок `secrets.hcl` и все провайдеры-
  генераторы (маркер `x-hcl-catalog`); чужие провайдеры, `model` и `agent`
  сохраняются, висящая `model.provider` снимается, `config.yaml`
  бэкапится. Флаги `-SkipHermes`, `-NoPrompt`, `-NoBackup`. Идемпотентен.
  Linux-сторона: `install-client.sh --uninstall [--purge]` (остановка и снятие
  `hcl-broker.service`, удаление бинаря; `--purge` — ещё конфиг-каталог).
- Деинсталлятор включён в релизные ассеты (`*.tar.gz`/`*.zip`, `SHA256SUMS`)
  и в офлайн-тест CI на Windows-раннере.

## [1.2.2] — 2026-12-06

### Изменено

- **Windows-установщик почти без ручных шагов.** `install-client.ps1`
  самодостаточен (`install-helpers.ps1` больше не обязателен), запускается одной
  командой-бутстрапом (`iwr ... ; & ...` — снимает и вопрос pre-download
  файлов, и execution policy). Мастер сам скачивает корневой CA и SPKI-pin из
  ассетов релиза (`*-root-ca.pem`, `*-root-ca.pem.pin`), показывает SHA-256 и
  subject сертификата для сверки и подтверждает их вопросом; `-CaFile`/`-Pin`
  остаются для ручного пути. После установки установщик запускает задачу
  `HCL-LeaseBroker`, ждёт лизу через `--catalog` (до 5 минут) и выполняет
  `--write-hermes-config` — отключается `-SkipFirstRun`.
- Релиз публикует `deploy/certs/*` (root CA и `.pin`) и включает их в
  `SHA256SUMS`.

## [1.2.1] — 2026-12-06

### Добавлено

- **Проверка `model` на пути прокси (`version: 2`).** Для маршрута с каталогом и
  `reject_unknown_models: true` сервер читает поле `model` JSON-запроса (до
  `max_inspect_bytes`, по умолчанию 64 КиБ, потолок 1 МиБ, `0` отключает
  проверку) и отклоняет неизвестную модель `400 model_not_in_catalog`, не
  трогая upstream; явный `upstream_model` подменяет id только в байтах поля
  `model`. Тело больше лимита, не-JSON и тело без `model` проходят не
  проверенными (fail-open), как раньше. Метрики
  `hcl_model_not_in_catalog_total` и
  `hcl_catalog_validation_skipped_total{reason}`; OpenAPI 1.2.0 (аддитивно).
- **`vault-client --write-hermes-config`** — проекция серверного каталога моделей в
  `config.yaml` Hermes Agent. Один провайдер на маршрут
  (`providers.<label>[-<route>]`) с `key_cmd: vault-client --token --route <route>
  --config <vault.yaml>`, `models.<id>` с `context_length`/`max_output_tokens`/
  возможностями/уровнями thinking и заполнение `agent.reasoning_effort`, если его
  нет. Мерж идемпотентен: свои записи помечены `x-hcl-catalog: model-catalog`,
  устаревшие вычищаются, чужие блоки и выбранная человеком модель не меняются,
  `--dry-run` печатает diff и ничего не пишет, `--pin-thinking` дополнительно
  пишет `agent.reasoning_overrides`. Секреты в конфиг не попадают.
- **`vault-client --catalog`** — печать документа `GET /api/v1/models`.
- IPC `GET /catalog?v=1` (аддитивно, версия протокола прежняя) и
  `catalog()` в `integrations/hermes/hcl/broker.py`; лимит строки IPC поднят с 64
  до 256 КиБ, чтобы каталог крупного клиента не превращался в ошибку.
- Тесты: stdlib-набор `integrations/hermes/tests/test_broker.py` (IPC-контракт),
  `crates/vault-client/tests/catalog.rs` (брокер + реальный сервер + генератор),
  юнит-тесты генератора.
- **Каталог моделей на сервере (`version: 2` конфига).** У профиля клиента появился
  необязательный блок `model_catalog` (`label`, `default_model`, `reject_unknown_models`,
  `models[]` с `route`, `upstream_model`, `api_mode`, `context_length`,
  `max_output_tokens`, `capabilities`, `thinking`), а у маршрута —
  `models_source: upstream|catalog|merge` (по умолчанию `upstream`, то есть прежнее
  поведение). `GET /api/v1/models` отдаёт каталог по действующему лизу, а
  `GET <path_prefix>models` при `catalog|merge` отвечает локально в
  OpenAI-совместимой форме `{"data":[{"id": …}]}` — ровно то, что опрашивает
  пикер моделей Hermes. Только метаданные: значений секретов в ответах нет, тело
  запроса к прокси не читается и не переписывается.
- `version: 1` в `server.yaml` продолжает грузиться без изменений; каталог или
  `models_source` в v1-файле — `exit 2` с путём поля.
- Пример `deploy/server.example.v2.yaml`; валидация каталога (уникальные `id`,
  известный `route`, `context_length > 0`, словарь уровней thinking Hermes) и
  метрика `hcl_model_catalog_served_total`.

## [1.2.0] — 2026-12-03

### Изменено

- **Неответ на запрос одобрения теперь считается отказом.** Окно задаёт сервер
  (`session_ttl_seconds`); по его истечении broker переходит в фазу `unanswered`, а не открывает
  новую сессию. Повторов по таймеру больше нет: раньше каждые ~2 минуты в Telegram уходило новое
  сообщение, пока лиз не восстановят.
- **Новый запрос открывает сообщение в чате.** Плагин Hermes регистрирует
  `post_gateway_admission` и отправляет `POST /activity` на каждом входящем сообщении. Если лиз
  истёк, broker открывает ровно одну сессию; пока она ждёт ответа, повторные сообщения вторую не
  создают. Отключается `broker.rearm_on_activity: false`.
- **Отзыв до `expires_at` — явный отказ.** Фаза `denied` снимается только `--renew` или
  перезапуском; автоматического запроса после отзыва нет.
- **`--token`/`--secrets` больше не инициируют запрос.** Они только переводят лиз в
  `unanswered`; это убирает цикл «ретрай агента → новое сообщение в Telegram».
- Старт broker'а без ответа больше не завершает процесс: IPC поднимается без лиза, и новый запрос
  придёт по сообщению в чате или `--renew`.
- Текст в Telegram для истёкшего запроса: «⌛ Не подтверждено вовремя — доступ не выдан.».

### Добавлено

- IPC `POST /activity?v=1` → `{"state":"active"|"pending"|"requested"|"unanswered"|"denied"}`;
  `GET /health` теперь отдаёт поле `state`.
- Режимы `vault-client --activity` и `vault-client --renew`.
- Ключ `broker.rearm_on_activity` (по умолчанию `true`).
- Тесты: отсутствие автоповторов после неответа, один запрос на сообщение, идемпотентность во
  время ожидания, «липкий» отзыв, CLI `--activity`, `--renew` с кодом выхода `7` при молчании.

## [1.1.0] — 2026-12-01

Первый публичный релиз. Wire-контракт и формат `HCL1` не менялись.

### Исправлено

- **Broker с одними `direct`-секретами** больше не считает лиз истёкшим: `lease_expires_at = null`
  означает «действует до остановки процесса или отзыва», а не «нет лиза». `--secrets` и
  Hermes-плагин снова работают без `proxy_routes`.
- **`base_url` прокси** теперь включает `path_prefix`: `.../proxy/openai/v1`, как и описано
  в спеках. Раньше потребитель получал `403 route_not_allowed`.
- **Windows-установщик** публикуется вместе с `install-helpers.ps1`; без него скрипт падал
  на первом шаге. Добавлена явная ошибка, если helper не скачан.
- **SIGTERM** обрабатывается на Unix: сервер завершает сессии и закрывает соединения.
- **`cargo audit`** в CI больше не `continue-on-error` — уязвимая зависимость блокирует сборку.

### Изменено

- Лицензия: WTFPL v2 (`LICENSE`, `license = "WTFPL"`).
- Документация разделена по аудиториям: `docs/user`, `docs/admin`, `docs/engineering`,
  `docs/reference`, `docs/internal`. Внутренние runbook'и удалены из публичного дерева.
- Установочные пути Windows приведены к `C:\ProgramData\hermes\`; имена TLS-файлов —
  `fullchain.pem` / `privkey.pem`; порт в примерах — `8443`.
- OpenAPI: catch-all прокси, ответы `401/403/502`, `ack` — `400`.
- Спеки приведены к коду: `StaticSecret`, имена полей `init`, `64 КиБ` IPC, поведение
  Telegram при неверном токене, коды завершения после рестарта.

### Безопасность

- **Безопасность:** `x25519-dalek` 2 → 3, транзитивно `curve25519-dalek` 4.1.3 → 5.1.0 —
  устранён `RUSTSEC-2026-0620` (ошибка в AVX-512-бэкенде умножения на скаляр). Проверочные
  векторы RFC 7748 проходят, wire-контракт не менялся.
- **CI:** тест Windows-установщика сравнил строки с CRLF как разные — теперь разбор устойчив
  к переводам строк (`-split '\r?\n'`).

## [1.0.1] — 2026-11-28

Патч-релиз: устранена уязвимая зависимость и закрыты пробелы в покрытии. Поведение
протокола, wire-контракт и формат `HCL1` не менялись — обновление безопасно для уже
развёрнутых клиентов и серверов.

### Исправлено

- **Безопасность:** `url` 2.5.8 → 2.5.9 (`RUSTSEC-2026-0592`) — переполнение стека в
  `Url::origin()` при разборе вложенных `blob:` URL. Уязвимая версия входила в релиз 1.0.0.
  Транзитивно обновлён `form_urlencoded` 1.2.2 → 1.2.3.
- **Тесты:** интеграционный тест плагина падал примерно в трети прогонов с `WinError 1920`.
  Причина — app-execution alias `python3.exe` из Microsoft Store: запуск через оболочку
  работает, а `CreateProcess` по этому пути отказывает, пока резолвится reparse point. Тест
  теперь резолвит каждый кандидат через `where`, отбрасывает заглушки `WindowsApps` и только
  затем пробует абсолютный путь. Было 3 падения из 8 прогонов, стало 12 из 12; тест ускорился
  с 10,4 с до 0,8 с.

### Добавлено

- **`mem-lock`** (opt-in) в `vault-client`: `mlock`/`VirtualLock` на буфере `stdout`.
  Спека `crypto-protocol` описывала эту фичу с самого начала, но реализации не было.
  Отказ блокировки логируется на уровне `debug` и не влияет на выдачу — на Windows Server 2019
  без права `SeLockMemoryPrivilege` вызов всегда отказывает.
- Тесты авторизации callback в `telegram-gateway`: чужой чат, чужой тред, профиль без треда.
  `authorize()` — единственный барьер между нажатием кнопки и сервером — не имел покрытия.
- Тест `the_request_text_carries_counts_but_no_secret_material`: текст одобрения содержит
  счётчики из заголовка `HCL1` и усечённый `session_id`, но ни одного имени секрета.
- Тест деградации канала одобрения: отказ `RecipientMissing` даёт `503` с `Retry-After`
  и возвращает зарезервированный слот `pending`.
- POSIX-тест режима `0600` на vault-файле при создании и перезаписи.

### Изменено

- Спеки приведены в соответствие с кодом: профиль сборки и таблица модулей `vault-client`
  (`rustls-platform-verifier` 0.5 → 0.7, удалён несуществующий крейт `region`), таблица
  модулей `vault-server` (`metrics` вместо `obs`, `crypto`/`approval` — в общих крейтах).
- В `vault-client/SPEC.md` добавлен раздел «Режимы запуска» (`--broker`, `--token`,
  `--secrets`) и исправлена дисциплина `stdout`: `output::emit_serialized` — вторая
  легитимная точка записи, а не нарушение.
- Тест-план `telegram-gateway/SPEC.md` заменён таблицей «что проверяется здесь, что в
  `vault-server`» с обоснованием отказа от `FakeBot`.
- `acceptance.md`: добавлены AC-11a, AC-11b, AC-40a.

### Инфраструктура

- `rust-toolchain.toml` фиксирует 1.91.1; CI читает его вместо плавающего `stable`. Раньше
  новый минорный релиз мог уронить зелёную сборку на добавленном clippy-линте.
- Публикация релиза идемпотентна: повторный прогон того же тега обновляет ассеты вместо
  падения с «a release with the same tag name already exists».
- Убрана неиспользуемая запись `http-body` из `[workspace.dependencies]`.

### Не менялось

- Wire-контракт `hcl-api-contract`, формат контейнера `HCL1`, IPC v1, схема `server.yaml`
  и `vault.yaml`. Обновление не требует `rekey` и не инвалидирует существующие лизы.

## [1.0.0] — 2026-11-06

Первый релиз.

### Добавлено

- `hcl-core` — X25519 + HKDF-SHA256 + AES-256-GCM, токены BLAKE3-256, контейнер `HCL1`
  с 44-байтным аутентифицированным заголовком, wire-типы.
- `hcl-config` — схемы `server.yaml` и `vault.yaml` с валидацией, hot reload, пины SPKI.
- `approval` — трейты `ApprovalChannel` и `DecisionSink` как граница между сервером и Telegram.
- `vault-server` — Axum API (`init`/`status`/`ack`/`cancel`, `lease/status`, `health`),
  `SessionStore` и `LeaseStore` с CAS-переходами, Secretless Egress Proxy с SSE,
  админ-CLI (`token`, `vault`, `rekey`, `check`), метрики Prometheus, hot reload,
  корректное завершение.
- `telegram-gateway` — поллинг `teloxide`, кнопки «Одобрить»/«Отклонить»/«Отозвать»,
  маршрутизация shared и dedicated ботов.
- `vault-client` — одноразовый Command Helper: handshake, пиннинг SPKI, расшифровка конверта,
  ровно один JSON в `stdout`, `ack`. Плюс режим `--broker` с локальным IPC (named pipe /
  Unix-сокет `0600`), режимы `--token` и `--secrets` для `key_cmd` и secret-source плагина.
- `integrations/hermes/hcl/` — secret-source плагин Hermes Agent; `secrets_hcl.py` —
  диагностический CLI.
- `deploy/` — установщики для Linux и Windows, systemd-юниты, задача планировщика для
  broker'а, эталонные конфиги.

[Unreleased]: https://github.com/WendyH/hermes-crypto-lock/compare/v1.2.5...HEAD
[1.2.5]: https://github.com/WendyH/hermes-crypto-lock/compare/v1.2.4...v1.2.5
[1.2.4]: https://github.com/WendyH/hermes-crypto-lock/compare/v1.2.3...v1.2.4
[1.2.0]: https://github.com/WendyH/hermes-crypto-lock/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/WendyH/hermes-crypto-lock/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/WendyH/hermes-crypto-lock/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/WendyH/hermes-crypto-lock/releases/tag/v1.0.0
