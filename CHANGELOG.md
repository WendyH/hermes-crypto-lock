# Changelog

Все заметные изменения проекта. Формат — [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/),
версии — [SemVer](https://semver.org/lang/ru/).

## [Unreleased]

## [2.0.0-alpha.1] — 2026-12-04

### Добавлено

- **Единая команда `hcl`.** Установка сервера (`hcl server setup`), провайдеры,
  секреты, клиенты, TLS, диагностика и клиентский онбординг (`hcl join`) без ручной
  правки YAML. Конфиг — TOML, производные пути (vault, сокет, сертификаты) считаются
  из id клиента.
- **`config.toml` + `client.toml`.** Глобальные `[providers.*]` и `[defaults]`;
  у клиента — сервер, токен, пин и id. Схема и конвертация в проверенный внутренний
  формат покрыты тестами.
- **Join-URI** с сервером, id, токеном, SPKI-пином и CA; `hcl join` пишет
  `client.toml`, `ca.pem` и `client.yaml` и проверяет срок.
- **Шаблонный vault `providers-template`**: прокси-секрет вводится один раз и
  раскладывается во все клиентские vault'ы; прямые секреты — только по `--client`.
- **Один процесс.** `hcl server serve`, `hcl broker`, `hcl token` и остальные режимы
  работают внутри `hcl`; `hcl-server` и `vault-client` остались тонкими обёртками
  над теми же библиотеками для старых установок.
- **Одноразовый код enrollment.** `hcl server client add --pending` печатает
  `hcl://enroll/…`; токен запечатан мастер-ключом в `state/enroll/` и выдаётся ровно
  один раз через `POST /v2/enroll/join`. Повтор — `401 invalid_enrollment`, истечение —
  `410 enrollment_expired`. `hcl join` понимает оба вида URI.
- **Установка сервера одной строкой.** `deploy/install.sh` скачивает `hcl`,
  создаёт пользователя, `config.toml`, сертификат и unit `hcl.service`, запускает
  сервис; повторный запуск обновляет бинарь, не трогая конфиг и не перезапуская
  сервис.
- **Device login.** `hcl login URL --pin … --client <id> --ca cert.pem` создаёт
  заявку, отправляет в Telegram обычное одобрение и после Approve пишет конфиг;
  токен выдаётся ровно один раз (`GET /v2/enroll/{id}`). Клиент предварительно
  резервируется через `client add --pending`.
- **Установка клиента одной командой (Windows и Linux).** `deploy/install-hcl.ps1`
  и `deploy/install-hcl-client.sh` распаковывают `hcl` в per-user каталог,
  добавляют в `PATH`, выполняют `join` или `login`, ставят брокер
  (`HCL-Broker` / systemd user unit) и запускают `hcl doctor`; администратор
  (Windows) или root (Linux) не нужен.
- **Брокер**: `hcl broker` + `--install/--uninstall` (schtasks / systemd user unit).
- Интеграционные тесты `crates/hcl/tests/cli.rs`.

### Ограничения alpha

- Нет `/v2` API и `hcl login`; join-URI содержит долгоживущий токен.
- Установщики и релизный пайплайн ещё не переведены на `hcl`.
- Подробно: [`specs/v2-status.md`](specs/v2-status.md).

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

[Unreleased]: https://github.com/WendyH/hermes-crypto-lock/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/WendyH/hermes-crypto-lock/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/WendyH/hermes-crypto-lock/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/WendyH/hermes-crypto-lock/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/WendyH/hermes-crypto-lock/releases/tag/v1.0.0
