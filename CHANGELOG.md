# Changelog

Все заметные изменения проекта. Формат — [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/),
версии — [SemVer](https://semver.org/lang/ru/).

## [Unreleased]

### Исправлено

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
- `integrations/hermes/secrets_hcl.py` — secret-source плагин Hermes Agent.
- `deploy/` — установщики для Linux и Windows, systemd-юниты, задача планировщика для
  broker'а, эталонные конфиги.

[1.0.1]: https://github.com/WendyH/hermes-crypto-lock/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/WendyH/hermes-crypto-lock/releases/tag/v1.0.0
