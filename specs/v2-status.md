---
id: hcl-v2-status
type: implementation-status
title: "Hermes Crypto Lock 2.0 — статус реализации"
status: active
parent: hcl-v2-overview
depends-on: [hcl-v2-overview, hcl-v2-cli, hcl-v2-api]
tags: [v2, status]
---

# v2 implementation status

Состояние на 2026-12-12, релиз `2.0.0`.

Спеки [`v2-overview.md`](v2-overview.md), [`v2-configuration.md`](v2-configuration.md),
[`v2-api.md`](v2-api.md), [`v2-cli.md`](v2-cli.md), [`v2-acceptance.md`](v2-acceptance.md)
описывают целевой дизайн 2.0. Ниже — что уже реализовано в коде, а что осталось.

## Реализовано

| Область | Команды | Состояние |
|---|---|---|
| Конфиг | `config.toml`, `client.toml` | TOML-схема, конвертация в проверенный внутренний формат, тесты |
| Установка сервера | `hcl server setup` | config.toml, `master.key`, самоподписанный сертификат + SPKI-пин, юнит systemd по `--systemd`; отрендеренный `server.yaml` в state-dir — только для совместимости |
| Запуск | `hcl server serve` | поднимает сервер в процессе `hcl`; отдельный `hcl-server` не нужен |
| Провайдеры | `hcl server provider add/ls/rm` | глобальные провайдеры, без правки TOML руками |
| Секреты | `hcl server secret set/ls/rm` | шаблонный vault `providers-template` + раскладка во все клиентские vault'ы; `direct` — только с `--client` |
| Клиенты | `hcl server client add/ls/rm/disable/enable/allow/rotate` | слаг-id, токен, vault, join-URI, `--pending` одноразовый код, CIDR allowlist |
| TLS | `hcl server tls show/renew` | самоподписанный сертификат, продление тем же ключом (пин стабилен) или `--new-key` |
| Диагностика | `hcl server doctor`, `hcl server config show/validate` | конфиг, мастер-ключ, vault'ы, сертификат, пин |
| Онбординг клиента | `hcl join`, `hcl login` | `hcl://enroll/…` (одноразовый, `/v2/enroll/join`), `hcl://join/…` или device login с одобрением в Telegram → `client.toml`, `ca.pem`, `client.yaml` |
| Клиент | `hcl status/token/secrets/renew/activity/trust/logout/doctor` | вызывают клиентскую библиотеку в процессе `hcl`; `hcl token` соблюдает контракт `key_cmd` |
| Брокер | `hcl broker`, `--install`, `--uninstall` | в процессе `hcl`; автозапуск (schtasks на Windows, systemd user unit на Linux) |
| Одобрение | карточка в Telegram | окно `session_ttl` 30..1800 с (по умолчанию 30 мин); новый `init` вытесняет висящую заявку; за `approval_reminder` одно напоминание по той же сессии; в карточке отдельно конец лиза и «Решить до … (ещё N минут)» |
| Надёжность лиза | `POST /api/v1/lease/renew` | непрерывное продление на месте при `renewal = "continuous"`; потолок `chain_ttl` (7d), уведомление раз в `renewal_notice`; `platform_secrets` — bootstrap-класс, живёт дольше лиза, но не переживает `state:"revoked"`; истёкший лиз остаётся tombstone'ом на час, 401 — только неизвестный токен |
| Чат Hermes | `/hcl status|doctor|renew|logs` | плагин `commands.py`; CLI вызывается в рабочем потоке, `renew` — detached |
| Тесты | `crates/hcl/tests/cli.rs`, `vault-server/tests/api_flow.rs` | setup → provider → secret → client add → join → validate → doctor; одноразовое погашение enroll-кода |

`hcl-server` и `vault-client` остаются в дереве как тонкие обёртки над теми же
библиотеками для старых установок; `hcl` их не запускает.

Проверки: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace`, `python scripts/validate_specs.py`.

## Отличия от целевых спек

1. **`/v2` только частично.** Есть `POST /v2/enroll/join` (одноразовый код) и
   `/v2/enroll/start|{id}` (device login). API сессий, лиз и секретов остаётся `/api/v1`.
2. **Login устроен проще целевого.** Клиента заранее резервирует админ
   (`client add --pending`); заявка выглядит как обычное одобрение сессии, без
   6-символьного кода; `--ca` обязателен для self-signed. Есть лимит 10
   `start`/мин с IP и 3 pending на IP. Callback авторизуется по
   чату/треду/approver'ам клиента, как обычная сессия.
3. **ID клиентов — слаги** (`hcl-win-prod-01`), а не ULID. Переименование клиента
   меняет только `label`; `client rename` пока нет.
4. **`hcl status` требует запущенного брокера**: `hcl token` ходит через IPC,
   отдельного lease-status режима нет.
5. **ACME не реализован.** `mode=auto|files` с готовым сертификатом есть, `mode=acme`
   нет. После `tls renew --new-key` клиентам нужны `hcl trust --pin … --ca <cert.pem>`
   и перезапуск брокера.
6. **Установщики — только 2.0.** `install.sh` (сервер), `install-hcl.ps1` и
   `install-hcl-client.sh` (клиенты) передают работу `hcl install`; установщики 1.2
   удалены из дерева и релиза.
7. **`allow=auto`** не запоминает IP join'а: ограничение остаётся пустым, а привязка
   идёт по IP подтверждения (`bind_lease_to_peer_ip`).
8. **Нет** `audit`, `client rename`, отдельных grant'ов на direct-секреты,
   per-client переопределений провайдеров и `renewal`-политик сверх v1.

## Следующий этап

1. Добавить `POST /v2/leases` и `/v2/secrets`, оставив v1 только для прокси.
2. Проверить Linux-клиентский установщик на живом хосте (в CI — `bash -n` и
   `hcl install --help`).
3. Per-IP лимит и 6-символьный код для login; профиль создавать при одобрении.
4. ACME (`mode=acme`) и `hcl server tls renew` без рестарта (graceful reload).
