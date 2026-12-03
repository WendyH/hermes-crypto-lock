---
id: hcl-v2-status
type: implementation-status
title: "Hermes Crypto Lock 2.0 — статус реализации"
status: draft
parent: hcl-v2-overview
depends-on: [hcl-v2-overview, hcl-v2-cli, hcl-v2-api]
tags: [v2, status]
---

# v2 implementation status

Состояние на 2026-12-04, ветка `public-release`, версия `2.0.0-alpha.1`.

Спеки [`v2-overview.md`](v2-overview.md), [`v2-configuration.md`](v2-configuration.md),
[`v2-api.md`](v2-api.md), [`v2-cli.md`](v2-cli.md), [`v2-acceptance.md`](v2-acceptance.md)
описывают целевой дизайн 2.0. Ниже — что уже реализовано в коде, а что осталось.

## Реализовано

| Область | Команды | Состояние |
|---|---|---|
| Конфиг | `config.toml`, `client.toml` | TOML-схема, конвертация в проверенный внутренний формат, тесты |
| Установка сервера | `hcl server setup` | config.toml, `master.key`, самоподписанный сертификат + SPKI-пин, `server.yaml`, юнит systemd по `--systemd` |
| Запуск | `hcl server serve` | супервизирует `hcl-server`, передаёт мастер-ключ, пишет `server.yaml` |
| Провайдеры | `hcl server provider add/ls/rm` | глобальные провайдеры, без правки TOML руками |
| Секреты | `hcl server secret set/ls/rm` | шаблонный vault `providers-template` + раскладка во все клиентские vault'ы; `direct` — только с `--client` |
| Клиенты | `hcl server client add/ls/rm/disable/enable/allow/rotate` | слаг-id, токен, vault, join-URI, CIDR allowlist |
| TLS | `hcl server tls show/renew` | самоподписанный сертификат, продление тем же ключом (пин стабилен) или `--new-key` |
| Диагностика | `hcl server doctor`, `hcl server config show/validate` | конфиг, мастер-ключ, vault'ы, сертификат, пин, наличие `hcl-server` |
| Онбординг клиента | `hcl join` | join-URI → `client.toml`, `ca.pem`, `client.yaml`; проверка пина/CA |
| Клиент | `hcl status/token/secrets/renew/activity/trust/logout/doctor` | обёртки над `vault-client`; `hcl token` соблюдает контракт `key_cmd` |
| Брокер | `hcl broker`, `--install`, `--uninstall` | foreground, автозапуск (schtasks на Windows, systemd user unit на Linux) |
| Тесты | `crates/hcl/tests/cli.rs` | setup → provider → secret → client add → join → validate → doctor, плюс отказ битого URI |

Проверки: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace`, `python scripts/validate_specs.py`.

## Отличия от целевых спек

1. **Не один бинарь.** `hcl` — единая точка входа, но запускает проверенные
   `hcl-server` и `vault-client` как дочерние процессы. В релизе должно быть три файла.
2. **Нет `/v2` API.** Клиент and сервер общаются по существующему `/api/v1`.
3. **Нет `hcl login`.** Устройство получает join-URI от админа
   (`hcl server client add`). URI содержит долгоживущий токен и CA; срок 15 минут
   проверяется только на клиенте, одноразовость не обеспечена. `hcl login` возвращает
   понятную ошибку.
4. **ID клиентов — слаги** (`hcl-win-prod-01`), а не ULID. Переименование клиента
   меняет только `label`; `client rename` пока нет.
5. **`hcl status` требует запущенного брокера**: `vault-client --token` ходит через IPC,
   отдельного lease-status режима нет.
6. **TLS только self-signed.** `mode=auto` не делает ACME; после `tls renew --new-key`
   клиентам нужны `hcl trust --pin … --ca <cert.pem>` и перезапуск брокера.
7. **Установщики 1.2.0 не обновлены.** `deploy/install-server.sh` и
   `deploy/install-client.ps1` всё ещё ставят старые бинарники; one-line install для
   `hcl` появится вместе с релизом 2.0.0.
8. **`allow=auto`** не запоминает IP join'а: ограничение остаётся пустым, а привязка
   идёт по IP подтверждения (`bind_lease_to_peer_ip`).
9. **Нет** `audit`, `client rename`, отдельных grant'ов на direct-секреты,
   per-client переопределений провайдеров и `renewal`-политик сверх v1.

## Следующий этап

1. Слить `vault-server`/`vault-client` в библиотеку и оставить один бинарь `hcl`
   (multi-call по имени или подкомандам).
2. Добавить `/v2/enroll` с одноразовым секретом и `hcl login` с одобрением в Telegram;
   токен создаётся на сервере, join-URI перестаёт его содержать.
3. Перевести клиента на `/v2/leases` и `/v2/secrets`, оставив v1 только для прокси.
4. Обновить установщики и релизный пайплайн под `hcl` + `hcl-server` + `vault-client`.
5. ACME (`mode=acme`) и `hcl server tls renew` без рестарта (graceful reload).
