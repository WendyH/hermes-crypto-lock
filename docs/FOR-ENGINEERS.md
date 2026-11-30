# Hermes Crypto Lock — для инженеров

Техническая спецификация системы защиты и выдачи секретов для `Hermes Agent` на недоверенных и разделяемых серверах (включая хосты, где у других пользователей есть права локального администратора): внешние API-ключи в режиме `proxy` **никогда не покидают VPS**, а временный прокси-токен (`lease_token`) и локальные `direct`-секреты выдаются в RAM хоста только после подтверждения владельцем в Telegram и могут быть отозваны одной кнопкой.

**Статус:** десять спеков `active`, Rust-воркспейс и Hermes-интеграция (lease-broker + Python-плагин) реализованы и покрыты тестами.

## Установка

**Самый простой путь — [QUICKSTART.md](../QUICKSTART.md):** скачать один установщик
из Releases и ответить на три вопроса (адрес сервера, `client_id`, токен; pin
спрашивается следом). Установщик сам проверит SHA-256, заполнит `vault.yaml`,
включит плагин `hcl` в Hermes и зарегистрирует broker как службу. Для
автоматизации те же значения можно передать параметрами или через переменные
окружения — мастер тогда не запускается.

Готовые бинарники, установщики и `SHA256SUMS` — в [Releases](https://github.com/WendyH/hermes-crypto-lock/releases).

Репозиторий приватный, поэтому установщику нужен токен с правом `Contents: read`.
Один раз на хосте:

```bash
export HCL_GITHUB_TOKEN=github_pat_...          # или ghp_...
gh release download v1.0.1 -R WendyH/hermes-crypto-lock \
  -p install-server.sh -p install-client.sh -p SHA256SUMS
```

```bash
# сервер, Linux (root, systemd)
sudo --preserve-env=HCL_GITHUB_TOKEN bash install-server.sh --version 1.0.1

# клиент, Linux
sudo --preserve-env=HCL_GITHUB_TOKEN bash install-client.sh --version 1.0.1 --broker --user hermes
```

Windows-клиент (PowerShell администратора):

```powershell
$env:HCL_GITHUB_TOKEN = "github_pat_..."
gh release download v1.0.1 -R WendyH/hermes-crypto-lock -p install-client.ps1
.\install-client.ps1 -Version 1.0.1
```

Без `gh` скачайте assets из веб-интерфейса Releases под своей учётной записью.
Если репозиторий станет публичным, те же команды работают без токена.
Пошаговая инструкция, настройка TLS/пина, vault, broker и удаление —
[`deploy/INSTALL.md`](../deploy/INSTALL.md).

## Реализация

| Крейт | Что внутри |
| --- | --- |
| `hcl-core` | Wire-типы, X25519/HKDF/AES-256-GCM, BLAKE3-токены, контейнер `HCL1`, base64url |
| `hcl-config` | `server.yaml` / `vault.yaml`, валидация, hot reload, пины SPKI |
| `approval` | Трейты `ApprovalChannel` / `DecisionSink`, `FakeChannel` для тестов |
| `vault-server` | Axum API, `SessionStore`/`LeaseStore`, Egress Proxy, метрики, админ-CLI |
| `telegram-gateway` | `teloxide`-поллинг, кнопки Approve/Deny/Revoke, маршрутизация чатов |
| `vault-client` | Одноразовый CLI и lease-broker: handshake, пиннинг, IPC (named pipe/Unix-сокет), `--token`, `--secrets`, `ack` |
| `integrations/hermes` | Secret-source плагин Hermes (`hcl/`: `plugin.yaml` + `__init__.py` + `broker.py`) и CLI-отладчик `secrets_hcl.py`, читают `direct`-секреты из broker'а |

```bash
cargo build --release
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
python scripts/validate_specs.py
```

CI (`.github/workflows/ci.yml`) прогоняет это на Ubuntu и Windows, плюс `cargo audit`
и проверку, что в графе зависимостей и в таблице импортов релизного бинарника нет OpenSSL
(AC-36: MSVC-сборка со статическим CRT, только системные DLL).

Бинарники: `target/release/hcl-server` (сервер + админ-CLI) и `target/release/vault-client` (command helper для Hermes Agent). Telegram-шлюз запускается внутри `hcl-server`; отдельного процесса нет.

```bash
# сервер (TLS обязателен; ключ — в HERMES_MASTER_KEY)
HERMES_MASTER_KEY=... target/release/hcl-server --config server.yaml serve

# проверка конфига и всех vault без запуска
target/release/hcl-server check --config server.yaml

# выдача секретов агенту: ровно один JSON в stdout
target/release/vault-client --config vault.yaml

# долгоживущий broker на хосте: лиз в RAM + локальный IPC
target/release/vault-client --broker --config vault.yaml

# key_cmd для Hermes: ровно один JSON {access_token, expires_in} из RAM broker'а
target/release/vault-client --token --route openai --config vault.yaml
```

`--token` печатает **весь JSON-объект** (таков контракт `key_cmd` Hermes), а не голый
токен. Для ручного `curl` берите поле `access_token`: если подставить в заголовок
всю строку вывода, сервер ответит `401 lease_expired_or_revoked`.

```powershell
$json  = & .\vault-client.exe --token --route e2e --config vault.yaml
$lease = ($json | ConvertFrom-Json).access_token  # hcl_lease_* , длина 53
curl.exe -H "x-hcl-lease-token: $lease" --cacert ca.pem `
  https://vault.example.com:9443/api/v1/lease/status
```

```bash
lease=$(vault-client --token --route e2e --config vault.yaml \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
curl -H "x-hcl-lease-token: $lease" --cacert ca.pem \
  https://vault.example.com:9443/api/v1/lease/status
```

Перед первым запуском создайте профиль (`token new`, `vault create`) — команды описаны в [`crates/vault-server/SPEC.md`](../crates/vault-server/SPEC.md#админский-cli), пошаговый runbook — в [`deploy/README.md`](../deploy/README.md).

## С чего начать

1. [`goal-and-requirements.md`](../goal-and-requirements.md) — что за продукт, гибридная модель `proxy` + `direct`, чего он **не** делает.
2. [`architecture.md`](../architecture.md) — компоненты (`SessionStore`, `LeaseStore`, Secretless Egress Proxy), мультитенантность, модель угроз из 13 строк, инварианты.
3. [`specs/crypto-protocol.md`](../specs/crypto-protocol.md) — примитивы (X25519 + HKDF + AES-256-GCM + BLAKE3), 44-байтный заголовок `HCL1`, идемпотентная выдача с `ack`, правила зануления.

Дальше — по задаче: контракт нужен клиенту и серверу одновременно, конфигурация — только эксплуатации.

## Карта спеков

| Спека | Файл | О чём |
| --- | --- | --- |
| `hcl-goal` | [`goal-and-requirements.md`](../goal-and-requirements.md) | Цель, роли, JTBD, Non-Goals, стек |
| `hcl-architecture` | [`architecture.md`](../architecture.md) | Топология, изоляция тенантов, угрозы, инварианты |
| `hcl-crypto-protocol` | [`specs/crypto-protocol.md`](../specs/crypto-protocol.md) | X25519 + HKDF + AES-256-GCM + BLAKE3, заголовок `HCL1`, `ack`, зануление |
| `hcl-configuration` | [`specs/configuration.md`](../specs/configuration.md) | `ClientProfile`, `UpstreamRoute`, `lease_ttl_seconds`, CLI `--stdin` |
| `hcl-api-contract` | [`specs/api-contract.md`](../specs/api-contract.md) | OpenAPI 3.1 — [`specs/openapi.yaml`](../specs/openapi.yaml), лимиты, ошибки |
| `hcl-acceptance` | [`specs/acceptance.md`](../specs/acceptance.md) | AC-01…AC-43 и их привязка к тестам |
| `hcl-hermes-integration` | [`specs/hermes-integration.md`](../specs/hermes-integration.md) | IPC v1, `key_cmd`, secret-source плагин, lease-broker и детект отзыва |
| `hcl-vault-client` | [`crates/vault-client/SPEC.md`](../crates/vault-client/SPEC.md) | CLI, вывод `secrets` + `proxies`, пиннинг, релизный профиль |
| `hcl-vault-server` | [`crates/vault-server/SPEC.md`](../crates/vault-server/SPEC.md) | Axum, `SessionStore`, `LeaseStore`, потоковый Egress Proxy, админ-CLI |
| `hcl-telegram-gateway` | [`crates/telegram-gateway/SPEC.md`](../crates/telegram-gateway/SPEC.md) | Маршрутизация, авторизация решения, кнопка живого отзыва `Revoke` |

Граф связей: `goal → architecture → {crypto-protocol, configuration, api-contract} → модули`; приёмка и интеграция — производные. Проверяется `scripts/validate_specs.py` (висячих ссылок и нерезолвнутых `$ref` нет).

## Четыре решения, определяющие всё остальное

- **Гибридный Secretless Egress Proxy (`proxy` + `direct`)**: для внешних HTTP/LLM API настоящий ключ (`sk-...`) никогда не покидает VPS — агент на хосте получает временный `lease_token`, привязанный к IP хоста и декларативным маршрутам `/proxy/{route}/{*path}`, который можно мгновенно отозвать кнопкой «🛑 Закрыть доступ» в Telegram.
- **X25519 + HKDF-SHA256 + AES-256-GCM + BLAKE3** вместо RSA-4096-OAEP и Argon2id на горячем пути: эфемерная пара на сессию даёт forward secrecy, а проверка 256-битных CSPRNG-токенов через BLAKE3 за константное время защищает сервер от CPU/RAM DoS.
- **Отказ по умолчанию и ленивая расшифровка vault**: до нажатия «Одобрить» в Telegram vault-файл не расшифровывается (количество маршрутов и секретов читается из открытого аутентифицированного заголовка `HCL1`).
- **Два контракта с Hermes Agent**: одноразовый режим печатает ровно один JSON-объект (`secrets`, `proxies`, `lease_expires_at`) и подтверждает доставку через `POST /session/{id}/ack`, а режим `--broker` держит лиз в RAM: `key_cmd` получает `{access_token, expires_in}` за миллисекунды, secret-source плагин — `direct`-секреты один раз.

## Остаточные риски на разделяемых серверах

Для секретов в режиме `proxy` дамп памяти `Hermes Agent` чужим локальным администратором **не раскрывает реальный API-ключ** — атакующий видит только временный `lease_token`, работающий только с IP этого хоста, только к объявленным маршрутам и до нажатия кнопки «🛑 Закрыть доступ» в Telegram. Для секретов в режиме `direct` (локальные не-HTTP пароли/ключи) локальный `root` / `SYSTEM` по-прежнему может прочитать значение из памяти процесса агента в момент работы. Это различие явно зафиксировано в `hcl-goal` и `hcl-architecture`.

## Статус спеков

Все десять файлов — `status: active`: граф прошёл ревью и служит базой для реализации. `active` означает «в силе и развивается вместе с проектом», а не «готово и закрыто»: любое изменение поведения, границы или контракта обновляет соответствующую спеку в том же изменении.

---

Обычный читатель начинает с [главной страницы](../README.md) и [быстрого старта](../QUICKSTART.md).
Этот файл сохраняет полную техническую версию документа: крейты, контракты, спеки и инварианты.
