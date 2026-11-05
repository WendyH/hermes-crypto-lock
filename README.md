# Hermes Crypto Lock

Спецификация системы защиты и выдачи секретов для `Hermes Agent` на недоверенных и разделяемых серверах (включая хосты, где у других пользователей есть права локального администратора): внешние API-ключи в режиме `proxy` **никогда не покидают VPS**, а временный прокси-токен (`lease_token`) и локальные `direct`-секреты выдаются в RAM хоста только после подтверждения владельцем в Telegram и могут быть отозваны одной кнопкой.

**Статус:** `active` — спеки одобрены и в силе; кода ещё нет. Этот репозиторий содержит только спеку-граф.

## С чего начать

1. [`goal-and-requirements.md`](goal-and-requirements.md) — что за продукт, гибридная модель `proxy` + `direct`, чего он **не** делает.
2. [`architecture.md`](architecture.md) — компоненты (`SessionStore`, `LeaseStore`, Secretless Egress Proxy), мультитенантность, модель угроз из 13 строк, инварианты.
3. [`specs/crypto-protocol.md`](specs/crypto-protocol.md) — примитивы (X25519 + HKDF + AES-256-GCM + BLAKE3), 44-байтный заголовок `HCL1`, идемпотентная выдача с `ack`, правила зануления.

Дальше — по задаче: контракт нужен клиенту и серверу одновременно, конфигурация — только эксплуатации.

## Карта спеков

| Спека | Файл | О чём |
| --- | --- | --- |
| `hcl-goal` | [`goal-and-requirements.md`](goal-and-requirements.md) | Цель, роли, JTBD, Non-Goals, стек |
| `hcl-architecture` | [`architecture.md`](architecture.md) | Топология, изоляция тенантов, угрозы, инварианты |
| `hcl-crypto-protocol` | [`specs/crypto-protocol.md`](specs/crypto-protocol.md) | X25519 + HKDF + AES-256-GCM + BLAKE3, заголовок `HCL1`, `ack`, зануление |
| `hcl-configuration` | [`specs/configuration.md`](specs/configuration.md) | `ClientProfile`, `UpstreamRoute`, `lease_ttl_seconds`, CLI `--stdin` |
| `hcl-api-contract` | [`specs/api-contract.md`](specs/api-contract.md) | OpenAPI 3.1 (`init`, `status`, `ack`, `/proxy/{route}/{*path}`), лимиты |
| `hcl-vault-client` | [`crates/vault-client/SPEC.md`](crates/vault-client/SPEC.md) | CLI, вывод `secrets` + `proxies`, пиннинг, релизный профиль |
| `hcl-vault-server` | [`crates/vault-server/SPEC.md`](crates/vault-server/SPEC.md) | Axum, `SessionStore`, `LeaseStore`, потоковый Egress Proxy, админ-CLI |
| `hcl-telegram-gateway` | [`crates/telegram-gateway/SPEC.md`](crates/telegram-gateway/SPEC.md) | Маршрутизация, авторизация решения, кнопка живого отзыва `Revoke` |

Граф связей: `goal → architecture → {crypto-protocol, configuration, api-contract} → модули`. Проверяется инструментом `spec_validate` (висячих ссылок нет).

## Четыре решения, определяющие всё остальное

- **Гибридный Secretless Egress Proxy (`proxy` + `direct`)**: для внешних HTTP/LLM API настоящий ключ (`sk-...`) никогда не покидает VPS — агент на хосте получает временный `lease_token`, привязанный к IP хоста и декларативным маршрутам `/proxy/{route}/{*path}`, который можно мгновенно отозвать кнопкой «🛑 Отозвать сессию» в Telegram.
- **X25519 + HKDF-SHA256 + AES-256-GCM + BLAKE3** вместо RSA-4096-OAEP и Argon2id на горячем пути: эфемерная пара на сессию даёт forward secrecy, а проверка 256-битных CSPRNG-токенов через BLAKE3 за константное время защищает сервер от CPU/RAM DoS.
- **Отказ по умолчанию и ленивая расшифровка vault**: до нажатия «Одобрить» в Telegram vault-файл не расшифровывается (количество маршрутов и секретов читается из открытого аутентифицированного заголовка `HCL1`).
- **`stdout` клиента — единственный контракт с Hermes Agent**: ровно один JSON-объект (`secrets`, `proxies`, `lease_expires_at`) при успехе и пусто при ошибке, после чего клиент подтверждает доставку через `POST /session/{id}/ack`.

## Остаточные риски на разделяемых серверах

Для секретов в режиме `proxy` дамп памяти `Hermes Agent` чужим локальным администратором **не раскрывает реальный API-ключ** — атакующий видит только временный `lease_token`, работающий только с IP этого хоста, только к объявленным маршрутам и до нажатия кнопки «🛑 Отозвать сессию» в Telegram. Для секретов в режиме `direct` (локальные не-HTTP пароли/ключи) локальный `root` / `SYSTEM` по-прежнему может прочитать значение из памяти процесса агента в момент работы. Это различие явно зафиксировано в `hcl-goal` и `hcl-architecture`.

## Статус спеков

Все восемь файлов — `status: active`: граф прошёл ревью и служит базой для реализации. `active` означает «в силе и развивается вместе с проектом», а не «готово и закрыто»: любое изменение поведения, границы или контракта обновляет соответствующую спеку в том же изменении.
