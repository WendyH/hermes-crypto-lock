# Hermes Crypto Lock

Спецификация системы выдачи секретов для Hermes Agent: секрет покидает VPS только после подтверждения владельцем в Telegram и только в оперативную память того хоста, который его запросил.

**Статус:** `draft` — спеки ждут ревью; кода ещё нет. Этот репозиторий содержит только спеку-граф.

## С чего начать

1. [`goal-and-requirements.md`](goal-and-requirements.md) — что за продукт, для кого, чего он **не** делает.
2. [`architecture.md`](architecture.md) — компоненты, мультитенантность, модель угроз из 12 строк, инварианты.
3. [`specs/crypto-protocol.md`](specs/crypto-protocol.md) — примитивы, жизненный цикл сессии, правила зануления.

Дальше — по задаче: контракт нужен клиенту и серверу одновременно, конфигурация — только эксплуатации.

## Карта спеков

| Спека | Файл | О чём |
| --- | --- | --- |
| `hcl-goal` | [`goal-and-requirements.md`](goal-and-requirements.md) | Цель, роли, JTBD, Non-Goals, стек |
| `hcl-architecture` | [`architecture.md`](architecture.md) | Топология, изоляция тенантов, угрозы, инварианты |
| `hcl-crypto-protocol` | [`specs/crypto-protocol.md`](specs/crypto-protocol.md) | X25519 + HKDF + AES-256-GCM, AAD, состояния, зануление |
| `hcl-configuration` | [`specs/configuration.md`](specs/configuration.md) | `ClientProfile`, конфиг клиента, токены, `rekey` |
| `hcl-api-contract` | [`specs/api-contract.md`](specs/api-contract.md) | OpenAPI 3.1, каталог ошибок, лимиты |
| `hcl-vault-client` | [`crates/vault-client/SPEC.md`](crates/vault-client/SPEC.md) | CLI, дисциплина `stdout`, пиннинг, релизный профиль |
| `hcl-vault-server` | [`crates/vault-server/SPEC.md`](crates/vault-server/SPEC.md) | Axum, состояния сессий, vault, админ-CLI |
| `hcl-telegram-gateway` | [`crates/telegram-gateway/SPEC.md`](crates/telegram-gateway/SPEC.md) | Маршрутизация, авторизация решения, гонки |

Граф связей: `goal → architecture → {crypto-protocol, configuration, api-contract} → модули`. Проверяется инструментом `spec_validate` (висячих ссылок нет).

## Три решения, определяющие всё остальное

- **X25519 + HKDF-SHA256 + AES-256-GCM** вместо RSA-4096-OAEP: эфемерная пара на сессию даёт forward secrecy, ключ занимает 32 байта, генерация не тормозит на Windows Server 2019.
- **Отказ по умолчанию**: без явного нажатия approver'а в Telegram выдача не происходит ни при каком состоянии сервера. Ошибка доставки в Telegram — это отказ, а не «попробуем ещё».
- **`stdout` клиента — единственный контракт с Hermes Agent**: ровно один JSON-объект при успехе и пусто при ошибке. Любая диагностика уходит в `stderr` и файл в кэш-каталоге ОС.

## Чего система не защищает

Хост, где прямо сейчас работает root/администратор, читает память процесса и пайп. Swap, core dump и дамп RAM сервера в момент между расшифровкой vault и перешифровкой — тоже вне гарантий. Это зафиксировано в Non-Goals `hcl-goal` и в остаточных рисках `architecture.md`; формулировки в маркетинговых материалах не должны это маскировать.

## Статус спеков

Все восемь файлов — `status: draft`. Перевод в `active` — после ревью; `active` означает «в силе и развивается вместе с проектом», а не «готово и закрыто».
