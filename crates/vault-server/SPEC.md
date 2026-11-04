---
id: hcl-vault-server
type: module-design
title: vault-server — HTTPS-сервис выдачи и реестр тенантов
status: draft
parent: hcl-architecture
depends-on:
  - hcl-api-contract
  - hcl-crypto-protocol
  - hcl-configuration
  - hcl-telegram-gateway
tags:
  - rust
  - axum
  - server
---

# vault-server

Единственный процесс, который держит мастер-ключ в памяти. Его задача — не допустить, чтобы этот ключ стал достаточным для выдачи: без решения человека сессия не покидает `pending`.

## Ответственность и границы

Владеет: реестром тенантов (hot reload), состоянием сессий, расшифровкой vault-файлов, перешифровкой payload под ключ клиента, лимитами, TLS-терминацией, аудитом метаданных в логах.

Не владеет: доставкой сообщений в Telegram (делегирует `telegram-gateway` через трейт), знанием о том, как клиент использует секрет, политикой пароля для `auth_token` (её задаёт админский CLI), хранением сессий между перезапусками.

## Состав процесса

| Модуль | Роль |
| --- | --- |
| `api` | Маршруты `axum`, экстракторы, маппинг ошибок в `ErrorEnvelope` |
| `registry` | `ClientRegistry` за `ArcSwap`: профили, поиск по `client_id`, hot reload |
| `session` | `SessionStore`, CAS-переходы, sweeper по TTL |
| `vault` | Чтение контейнера, вывод file key, расшифровка, атомарная перезапись |
| `crypto` | X25519, HKDF, AEAD, сборка AAD — та же семантика, что у клиента |
| `approval` | Связывание с трейтом `ApprovalChannel` из общего крейта `approval`; конкретная реализация подставляется из `telegram-gateway` в `main` |
| `admin` | Подкоманды CLI: токены, vault, `rekey`, `check` |
| `obs` | `tracing`, `request_id`, метрики |

## Состояние и конкурентность

```rust
pub struct AppState {
    pub registry: arc_swap::ArcSwap<ClientRegistry>,
    pub sessions: SessionStore,
    pub master_key: zeroize::Zeroizing<[u8; 32]>,
    pub approval: std::sync::Arc<dyn ApprovalChannel>,
    pub limits: LimitsConfig,
}

pub struct SessionStore {
    /// Ключ — 16 байт, значение — Arc<Mutex<..>>: критическая секция короткая,
    /// захватывается только на чтение/смену состояния.
    map: dashmap::DashMap<SessionId, std::sync::Arc<std::sync::Mutex<SessionRecord>>>,
    /// Счётчик ожидающих сессий на профиль для max_pending_sessions.
    pending: dashmap::DashMap<ClientId, std::sync::atomic::AtomicU8>,
}
```

Правила, которые делают состояние корректным:

- Любой переход состояния — под `Mutex<SessionRecord>` с проверкой текущего значения (CAS-семантика). Внешние вызовы (Telegram, запись ответа) выполняются **после** освобождения мьютекса; `await` внутри критической секции запрещён.
- Счётчик `pending` увеличивается до отправки в Telegram и уменьшается на любом терминальном переходе; при ошибке отправки — тоже уменьшается.
- Sweeper — отдельная `tokio`-задача с интервалом 1 с. Она переводит `pending`/`approved` с `now >= expires_at` в `expired`, зануляет `sk_s` и `payload`, снимает клавиатуру в Telegram.
- Двойной опрос статуса не может выдать payload дважды: переход `approved → consumed` выполняется в обработчике под мьютексом до записи тела ответа, второй запрос видит `consumed`.

## Маршруты

| Метод и путь | Обработчик | Что делает |
| --- | --- | --- |
| `POST /api/v1/session/init` | `init_session` | Аутентификация, лимиты, создание сессии, запрос одобрения |
| `GET /api/v1/session/status/{id}` | `get_status` | Чтение состояния; при `approved` — перешифровка и выдача |
| `DELETE /api/v1/session/{id}` | `cancel_session` | CAS в `cancelled`, снятие клавиатуры |
| `GET /api/v1/health` | `health` | `200 {"status":"ok"}` без аутентификации и без версии |
| `GET /metrics` | `metrics` | Только на loopback-листенере; вне `bind`-адреса |

Контракт запросов и ответов — `hcl-api-contract`. Сервер не добавляет полей сверх схемы.

### Порядок обработки `init`

1. Разобрать тело с `#[serde(deny_unknown_fields)]`. Токен в заголовке и в теле при расхождении — `400 invalid_request`.
2. Найти профиль. Нет профиля или Argon2id не сошёлся — одинаковый `401 invalid_credentials` (перечисление тенантов невозможно).
3. Проверить `enabled` и `allowed_cidrs`. Оба отказа маппятся в `403 client_disabled` с разными `message`: коды ошибок — грубый контракт, детализация живёт в сообщении, поведение клиента одинаково (не ретраить).
4. Проверить лимит `init` на профиль (внутри обработчика, по `client_id`) и на IP (слой middleware).
5. Проверить `max_pending_sessions`: атомарный инкремент, при превышении — `409 session_already_pending` без создания записи.
6. Сгенерировать `session_id`, `kdf_salt`, `approval_ref`, эфемерную пару `(sk_s, pk_s)`.
7. Вывести `shared` и проверить `was_contributory()`; низкопорядковая точка — `422 invalid_public_key`, счётчик уменьшается.
8. Вставить запись в состоянии `pending`.
9. `approval.request(...)` с таймаутом 5 с. Успех — `202`; ошибка канала — CAS в `cancelled`, `503 approval_channel_unavailable` с `Retry-After`.
10. Занулить `shared` и временные буферы; `sk_s` остаётся в записи до терминального перехода.

Vault на этом шаге **не** расшифровывается: ключ тенанта не должен попадать в память, пока человек не решил.

### Порядок обработки `status`

1. Аутентификация по Bearer, поиск профиля, поиск сессии в пространстве `client_id`.
2. Нет сессии (или она чужая) — `404 session_not_found`.
3. `pending` — `200` с `poll_after_ms`.
4. `approved` — прочитать vault, расшифровать, собрать payload, зашифровать под KEK, занулить открытый текст, CAS в `consumed`, `200` с конвертом. Ошибка расшифровки vault — CAS в `expired`, `500 internal_error`, лог `severity=error` с `client_id` и `session_id_prefix`.
5. `denied` — `200` с `decided_at`; `expired`/`cancelled` — `200` с соответствующим `state`; `consumed` — `410 session_closed`.

## Работа с vault

- Кеша расшифрованного vault нет: обновление файла администратором подхватывается со следующего одобрения.
- Чтение — под разделяемой блокировкой файла (`fs2`), админский CLI пишет под эксклюзивной.
- Формат контейнера и вывод ключей — `hcl-crypto-protocol`; путь — из профиля (`hcl-configuration`).
- Секреты после расшифровки живут в `BTreeMap<String, SecretString>` (`secrecy`), а не в `Zeroizing<BTreeMap<..>>`: у `BTreeMap` нет реализации `Zeroize`, и обёртка над контейнером стёрла бы только заголовок, оставив строки в куче. Это типовая ошибка, которую ревью ловит отдельно.
- Сериализация payload — `serde_json::to_writer` в предварительно выделенный `Zeroizing<Vec<u8>>`; структура payload не реализует `Debug`.
- На старте каждый vault расшифровывается и его открытый текст зануляется — это проверка конфигурации, а не прогрев кеша (см. таблицу валидации в `hcl-configuration`).

## Отвязка от Telegram

Сервер не знает про `teloxide`: он работает с трейтом, который реализует `telegram-gateway`.

```rust
#[async_trait::async_trait]
pub trait ApprovalChannel: Send + Sync {
    async fn request(&self, req: ApprovalRequest) -> Result<ApprovalHandle, ChannelError>;
    async fn withdraw(&self, handle: &ApprovalHandle, reason: WithdrawReason) -> Result<(), ChannelError>;
}

pub struct ApprovalRequest {
    pub client_id: ClientId,
    pub session_id: SessionId,
    pub approval_ref: [u8; 16],
    pub hostname: Option<String>,
    pub peer_ip: std::net::IpAddr,
    pub requested_at: std::time::SystemTime,
    pub expires_at: std::time::SystemTime,
}

pub enum ChannelError {
    Unavailable,
    RateLimited(std::time::Duration),
    RecipientMissing,
    Unauthorized,
}
```

Такая граница позволяет тестировать сервер без сети: в тестах используется `FakeChannel`, который записывает запросы и умеет «нажать кнопку» программно.

## Лимиты и слои

Порядок слоёв `tower` (снаружи внутрь):

1. `TraceLayer` — `request_id`, латентность, код ответа.
2. `RequestBodyLimitLayer` — 8 КиБ: тело `init` не превышает нескольких сотен байт.
3. `TimeoutLayer` — 15 с на запрос (включает отправку в Telegram).
4. `ConcurrencyLimitLayer` — 64 одновременных запроса на процесс.
5. Обработчик.

Сжатие ответов **отключено**: конверт и так бинарный, а сжатие ответов, содержащих секрет, добавляет класс атак через длину и не даёт выигрыша.

Лимиты по профилю — внутри обработчиков: ключом служит `client_id`, а не IP, потому что за одним NAT может стоять несколько хостов, и наоборот.

## Логирование

- Формат: JSON (`tracing-subscriber` + `tracing-journald`-подобный writer), поля `event`, `request_id`, `client_id`, `session_id_prefix` (8 символов), `state`, `peer_ip`, `http_status`, `elapsed_ms`.
- Никогда не логируются: `auth_token`, `auth_token_hash`, мастер-ключ, `sk_s`, KEK, открытый текст, `ciphertext`, тело запроса и ответа целиком.
- `Authorization` вырезается на уровне слоя трейсинга (`HeaderMap` редактируется до логирования), а не фильтром сообщений.
- Отказ в аутентификации логируется как `warn` с `client_id` (если он валиден как идентификатор) и беззначным хешем префикса токена — не самим токеном.
- Ошибка расшифровки vault — `error` с обязательным алертом: это означает повреждённый файл или рассинхрон ключей, а не пользовательскую ошибку.

## Завершение

1. `SIGTERM`/`SIGINT` (на Windows — `ctrl_c` и `SERVICE_CONTROL_STOP` при установке службой) → `axum` прекращает принимать соединения через `with_graceful_shutdown`.
2. До 5 с ожидания активных запросов.
3. Все `pending`-сессии переводятся в `cancelled`, сообщения в Telegram редактируются в «Сервис перезапускается».
4. Процесс выходит с `0`; `master_key` зануляется при drop (`Zeroizing`).

Перезапуск безопасен для клиентов: они получают `404 session_not_found` и завершаются с кодом `7` или `4`, а повторный запуск создаёт новую сессию.

## Метрики

Prometheus-текст на отдельном loopback-листенере:

| Метрика | Тип | Метки |
| --- | --- | --- |
| `hcl_sessions_created_total` | counter | — |
| `hcl_sessions_terminal_total` | counter | `state` ∈ {`approved`,`denied`,`expired`,`cancelled`,`consumed`} |
| `hcl_session_approval_latency_seconds` | histogram | — |
| `hcl_vault_decrypt_errors_total` | counter | — |
| `hcl_telegram_send_errors_total` | counter | `kind` ∈ {`unavailable`,`rate_limited`,`recipient_missing`} |

`client_id` в метки не выносится: это раздувает кардинальность и превращает метрики в перечень тенантов. Детализация по тенанту — в логах.

## Админский CLI

Тот же бинарник, подкоманды `hcl-server <cmd>`:

| Команда | Назначение |
| --- | --- |
| `token new --client <id>` | Печатает новый `auth_token` один раз в `stdout` |
| `vault create --client <id> --in <plain.json>` | Создаёт зашифрованный vault (атомарно, `0600`) |
| `vault update --client <id> --in <plain.json>` | Перезаписывает, увеличивает `generation`, меняет `file_salt` |
| `vault show-meta --client <id>` | Печатает заголовок контейнера: версия, `generation`, дата — без расшифровки |
| `rekey --old-key-env … --new-key-env …` | Перешифровка всех vault под новый мастер-ключ |
| `check --config <path>` | Валидация конфига и проверка расшифровки каждого vault; код `0`/`2` для CI |
| `serve` | Запуск сервиса (по умолчанию при отсутствии подкоманды) |

Открытый JSON на входе `vault create/update` — ответственность администратора: CLI предупреждает в `stderr`, что файл не удалён, и не пытается его занулить (это чужой процесс).

## Тестирование

- Интеграционные тесты на реальном `axum`-сервере с самоподписанным сертификатом (`rcgen`): полный цикл `init → approve → status → consumed`.
- `FakeChannel` для сценариев: отказ approver'а, истечение TTL, гонка «approval против expiry», двойное нажатие кнопки.
- Конкурентность: два параллельных `status` на `approved` → ровно один получает конверт, второй получает `410`.
- Vault: фикстуры с фиксированным мастер-ключом; тесты на подмену `client_id` в AAD, на битый тег, на усечённый файл.
- Hot reload: изменение `enabled`, удаление профиля с `pending`-сессией, отзыв `auth_token_hash` без рестарта.
- Отсутствие утечек: тест, который собирает все `tracing`-события за прогон и проверяет, что ни одно поле не содержит значения секрета из фикстуры.
