---
id: hcl-vault-server
type: module-design
title: vault-server — HTTPS-сервис выдачи и реестр тенантов
status: active
parent: hcl-architecture
depends-on: [hcl-api-contract, hcl-crypto-protocol, hcl-configuration, hcl-telegram-gateway]
tags: [rust, axum, server]
---

# vault-server

Единственный процесс, который держит мастер-ключ в памяти. Его задача — не допустить, чтобы этот ключ стал достаточным для выдачи: без решения человека сессия не покидает `pending`.

## Ответственность и границы

Владеет: реестром тенантов (hot reload), состоянием сессий (`SessionStore`), активными прокси-лизами (`LeaseStore`), расшифровкой vault-файлов, перешифровкой payload под ключ клиента, потоковым Secretless Egress Proxy к внешним API, лимитами, TLS-терминацией, аудитом метаданных в логах.

Не владеет: доставкой сообщений в Telegram (делегирует `telegram-gateway` через трейт), знанием о бизнес-логике `Hermes Agent`, хранением сессий и прокси-лизов между перезапусками.

## Состав процесса

| Модуль | Роль |
| --- | --- |
| `api` | Маршруты `axum` (`/api/v1/session/*`, `/api/v1/lease/status`, `/api/v1/health`), экстракторы, маппинг ошибок в `ErrorEnvelope` |
| `proxy` | Потоковый Egress Proxy `/proxy/{route}/{*path}`, проверка `LeaseRecord`, подстановка `proxy_secrets`, поддержка SSE |
| `registry` | `ClientRegistry` за `ArcSwap`: профили, поиск по `client_id`, hot reload с отзывом лизов удалённых/отключённых тенантов |
| `session` | `SessionStore`, CAS-переходы сессий, sweeper по TTL |
| `lease` | `LeaseStore`: активные прокси-лизы, привязка к IP, отзыв по `approval_ref` |
| `state` | `AppState`: реестр, хранилища, мастер-ключ, `DecisionSink` для Telegram, `reload` и односекундный sweeper |
| `envelope` | Сборка единственного зашифрованного конверта для одобренной сессии |
| `vault` | Чтение 44-байтного заголовка `HCL1`, вывод file key, расшифровка, атомарная перезапись |
| `error` | `ErrorEnvelope` контракта и по-запросный контекст для корреляции логов |
| `rate_limit` | Fixed-window лимиты на клиента, адрес пира и лиз |
| `metrics` | Prometheus-текст на loopback-листенере |
| `admin` | Подкоманды CLI: токены, vault (`--stdin`, `set`, `show-meta`), `rekey`, `check` |

Криптопримитивы (X25519, HKDF, AEAD, BLAKE3-256, сборка AAD) и трейт `ApprovalChannel`
приходят из общих крейтов `hcl-core` и `approval`: у сервера нет своих модулей `crypto`
и `approval`, конкретная реализация канала подставляется из `telegram-gateway` в `main`.
Наблюдаемость — `tracing` в `main` и модуль `metrics`, отдельного модуля `obs` нет.

## Состояние и конкурентность

```rust
pub struct AppState {
    pub registry: arc_swap::ArcSwap<ClientRegistry>,
    pub sessions: SessionStore,
    pub leases: LeaseStore,
    pub master_key: zeroize::Zeroizing<[u8; 32]>,
    pub approval: std::sync::Arc<dyn ApprovalChannel>,
    pub upstream_client: reqwest::Client,
    pub limits: LimitsConfig,
}

pub struct SessionStore {
    /// Ключ — 16 байт, значение — Arc<Mutex<..>>: критическая секция короткая,
    /// захватывается только на чтение/смену состояния.
    map: dashmap::DashMap<SessionId, std::sync::Arc<std::sync::Mutex<SessionRecord>>>,
    /// Счётчик ожидающих сессий на профиль для max_pending_sessions.
    pending: dashmap::DashMap<ClientId, std::sync::atomic::AtomicU8>,
}

pub struct LeaseStore {
    /// Ключ — BLAKE3-256 хеш от lease_token ([u8; 32]).
    by_token_hash: dashmap::DashMap<[u8; 32], std::sync::Arc<LeaseRecord>>,
    /// Индекс по approval_ref для мгновенного отзыва кнопкой «🛑 Закрыть доступ» в Telegram.
    by_approval_ref: dashmap::DashMap<[u8; 16], [u8; 32]>,
}

pub struct LeaseRecord {
    pub client_id: ClientId,
    pub approval_ref: [u8; 16],
    pub peer_ip: std::net::IpAddr,
    pub bind_to_ip: bool,
    pub expires_at: std::time::SystemTime,
    pub revoked: std::sync::atomic::AtomicBool,
    /// Расшифрованные proxy_secrets этого тенанта в памяти только на время жизни лиза.
    pub proxy_secrets: std::collections::BTreeMap<String, secrecy::SecretString>,
}
```

Правила, которые делают состояние корректным:

- Любой переход состояния — под `Mutex<SessionRecord>` с проверкой текущего значения (CAS-семантика). Внешние вызовы (Telegram, запись ответа) выполняются **после** освобождения мьютекса; `await` внутри критической секции запрещён.
- Счётчик `pending` увеличивается до отправки в Telegram и уменьшается на любом терминальном переходе; при ошибке отправки — тоже уменьшается.
- Sweeper — отдельная `tokio`-задача с интервалом 1 с. Она переводит `pending`/`approved` сессии с `now >= expires_at` в `expired`, зануляет `sk_s` и `payload`, снимает клавиатуру в Telegram; одновременно она удаляет из `LeaseStore` истёкшие `LeaseRecord` (`now >= lease.expires_at`), зануляя их `proxy_secrets`, и обновляет сообщение в Telegram на «⌛ Сессия истекла».
- Повторный опрос `GET /status` до вызова `POST /session/{id}/ack` идемпотентно возвращает зашифрованный `EncryptedEnvelope` (он был собран один раз под одноразовый `pk_c`, после чего открытый текст и `sk_s` уже занулены). Как только клиент вызывает `POST /session/{id}/ack`, конверт удаляется из памяти, а сессия переходит в `consumed` (последующие запросы статуса получают `410`).

## Маршруты

| Метод и путь | Обработчик | Что делает |
| --- | --- | --- |
| `POST /api/v1/session/init` | `init_session` | Аутентификация, чтение заголовка `HCL1`, создание сессии, запрос одобрения |
| `GET /api/v1/session/status/{id}` | `get_status` | Чтение состояния; при `approved` — выдача зашифрованного конверта |
| `POST /api/v1/session/{id}/ack` | `ack_session` | CAS `approved → consumed`, удаление конверта из памяти |
| `DELETE /api/v1/session/{id}` | `cancel_session` | CAS в `cancelled`, снятие клавиатуры |
| `GET /api/v1/lease/status` | `lease_status` | Жизненный цикл лиза: `active` с `expires_at` или `expired_or_revoked`; без секретов и тенанта |
| `ANY /proxy/{route}/{*path}` | `proxy_request` | Проверка `lease_token` и IP, подстановка `proxy_secrets`, потоковое проксирование |
| `GET /api/v1/health` | `health` | `200 {"status":"ok"}` без аутентификации и без версии |
| `GET /metrics` | `metrics` | Только на loopback-листенере; вне `bind`-адреса |

Контракт запросов и ответов — `hcl-api-contract`. Сервер не добавляет полей сверх схемы.

### Порядок обработки `init`

1. Разобрать тело с `#[serde(deny_unknown_fields)]`. Токен в заголовке и в теле при расхождении — `400 invalid_request`.
2. Вычислить `BLAKE3("hcl/v1/auth-token\0" || auth_token)` и найти профиль. Если профиля нет — выполнить холостое сравнение `ConstantTimeEq` с нулевым буфером; если профиль есть — сравнить с `auth_token_hash` через `ConstantTimeEq`. Оба отказа дают одинаковый `401 invalid_credentials` за одинаковое время (перечисление тенантов и CPU/RAM DoS невозможны).
3. Проверить `enabled` и `allowed_cidrs`. Оба отказа маппятся в `403 client_disabled` с разными `message`.
4. Проверить лимит `init` на профиль (внутри обработчика, по `client_id`) и на IP (слой middleware).
5. Проверить `max_pending_sessions`: атомарный инкремент, при превышении — `409 session_already_pending` без создания записи.
6. Прочитать 44-байтный заголовок `HCL1` из `vault_file_path` (без расшифровки тела) и извлечь `direct_count` и `proxy_count`.
7. Сгенерировать `session_id`, `kdf_salt`, `approval_ref`, эфемерную пару `(sk_s, pk_s)`.
8. Вывести `shared` и проверить `was_contributory()`; низкопорядковая точка — `422 invalid_public_key`, счётчик уменьшается.
9. Вставить запись в состоянии `pending`.
10. `approval.request(...)` с таймаутом 5 с (передавая `direct_count` и `proxy_count`). Успех — `202`; ошибка канала — CAS в `cancelled`, `503 approval_channel_unavailable` с `Retry-After`.
11. Занулить `shared` и временные буферы; `sk_s` остаётся в записи до перехода в `approved`.

Vault на этом шаге **не** расшифровывается: ключ тенанта не попадает в память, пока человек не решил.

### Порядок обработки `status` и `ack`

1. Аутентификация по Bearer (BLAKE3-256 + `ConstantTimeEq`), поиск профиля, поиск сессии в пространстве `client_id`.
2. Нет сессии (или она чужая) — `404 session_not_found`.
3. `pending` — `200` с `poll_after_ms`.
4. `approved` — если `payload` ещё не собран (или был подготовлен в момент клика «Одобрить»), прочитать vault, расшифровать, сверить `direct_count`/`proxy_count`/`generation`, создать `LeaseRecord` в `LeaseStore` (если есть `proxy_routes`), зашифровать конверт под KEK, занулить открытый текст и `sk_s`, сохранить `EncryptedEnvelope` в записи сессии и отдать `200` с конвертом. При повторном `GET /status` до `ack` отдаётся тот же кэшированный `EncryptedEnvelope`.
5. `POST /api/v1/session/{id}/ack` переводит `approved → consumed`, очищает `payload` в записи сессии и возвращает `204`.
6. `denied` — `200` с `decided_at`; `expired`/`cancelled` — `200` с соответствующим `state`; `consumed` — `410 session_closed`.

### Порядок обработки Secretless Egress Proxy (`ANY /proxy/{route}/{*path}`)

1. Извлечь `lease_token` из `Authorization: Bearer <token>` или `X-Hcl-Lease-Token`. Вычислить `BLAKE3("hcl/v1/lease-token\0" || token)` и найти `LeaseRecord` в `LeaseStore`. Если не найден, истёк или `revoked == true` — `401 lease_expired_or_revoked`.
2. Если `lease.bind_to_ip == true` и `peer_ip != lease.peer_ip` — `403 lease_ip_mismatch` и `warn` в лог.
3. Проверить, что профиль в текущем `ClientRegistry` включён (`enabled == true`), маршрут `{route}` существует в `proxy_routes`, HTTP-метод входит в `allowed_methods`, а `/{path}` (после нормализации без `..`) начинается с `route.path_prefix`. При нарушении — `403 route_not_allowed`.
4. Применить лимит `proxy_per_minute_per_lease`.
5. Сформировать целевой URL `route.upstream_url.join(path)` с сохранением query-строки. Удалить заголовки `Authorization`, `X-Hcl-Lease-Token`, `Host` и hop-by-hop заголовки; подставить заголовок `route.inject_header` со значением `route.inject_format`, где `{secret}` заменён на `lease.proxy_secrets[&route.secret_key]`.
6. Отправить запрос через `upstream_client` и стримить тело ответа (включая SSE `text/event-stream`) обратно клиенту без буферизации всего ответа в памяти. Если во время стриминга владелец нажимает «🛑 Закрыть доступ» в Telegram, `revoked` переключается в `true`, и поток принудительно закрывается.

### Порядок обработки `GET /api/v1/lease/status`

1. Извлечь `lease_token` из `Authorization: Bearer` или `X-Hcl-Lease-Token`; вычислить BLAKE3-хеш и найти `LeaseRecord`. Неизвестный токен — `401 lease_expired_or_revoked` (без отличий от несуществующего лиза).
2. Применить счётчик `proxy_per_minute_per_lease`.
3. Если `bind_to_ip` и `peer_ip != lease.peer_ip` — `403 lease_ip_mismatch`.
4. Известный лиз с `revoked == true` или `now >= expires_at` — `200 {"state":"expired_or_revoked"}`, живой — `200 {"state":"active","expires_at":...}`. Значения `proxy_secrets`, `client_id` и `approval_ref` не сериализуются.

Эндпоинт нужен только on-host broker'у: без него отзыв в Telegram был бы виден лишь по истечении лиза.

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
    pub direct_secret_count: u16,
    pub proxy_route_count: u16,
    pub lease_ttl_seconds: u32,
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

1. `SIGTERM`/`SIGINT` (на Windows — `ctrl_c`) → `axum` прекращает принимать соединения через `with_graceful_shutdown`. `SERVICE_CONTROL_STOP` не реализован: при установке службой Windows завершает процесс принудительно.
2. До 5 с ожидания активных запросов.
3. Все `pending`-сессии переводятся в `cancelled`, сообщения в Telegram редактируются в «Сервис перезапускается».
4. Процесс выходит с `0`; `master_key` зануляется при drop (`Zeroizing`).

Перезапуск безопасен для клиентов: они получают `session_closed` и завершаются с кодом `9`, а повторный запуск создаёт новую сессию.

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
| `token new --client <id>` | Печатает новый `auth_token` один раз в `stdout`, а его `blake3$...`-хеш — в `stderr` |
| `vault create --client <id> --stdin` | Читает JSON из `stdin` и создаёт зашифрованный vault (атомарно, `0600`) без файлов на диске |
| `vault update --client <id> --stdin` | Перезаписывает vault из `stdin`, увеличивает `generation`, меняет `file_salt` и `nonce` |
| `vault set --client <id> [--proxy \| --direct] <KEY>` | Интерактивно читает значение одного секрета без эха (`rpassword`) и обновляет контейнер |
| `vault show-meta --client <id>` | Печатает 44-байтный заголовок контейнера (`format_version`, `generation`, `direct_count`, `proxy_count`) без расшифровки |
| `rekey --old-key-env … --new-key-env …` | Перешифровка всех vault под новый мастер-ключ |
| `check --config <path>` | Валидация конфига и проверка расшифровки каждого vault; код `0`/`2` для CI |
| `serve` | Запуск сервиса (по умолчанию при отсутствии подкоманды) |

Приём открытого JSON через путь к файлу в CLI намеренно отсутствует: передача через `--stdin` или интерактивный `vault set` исключает оседание открытых секретов на файловой системе VPS и в истории shell.

## Тестирование

- Интеграционные тесты на реальном `axum`-сервере с самоподписанным сертификатом (`rcgen`): полный цикл `init → approve → status → consumed`.
- `FakeChannel` для сценариев: отказ approver'а, истечение TTL, гонка «approval против expiry», двойное нажатие кнопки.
- Конкурентность: два параллельных `status` на `approved` до `ack` получают один и тот же зашифрованный конверт (идемпотентно); после `ack` оба получают `410`.
- Vault: фикстуры с фиксированным мастер-ключом; тесты на подмену `client_id` в AAD, на битый тег, на усечённый файл.
- Hot reload: изменение `enabled`, удаление профиля с `pending`-сессией, отзыв `auth_token_hash` без рестарта.
- Отсутствие утечек: тест, который собирает все `tracing`-события за прогон и проверяет, что ни одно поле не содержит значения секрета из фикстуры.
