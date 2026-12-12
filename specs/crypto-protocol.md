---
id: hcl-crypto-protocol
type: module-design
title: Криптопротокол, жизненный цикл сессии и зануление
status: active
parent: hcl-architecture
tags: [crypto, x25519, aes-gcm, zeroize]
---

# Криптопротокол и жизненный цикл сессии

Протокол описывает один проход: клиент доказывает право запросить, человек одобряет, сервер перешифровывает секрет под одноразовый ключ клиента. Ключ живёт ровно один обмен и умирает вместе с сессией.

## Примитивы

| Роль | Алгоритм | Параметры | Крейт |
| --- | --- | --- | --- |
| Согласование ключа | X25519 (RFC 7748) | Одноразовая пара на каждую сессию с обеих сторон | `x25519-dalek` 3.x (`StaticSecret`, используется один раз и зануляется) |
| KDF | HKDF-SHA256 (RFC 5869) | salt — 32 случайных байта, info — строка домена, L = 32 | `hkdf` + `sha2` |
| AEAD секрета | AES-256-GCM | 256-битный ключ, 96-битный nonce, 128-битный тег | `aes-gcm` 0.10 |
| AEAD vault-файла | AES-256-GCM | тот же примитив, отдельный file key | `aes-gcm` 0.10 |
| Хеш токена (`auth_token`, `lease_token`) | BLAKE3-256 + `ConstantTimeEq` | 32-байтный дайджест с доменным префиксом | `blake3` 1.5 + `subtle` 2.6 |
| CSPRNG | `OsRng` | Только он, никаких `thread_rng` для ключей и nonce | `rand_core` / `getrandom` |
| Зануление | `zeroize` | `ZeroizeOnDrop`, volatile-запись без `#[inline]`-элизии | `zeroize` 1.8 |

Выбор X25519 вместо RSA-4096-OAEP зафиксирован в `hcl-goal`: одноразовая пара на сессию даёт forward secrecy (компрометация долгоживущего ключа не раскрывает прошлые выдачи), ключ занимает 32 байта вместо килобайт DER, а генерация на Windows Server 2019 не требует секунд. RSA-ветки в протоколе нет — это осознанный отказ, а не недоделка.

Выбор BLAKE3-256 вместо Argon2id для `auth_token` и `lease_token` обусловлен энтропией входа: оба токена генерируются CSPRNG (`OsRng`) и несут 256 бит случайности, а не выбираются человеком. Медленный KDF (64 МиБ на запрос) не увеличивает стойкость 256-битного ключа, но создаёт тривиальный вектор CPU/OOM DoS при опросе статуса и попытках подбора `client_id`. Доменное хеширование `BLAKE3("hcl/v1/auth-token\0" || token)` и сравнение за константное время (`subtle::ConstantTimeEq`) работают за микросекунды без аллокаций и исключают тайминг-оракул существования профиля (при неизвестном `client_id` сервер считает хеш и сравнивает с фиктивным буфером).

## Формат vault-файла на сервере

Vault — это AEAD-контейнер с открытым аутентифицированным заголовком. Метаданные счётчиков (`generation`, `direct_count`, `proxy_count`) лежат в заголовке и входят в AAD: это позволяет `vault-server` на шаге `init` прочитать состав vault для Telegram-сообщения **без расшифровки секретов в память**, а при расшифровке на шаге `approved` — гарантировать, что счётчики не были подменены на диске.

```
offset  len     поле
0       4       magic = "HCL1"
4       1       format_version = 0x01
5       1       alg_id = 0x01            // AES-256-GCM + HKDF-SHA256
6       2       direct_count             // u16 BE: число direct-секретов
8       2       proxy_count              // u16 BE: число proxy-секретов
10      2       reserved = 0x0000        // u16 BE, обязан быть нулём
12      4       generation               // u32 BE: монотонный номер поколения (>= 1)
16      16      file_salt                // CSPRNG, на файл и поколение
32      12      nonce                    // CSPRNG, на файл и поколение
44      N+16    ciphertext || tag
```

```
file_key = HKDF-SHA256(
    ikm  = master_key,                       // 32 байта из env, см. hcl-configuration
    salt = file_salt,                         // 16 байт из заголовка
    info = "hcl/v1/vault-key/" || client_id,  // UTF-8
    L    = 32
)

header_meta = magic || format_version || alg_id || direct_count || proxy_count || reserved || generation
aad = header_meta || client_id_utf8
```

Открытый текст vault — канонический JSON (`BTreeMap` для `direct_secrets` и `proxy_secrets`, без пробелов, UTF-8):

```json
{"client_id":"hermes-win-prod-01","direct_secrets":{"LOCAL_DB_PASS":"..."},"generation":1,"proxy_secrets":{"OPENAI_API_KEY":"sk-..."},"schema_version":1,"updated_at":"2026-02-11T12:00:00Z"}
```

После расшифровки сервер обязан сверить, что `direct_secrets.len() == direct_count`, `proxy_secrets.len() == proxy_count` и поле `generation` в JSON совпадает с заголовком; расхождение считается повреждением контейнера (`500 internal_error`). `direct_secrets` предназначены для перешифровки клиенту, а `proxy_secrets` используются **только внутри `vault-server`** для подстановки в `UpstreamRoute` и никогда не попадают в клиентский конверт.

## Жизненный цикл сессии

```mermaid
sequenceDiagram
    autonumber
    participant C as vault-client
    participant S as vault-server
    participant T as telegram-gateway
    participant O as Владелец

    C->>C: X25519 keygen (RAM)
    C->>S: POST /session/init {client_id, auth_token, client_public_key}
    S->>S: BLAKE3 verify, read HCL1 header, session pending
    S->>T: request approval (direct_count, proxy_count)
    T->>O: сообщение + кнопки [Одобрить / Не пускать]
    O->>T: «Одобрить»
    T->>S: approval_ref → approved
    S->>S: issue lease_token + encrypt envelope под KEK → zeroize plaintext
    T->>O: «Доступ открыт» + кнопка [🛑 Закрыть доступ]
    loop пока pending
        C->>S: GET /session/status/{id}
        S-->>C: state=pending
    end
    C->>S: GET /session/status/{id}
    S-->>C: state=approved + envelope (идемпотентно до ack/TTL)
    C->>C: HKDF → AES-GCM decrypt → stdout → zeroize
    C->>S: POST /session/{id}/ack
    S->>S: state=consumed, envelope dropped
```

### Фаза 0 — инициализация клиента

1. Прочитать конфиг (`hcl-configuration`), проверить `server_url` (только `https://`), наличие хотя бы одного пина, непустой `auth_token`.
2. Отключить core dump и, если включена фича `mem-lock`, попытаться заблокировать страницы (best-effort).
3. Сгенерировать `(sk_c, pk_c) = StaticSecret::random_from_rng(OsRng)`; использовать один раз и занулить.

### Фаза 1 — handshake

Клиент отправляет `POST /api/v1/session/init` с `client_id`, `auth_token`, `client_public_key` (base64url, 32 байта) и необязательными метаданными (`client_version`, `platform`, `hostname`). Сервер:

1. Находит профиль по `client_id`, проверяет `enabled`, сверяет `BLAKE3("hcl/v1/auth-token\0" || auth_token)` с `auth_token_hash` за константное время (при отсутствии профиля считает хеш вхолостую).
2. Применяет лимиты: `max_pending_sessions` на профиль, частоту — на профиль и на адрес пира.
3. Читает 44-байтный заголовок `HCL1` файла `vault_file_path` (без расшифровки тела), извлекая `direct_count` и `proxy_count`.
4. Генерирует `session_id` (16 байт CSPRNG), `kdf.salt` (32 байта), `approval_ref` (16 байт) и одноразовую пару `(sk_s, pk_s)`.
5. Создаёт запись сессии в состоянии `pending` и передаёт метаданные в `telegram-gateway`.
6. Отвечает `202 Accepted` с `session_id`, `server_public_key`, `kdf.salt`, `expires_at`, `poll_interval_ms`.

`sk_s` не покидает процесс и не сериализуется: запись сессии живёт только в RAM, поэтому перезапуск сервера отменяет все незавершённые сессии. Это дешевле, чем защищать ключевой материал в сторадже, и укладывается в TTL две минуты.

### Фаза 2 — ожидание

Клиент опрашивает `GET /api/v1/session/status/{session_id}` с заголовком `Authorization: Bearer <auth_token>` начиная через `poll_interval_ms` (по умолчанию 1000 мс). На `5xx` и сетевых ошибках интервал не меняется; на `401`/`403` клиент завершается немедленно. Общий дедлайн — `timeout_ms` от старта (по умолчанию 1 200 000 мс, то есть больше максимального окна одобрения), после чего клиент прекращает опрос.

### Фаза 3 — вывод ключа

Обе стороны вычисляют общий секрет и ключ шифрования независимо, без передачи ключевого материала:

```
shared = X25519(sk_local, pk_peer)          // 32 байта
```

Сервер обязан отвергнуть результат, для которого `shared.is_contributory() == false` (низкопорядковая точка): `422 invalid_public_key` возвращается до создания сессии, событие пишется в лог с `severity=error`.

```
kdf_salt = 32 случайных байта (CSPRNG, на сессию)
KEK = HKDF-SHA256(
    ikm  = shared,
    salt = kdf_salt,
    info = "hcl/v1/session-key/" || client_id,
    L    = 32
)
```

`kdf_salt` передаётся клиенту в открытом виде и входит в AAD; подменить его незаметно нельзя, потому что он участвует в выводе KEK с обеих сторон — при расхождении расшифровка не пройдёт проверку тега.

### Фаза 4 — перешифровка, выпуск `lease_token` и выдача

При переходе `pending → approved` (либо на первом `GET /status` в состоянии `approved`) сервер выполняет ровно одну операцию подготовки конверта под KEK:

1. Прочитать vault-файл профиля, вывести `file_key`, расшифровать AES-256-GCM (проверка тега и совпадения `direct_count`/`proxy_count` обязательна; ошибка — `500 internal`, сессия в `expired`).
2. Если у профиля объявлены прокси-маршруты (`proxy_routes` непуст), сгенерировать `lease_token` (`hcl_lease_` + base64url от 32 байт CSPRNG), сохранить его BLAKE3-хеш в `LeaseStore` с привязкой к `client_id`, `peer_ip`, `approval_ref` и `lease_expires_at = now + lease_ttl_seconds`, и сформировать карту `proxies`. Значения `proxy_secrets` из vault на этом шаге проверяются на наличие ключей, нужных маршрутам, но **не копируются в клиентский payload**.
3. Сформировать открытый текст payload (канонический JSON, `BTreeMap` для `secrets` и `proxies`):

```json
{
  "client_id": "hermes-win-prod-01",
  "issued_at": "2026-02-11T12:01:03Z",
  "lease_expires_at": "2026-02-11T20:01:03Z",
  "proxies": {
    "openai": {
      "base_url": "https://vault.example.com:8443/proxy/openai/v1",
      "lease_token": "hcl_lease_..."
    }
  },
  "schema_version": 1,
  "secrets": {
    "LOCAL_DB_PASS": "..."
  },
  "session_id": "<base64url>"
}
```

4. Сгенерировать `nonce` — 12 байт CSPRNG. Nonce не переиспользуется: KEK и `sk_s` используются ровно для одного шифрования.
5. Зашифровать: `ciphertext || tag = AES-256-GCM(KEK, nonce, plaintext, aad)`.
6. Занулить открытый текст, `file_key`, `KEK` и `sk_s` **до** записи ответа в сокет, сохранив в `SessionRecord` только зашифрованный `EncryptedEnvelope`.
7. Отдать клиенту `EncryptedEnvelope`. Повторный `GET /status` от того же клиента (например, при обрыве TCP-соединения на пути ответа) возвращает тот же зашифрованный `EncryptedEnvelope` до тех пор, пока клиент не пришлёт `POST /api/v1/session/{id}/ack` или не наступит `expires_at`. Это безопасно криптографически: конверт зашифрован под одноразовый `pk_c`, приватная часть которого (`sk_c`) живёт только в RAM одного процесса клиента.

### Транскрипт (AAD)

AAD связывает шифротекст с конкретной сессией и обоими участниками. Любая подмена поля ломает проверку тега.

```
len  поле
12   "HCL1-SESSION"                  // ASCII, домен протокола
1    0x01                            // версия протокола
1    len(client_id)                  // u8, 3..=64
var  client_id                       // UTF-8, без завершающего нуля
16   session_id                      // сырые байты, не base64
32   pk_c                            // X25519 публичный ключ клиента
32   pk_s                            // X25519 публичный ключ сервера
32   kdf_salt
```

Клиент **вычисляет AAD сам** из локально известных значений и сверяет его с полем `aad` из ответа байт-в-байт. Принимать AAD от сервера как истину запрещено: иначе сервер (или MITM с валидным пином) мог бы исключить из транскрипта `session_id`.

### Конверт payload

```json
{
  "v": 1,
  "alg": "AES-256-GCM",
  "nonce": "<base64url, 12 байт>",
  "aad": "<base64url>",
  "ciphertext": "<base64url, N+16 байт>"
}
```

Кодирование — base64url без паддинга (RFC 4648 §5) во всех полях протокола. Base64 с `+`/`/` и `=` не принимается: это исключает различие реализаций и сюрпризы в URL.

### Фаза 5 — клиентская расшифровка и вывод

1. Проверить `v == 1`, `alg == "AES-256-GCM"`, длины `nonce` (12) и `aad`.
2. Пересчитать AAD и сравнить с полученным (constant-time сравнение).
3. Вывести KEK, расшифровать. Несовпадение тега — фатальная ошибка, `stdout` остаётся пустым.
4. Разобрать JSON, проверить `schema_version == 1`, `client_id` и `session_id` совпадают с ожидаемыми (защита от перепутанного ответа).
5. Записать в `stdout` ровно один объект: `{"lease_expires_at":...,"proxies":{...},"secrets":{...}}` — компактно, ключи отсортированы, один завершающий `\n`, затем `flush`.
6. Отправить `POST /api/v1/session/{session_id}/ack` (best-effort, таймаут 2 с), чтобы сервер немедленно удалил зашифрованный конверт из памяти и перевёл сессию в `consumed`.
7. Занулить всё: буфер открытого текста, буфер `stdout`, KEK, `sk_c`, промежуточные `String`. Завершиться с кодом `0`.

`stdout` содержит только карту прямых секретов (`secrets`), карту прокси-маршрутов (`proxies`) и время истечения лиза (`lease_expires_at`). Внутренние метаданные рукопожатия (`client_id`, `session_id`, `issued_at`) в вывод не попадают.

## Состояния сессии

| Состояние | Терминальное | Кто переводит | Допустимые переходы |
| --- | --- | --- | --- |
| `pending` | нет | init | `approved`, `denied`, `expired`, `cancelled` |
| `approved` | нет | `telegram-gateway` | `consumed`, `expired` |
| `denied` | да | `telegram-gateway` | — |
| `expired` | да | sweeper по TTL | — |
| `cancelled` | да | `DELETE` от клиента | — |
| `consumed` | да | `POST /ack` от клиента | — |

Инварианты переходов:

- Переход выполняется под мьютексом записи сессии, сравнением текущего состояния и записью (CAS). Первый победивший переход фиксирует исход; всё, что пришло позже, получает отказ.
- При переходе `pending → approved` сервер один раз формирует `EncryptedEnvelope`, зануляет `sk_s` и открытый текст и кэширует только зашифрованный конверт. Переход `approved → consumed` происходит по `POST /api/v1/session/{id}/ack` от клиента (или в `expired` по `expires_at`), после чего конверт удаляется, а последующие запросы статуса получают `410 session_closed`. Это устраняет потерю уже одобренной выдачи при обрыве соединения на чтении ответа.
- Жизненный цикл прокси-лиза (`LeaseRecord` в `LeaseStore`) отделён от короткоживущей сессии рукопожатия: после `consumed` сессии сам `lease_token` продолжает работать до `lease_expires_at` либо до нажатия кнопки «🛑 Закрыть доступ» в Telegram (`Revoke`).
- Sweeper проверяет `expires_at` раз в секунду. Если `now >= expires_at` и состояние `pending`/`approved`, сессия становится `expired`, `sk_s` и `payload` зануляются. `approval_ref` остаётся в записи до удаления по retention, чтобы отклонённый callback не создал новую сессию.
- `cancelled` неотличим от `expired` для внешнего наблюдателя: оба отдают `200` с `state: expired | cancelled`, и в обоих случаях payload отсутствует.

Запись сессии (только RAM):

```rust
struct SessionRecord {
    id: SessionId,              // [u8; 16]
    client_id: ClientId,
    state: SessionState,
    pk_c: [u8; 32],
    sk_s: Option<StaticSecret>, // зануляется при выходе из pending
    pk_s: [u8; 32],
    kdf_salt: [u8; 32],
    approval_ref: [u8; 16],
    payload: Option<EncryptedPayload>, // Some только в approved
    approver: Option<i64>,      // telegram user id, только для аудита
    created_at: SystemTime,
    expires_at: SystemTime,
}
```

## Ошибки протокола

| Условие | HTTP | Код ошибки | Поведение клиента |
| --- | --- | --- | --- |
| Неизвестный `client_id` или неверный токен | `401` | `invalid_credentials` | Немедленный выход, `stdout` пуст |
| Профиль отключён | `403` | `client_disabled` | Немедленный выход |
| Уже есть `pending`-сессия | `409` | `session_already_pending` | Выход без повторов (не ретраится) |
| Низкопорядковый `pk_c` | `422` | `invalid_public_key` | Немедленный выход |
| Неизвестный `session_id` | `404` | `session_not_found` | Выход, диагностика в `stderr` |
| Сессия уже выдана и закрыта (`consumed`) | `410` | `session_closed` | Выход |
| Сессия истекла или отменена | `200` | `state: expired \| cancelled` | Выход |
| Превышен лимит | `429` | `rate_limited` | Один retry по `Retry-After` |
| Telegram недоступен при init | `503` | `approval_channel_unavailable` | Выход, сессия не создана |
| Обрыв TLS/пин не совпал | — | — | Выход без ретраев: пин-фейл не лечится повтором |

Клиент различает «повторить можно» (`5xx`, таймаут сокета, `429`) и «повторять бессмысленно» (`4xx`, пин-фейл). Числовые коды завершения процесса — в `hcl-vault-client`.

## Зануление и память

| Данные | Где | Механизм | Момент |
| --- | --- | --- | --- |
| `sk_c` (X25519) | клиент | `StaticSecret` (не `Clone`, зануляется вручную) | Drop после вывода KEK |
| `shared`, KEK | клиент | `Zeroizing<[u8; 32]>` | Сразу после расшифровки |
| Открытый текст payload | клиент | `Zeroizing<Vec<u8>>` с предварительным `reserve` | После `flush` |
| `secrets: BTreeMap<String, Zeroizing<String>>` | клиент | `Zeroize` по значениям, затем `drop` | После записи в `stdout` |
| Буфер вывода в `stdout` | клиент | `Zeroizing<Vec<u8>>` | После `flush` |
| `auth_token` | клиент | `SecretString` (`secrecy`), `ZeroizeOnDrop` | Drop при выходе |
| `master_key`, `file_key` | сервер | `Zeroizing<[u8; 32]>` | Drop на выходе из обработчика |
| Открытый текст vault | сервер | `Zeroizing<Vec<u8>>` | После перешифровки, до записи в сокет |
| `sk_s` | сервер | `StaticSecret` в записи сессии, `Option` | CAS-переход в терминальное состояние |

Правила, соблюдение которых проверяется на ревью:

1. Ни один секрет не реализует `Debug`/`Display` с содержимым — только ручная реализация, печатающая `<redacted>`.
2. Секретные типы не реализуют `Clone`. Если копия неизбежна, она создаётся явно в `Zeroizing` и зануляется в том же скоупе.
3. JSON сериализуется через `serde_json::to_writer` в заранее выделенный буфер, а не через `to_string()`: рост `Vec` оставляет старые копии в куче.
4. `zeroize` применяется к `String`/`Vec` через `Zeroize`-трейт, а не через `clear()` — `clear()` не стирает байты.
5. Паника не разворачивает стек (`panic = "abort"`), а panic hook печатает только `"vault-client: internal error"` без значения и без backtrace.
6. Компилятор не должен оптимизировать стирание: используется крейт `zeroize` (volatile-запись), а не самописный цикл.
7. Значения секретов не попадают в `tracing`: поля логируются только по имени (`secret_key_count`), не по значению.

Честная граница возможностей: зануление стирает наши буферы. Копии, сделанные ядром (pipe-буфер `stdout`, swap, core dump), и копии, сделанные потребителем (Hermes Agent, его аллокатор), нам не подконтрольны. `mlock`/`VirtualLock` включаются фичей `mem-lock` (по умолчанию выключена, как и `anti-debug`) и остаются best-effort: на Windows Server 2019 без права `SeLockMemoryPrivilege` вызов вернёт ошибку, и это не должно валить выдачу. Отказ логируется на уровне `debug`, буфер зануляется `zeroize` в любом случае, поэтому цена отказа — только гарантия «не в swap».

## Тест-векторы

Без них протокол не считается реализованным:

- X25519 — KAT из RFC 7748 §6.1 (скаляр/точка → общий секрет).
- HKDF-SHA256 — тест-кейс 1 из RFC 5869 с подменёнными `info`/`salt` на доменные строки.
- AES-256-GCM — векторы NIST для 96-битного nonce и проверка отказа на изменённом AAD (один байт).
- Сквозной вектор: фиксированные `sk_c`, `sk_s`, `kdf_salt`, `nonce`, фиксированный JSON — ожидаемый конверт байт-в-байт, закоммиченный фикстурой. Тест обеих сторон использует один и тот же файл.
- Негативные: подмена `session_id` в AAD, подмена `client_id` в AAD, повторный nonce при том же KEK должны приводить к отказу.

## Что протокол не защищает

- Хост, где прямо сейчас работает root/администратор: он читает память процесса и пайп.
- Swap и hibernation файлы ОС хоста.
- Дамп памяти `vault-server` в момент между расшифровкой vault и перешифровкой — окно составляет единицы миллисекунд, но оно существует.
- Скомпрометированный Telegram-аккаунт approver'а: решение приходит от его имени.
- Ошибочное одобрение человеком: протокол гарантирует, что решение принято, но не что оно верное.
