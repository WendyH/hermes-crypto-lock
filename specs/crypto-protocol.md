---
id: hcl-crypto-protocol
type: module-design
title: Криптопротокол, жизненный цикл сессии и зануление
status: draft
parent: hcl-architecture
tags:
  - crypto
  - x25519
  - aes-gcm
  - zeroize
---

# Криптопротокол и жизненный цикл сессии

Протокол описывает один проход: клиент доказывает право запросить, человек одобряет, сервер перешифровывает секрет под одноразовый ключ клиента. Ключ живёт ровно один обмен и умирает вместе с сессией.

## Примитивы

| Роль | Алгоритм | Параметры | Крейт |
| --- | --- | --- | --- |
| Согласование ключа | X25519 (RFC 7748) | Эфемерная пара на каждую сессию с обеих сторон | `x25519-dalek` 2.x (`EphemeralSecret`) |
| KDF | HKDF-SHA256 (RFC 5869) | salt — 32 случайных байта, info — строка домена, L = 32 | `hkdf` + `sha2` |
| AEAD секрета | AES-256-GCM | 256-битный ключ, 96-битный nonce, 128-битный тег | `aes-gcm` 0.10 |
| AEAD vault-файла | AES-256-GCM | тот же примитив, отдельный file key | `aes-gcm` 0.10 |
| Хеш токена | Argon2id | `m = 65536 KiB, t = 3, p = 4`, соль 16 байт | `argon2` 0.5 |
| CSPRNG | `OsRng` | Только он, никаких `thread_rng` для ключей и nonce | `rand_core` / `getrandom` |
| Зануление | `zeroize` | `ZeroizeOnDrop`, volatile-запись без `#[inline]`-элизии | `zeroize` 1.8 |

Выбор X25519 вместо RSA-4096-OAEP зафиксирован в `hcl-goal`: эфемерная пара на сессию даёт forward secrecy (компрометация долгоживущего ключа не раскрывает прошлые выдачи), ключ занимает 32 байта вместо килобайт DER, а генерация на Windows Server 2019 не требует секунд. RSA-ветки в протоколе нет — это осознанный отказ, а не недоделка.

## Формат vault-файла на сервере

Vault — это AEAD-контейнер, а не структура на диске. Сервер не хранит секреты иначе.

```
offset  len     поле
0       4       magic = "HCL1"
4       1       format_version = 0x01
5       1       alg_id = 0x01            // AES-256-GCM + HKDF-SHA256
6       2       reserved = 0x0000        // BE, обязан быть нулём
8       16      file_salt                // CSPRNG, на файл
24      12      nonce                    // CSPRNG, на файл
36      N+16    ciphertext || tag
```

```
file_key = HKDF-SHA256(
    ikm  = master_key,                       // 32 байта из env, см. hcl-configuration
    salt = file_salt,                         // 16 байт из заголовка
    info = "hcl/v1/vault-key/" || client_id,  // UTF-8
    L    = 32
)

aad = magic || format_version || alg_id || reserved || client_id_utf8
```

Открытый текст vault — канонический JSON (`BTreeMap` для `secrets`, без пробелов, UTF-8):

```json
{"client_id":"hermes-win-prod-01","generation":1,"schema_version":1,"secrets":{"OPENAI_API_KEY":"sk-..."},"updated_at":"2026-02-11T12:00:00Z"}
```

`client_id` входит и в `info` KDF, и в AAD: файл нельзя перенести на другого тенанта, даже если у атакующего есть доступ к конфигу и к диску. `generation` увеличивается при каждой перезаписи vault и используется только для аудита — протокол на него не опирается. `file_salt` меняется при каждой перезаписи, поэтому два поколения одного vault не делят file key. Имя `file_salt` выбрано намеренно: это не тот же `kdf_salt`, что в сессии (16 байт против 32, разное назначение).

## Жизненный цикл сессии

```mermaid
sequenceDiagram
    autonumber
    participant C as vault-client
    participant S as vault-server
    participant T as telegram-gateway
    participant O as Владелец

    C->>C: X25519 keygen (RAM)
    C->>S: POST /session/init {client_id, auth_token, pk_c}
    S->>S: Argon2id verify, rate limit, session pending
    S->>T: request approval
    T->>O: сообщение + кнопки
    O->>T: «Одобрить»
    T->>S: approval_ref → approved
    S->>S: vault decrypt → payload encrypt под KEK → zeroize
    loop пока pending
        C->>S: GET /session/status/{id}
        S-->>C: state=pending
    end
    C->>S: GET /session/status/{id}
    S-->>C: state=approved + envelope
    C->>C: HKDF → AES-GCM decrypt → stdout → zeroize
    S->>S: state=consumed, sk_s zeroized
```

### Фаза 0 — инициализация клиента

1. Прочитать конфиг (`hcl-configuration`), проверить `server_url` (только `https://`), наличие хотя бы одного пина, непустой `auth_token`.
2. Отключить core dump и, если включена фича `mem-lock`, попытаться заблокировать страницы (best-effort).
3. Сгенерировать `(sk_c, pk_c) = EphemeralSecret::random_from_rng(OsRng)`.

### Фаза 1 — handshake

Клиент отправляет `POST /api/v1/session/init` с `client_id`, `auth_token`, `pk_c` (base64url, 32 байта) и необязательными метаданными (`client_version`, `platform`, `hostname`). Сервер:

1. Находит профиль по `client_id`, проверяет `enabled`, сверяет `auth_token` с `auth_token_hash` через Argon2id.
2. Применяет лимиты: `max_pending_sessions` на профиль, частоту — на профиль и на адрес пира.
3. Генерирует `session_id` (16 байт CSPRNG), `kdf_salt` (32 байта), `approval_ref` (16 байт) и эфемерную пару `(sk_s, pk_s)`.
4. Создаёт запись сессии в состоянии `pending` и передаёт её в `telegram-gateway`.
5. Отвечает `202 Accepted` с `session_id`, `server_public_key`, `kdf_salt`, `expires_at`, `poll_interval_ms`.

`sk_s` не покидает процесс и не сериализуется: запись сессии живёт только в RAM, поэтому перезапуск сервера отменяет все незавершённые сессии. Это дешевле, чем защищать ключевой материал в сторадже, и укладывается в TTL две минуты.

### Фаза 2 — ожидание

Клиент опрашивает `GET /api/v1/session/status/{session_id}` с заголовком `Authorization: Bearer <auth_token>`, начиная через `poll_interval_ms` (по умолчанию 1000 мс). На `5xx` и сетевых ошибках интервал удваивается до 2000 мс; на `401`/`403` клиент завершается немедленно. Общий бюджет ожидания — `expires_at + 5 с`, после чего клиент прекращает опрос.

### Фаза 3 — вывод ключа

Обе стороны вычисляют общий секрет и ключ шифрования независимо, без передачи ключевого материала:

```
shared = X25519(sk_local, pk_peer)          // 32 байта
```

Сервер обязан отвергнуть результат, для которого `shared.is_contributory() == false` (низкопорядковая точка): в этом случае сессия переходит в `expired`, инициируется событие в логах `severity=error`, клиент получает `422 invalid_public_key` на init.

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

### Фаза 4 — перешифровка и выдача

После перехода в `approved` сервер выполняет ровно одну операцию шифрования под KEK:

1. Прочитать vault-файл профиля, вывести `file_key`, расшифровать AES-256-GCM (проверка тега обязательна, ошибка — `500 internal`, сессия в `expired`).
2. Сформировать открытый текст payload (канонический JSON, `BTreeMap` для `secrets`):

```json
{"client_id":"hermes-win-prod-01","issued_at":"2026-02-11T12:01:03Z","schema_version":1,"secrets":{"OPENAI_API_KEY":"sk-..."},"session_id":"<base64url>"}
```

3. Сгенерировать `nonce` — 12 байт CSPRNG. Nonce не переиспользуется: KEK живёт ровно одну сессию и ровно одно шифрование.
4. Зашифровать: `ciphertext || tag = AES-256-GCM(KEK, nonce, plaintext, aad)`.
5. Занулить открытый текст и `file_key` **до** записи ответа в сокет.
6. Отдать клиенту конверт и немедленно перевести сессию в `consumed`.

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
5. Записать в `stdout` ровно один объект: `{"secrets":{...}}` — компактно, ключи отсортированы, один завершающий `\n`, затем `flush`.
6. Занулить всё: буфер открытого текста, буфер `stdout`, KEK, `sk_c`, промежуточные `String`. Завершиться с кодом `0`.

`stdout` содержит только карту секретов. Метаданные (`client_id`, `issued_at`) в вывод не попадают: Hermes Agent — потребитель значений, а лишние поля увеличивают поверхность утечки при логировании агентом.

## Состояния сессии

| Состояние | Терминальное | Кто переводит | Допустимые переходы |
| --- | --- | --- | --- |
| `pending` | нет | init | `approved`, `denied`, `expired`, `cancelled` |
| `approved` | нет | `telegram-gateway` | `consumed`, `expired` |
| `denied` | да | `telegram-gateway` | — |
| `expired` | да | sweeper по TTL | — |
| `cancelled` | да | `DELETE` от клиента | — |
| `consumed` | да | выдача payload | — |

Инварианты переходов:

- Переход выполняется под мьютексом записи сессии, сравнением текущего состояния и записью (CAS). Первый победивший переход фиксирует исход; всё, что пришло позже, получает отказ.
- `approved` → `consumed` происходит в том же обработчике, который сформировал ответ, до `flush` сокета. Второй запрос статуса видит `consumed` и получает `410`.
- Sweeper проверяет `expires_at` раз в секунду. Если `now >= expires_at` и состояние `pending`/`approved`, сессия становится `expired`, `sk_s`, `payload` и `approval_ref` зануляются.
- `cancelled` неотличим от `expired` для внешнего наблюдателя: оба отдают `200` с `state: expired | cancelled`, и в обоих случаях payload отсутствует.

Запись сессии (только RAM):

```rust
struct SessionRecord {
    id: SessionId,              // [u8; 16]
    client_id: ClientId,
    state: SessionState,
    pk_c: [u8; 32],
    sk_s: EphemeralSecret,      // зануляется при выходе из pending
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
| `sk_c` (X25519) | клиент | `EphemeralSecret` (тип без `Clone`, `ZeroizeOnDrop` внутри) | Drop после вывода KEK |
| `shared`, KEK | клиент | `Zeroizing<[u8; 32]>` | Сразу после расшифровки |
| Открытый текст payload | клиент | `Zeroizing<Vec<u8>>` с предварительным `reserve` | После `flush` |
| `secrets: BTreeMap<String, Zeroizing<String>>` | клиент | `Zeroize` по значениям, затем `drop` | После записи в `stdout` |
| Буфер вывода в `stdout` | клиент | `Zeroizing<Vec<u8>>` | После `flush` |
| `auth_token` | клиент | `SecretString` (`secrecy`), `ZeroizeOnDrop` | Drop при выходе |
| `master_key`, `file_key` | сервер | `Zeroizing<[u8; 32]>` | Drop на выходе из обработчика |
| Открытый текст vault | сервер | `Zeroizing<Vec<u8>>` | После перешифровки, до записи в сокет |
| `sk_s` | сервер | `EphemeralSecret` в записи сессии | CAS-переход в терминальное состояние |

Правила, соблюдение которых проверяется на ревью:

1. Ни один секрет не реализует `Debug`/`Display` с содержимым — только ручная реализация, печатающая `<redacted>`.
2. Секретные типы не реализуют `Clone`. Если копия неизбежна, она создаётся явно в `Zeroizing` и зануляется в том же скоупе.
3. JSON сериализуется через `serde_json::to_writer` в заранее выделенный буфер, а не через `to_string()`: рост `Vec` оставляет старые копии в куче.
4. `zeroize` применяется к `String`/`Vec` через `Zeroize`-трейт, а не через `clear()` — `clear()` не стирает байты.
5. Паника не разворачивает стек (`panic = "abort"`), а panic hook печатает только `"vault-client: internal error"` без значения и без backtrace.
6. Компилятор не должен оптимизировать стирание: используется крейт `zeroize` (volatile-запись), а не самописный цикл.
7. Значения секретов не попадают в `tracing`: поля логируются только по имени (`secret_key_count`), не по значению.

Честная граница возможностей: зануление стирает наши буферы. Копии, сделанные ядром (pipe-буфер `stdout`, swap, core dump), и копии, сделанные потребителем (Hermes Agent, его аллокатор), нам не подконтрольны. `mlock`/`VirtualLock` включаются фичей `mem-lock` и остаются best-effort: на Windows Server 2019 без права `SeLockMemoryPrivilege` вызов вернёт ошибку, и это не должно валить выдачу.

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
