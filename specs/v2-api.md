---
id: hcl-v2-api
type: module-design
title: "API 2.0: enrollment, лизы, proxy и состояния"
status: draft
parent: hcl-v2-overview
depends-on: [hcl-v2-overview, hcl-crypto-protocol]
tags: [v2, api, enrollment, leases, proxy]
---

# API 2.0

База: `https://<server>/v2`. Тело и ответы — JSON UTF-8, кроме проксируемого трафика.
Время — UTC ISO-8601; длительности — секунды. Ошибки — единый конверт:

```json
{"error": {"code": "lease_denied", "message": "approval was denied; run 'hcl renew' to ask again"}}
```

Клиент аутентифицируется токеном `Authorization: Bearer <client-token>`. Токен однозначно
определяет клиента; `client_id` в запросах нет. Прокси принимает lease-токен `hcl_l2_...`
тем же заголовком (формат совместим с провайдерами, ожидающими Bearer).

## Enrollment

### A. Join code

Сервер создаёт профиль и vault сразу, а с `--pending` печатает одноразовый код:

```bash
hcl server client add hcl-win-prod-02 --expires 15m --pending
# stdout: hcl://enroll/eyJ2Ij...
```

URI содержит base64url(JSON):

```json
{"v":2,"u":"https://hcl.example.com:9443","id":"hcl-win-prod-02","s":"<32 bytes base64url>","p":"<pin>","ca":"<PEM base64>","e":"2026-12-03T20:15:00Z"}
```

`POST /v2/enroll/join`

```json
{"secret": "<из URI>"}
```

Ответ `200`:

```json
{
  "client_id": "hcl-win-prod-02",
  "token": "hcl_v1_...",
  "client": {"id": "hcl-win-prod-02", "label": "hcl-win-prod-02"}
}
```

Секрет гасится атомарно при первом успешном запросе: файл vault переименовывается до
расшифровки, поэтому параллельный повтор проигрывает. Неизвестный или уже использованный
секрет — `401 invalid_enrollment`; истёкший — `410 enrollment_expired`. Токен не покидает
сервер до погашения: он лежит в `state/enroll/<sha256(secret)>.vault`, запечатанный мастер-ключом.

`hcl join` сам проверяет пин и CA из URI; ответ не может подменить сервер, потому что TLS
клиента принимает только этот SPKI. `ca` в URI есть всегда (self-signed режим).

### C. Device login

The admin reserves the client first (the token stays sealed on the server):

```bash
hcl server client add hcl-win-prod-02 --pending
```

The device then asks for approval; it needs the server certificate for the
self-signed alpha server:

```bash
hcl login https://hcl.example.com:9443 --pin <pin> \
  --client hcl-win-prod-02 --ca cert.pem
```

`POST /v2/enroll/start`

```json
{"client_id": "hcl-win-prod-02", "hostname": "DESKTOP-ABC", "platform": "windows"}
```

Ответ `200`:

```json
{"enrollment_id": "Xk3...", "expires_at": "2026-12-03T20:10:00Z", "poll_after_ms": 2000}
```

Сервер отправляет в Telegram стандартную заявку на одобрение (label, hostname, платформа)
в чат и approver'ам этого клиента. Клиент опрашивает `GET /v2/enroll/{id}` каждые
`poll_after_ms`.

`GET /v2/enroll/{id}`:

```json
{"status": "pending", "client_id": "hcl-win-prod-02", "expires_at": "2026-12-03T20:10:00Z"}
```

После одобрения:

```json
{"status": "approved", "client_id": "hcl-win-prod-02", "token": "hcl_v1_..."}
```

Токен отдаётся ровно один раз; повторный poll — `410 enrollment_used`. Отказ —
`403 enrollment_denied`, истечение — `410 enrollment_expired`.

`DELETE /v2/enroll/{id}` отменяет заявку; идемпотентно.

TTL заявки — 10 минут; не более 3 pending с одного IP и 10 `start` в минуту
с IP (общий лимит `limits.enroll_starts_per_minute_per_ip`). Отдельного
6-символьного кода в alpha нет: одобрение идёт теми же кнопками, что и сессия,
а авторизация callback'а проверяет чат, тред и список approver'ов клиента.

## Лизы

`POST /v2/leases`

```json
{"provider": "opencode", "purpose": "Hermes agent"}
```

Поведение идемпотентно: если у клиента уже есть лиз на этого провайдера, возвращается он.

- `200` — активный лиз:

```json
{"lease_id":"01JEXB...","state":"active","provider":"opencode","lease_token":"hcl_l2_...","expires_at":"2026-12-04T04:00:00Z"}
```

- `202` — создан `pending`, в Telegram ушёл запрос:

```json
{"lease_id":"01JEXB...","state":"pending","provider":"opencode","expires_at":"2026-12-03T20:02:00Z"}
```

- `409 session_already_pending` — уже есть pending на другого провайдера (глобально
  `max_pending = 1`).
- `403 lease_denied` — предыдущий запрос отклонён; нужен `renew`.
- `409 lease_unanswered` — окно закрылось без ответа; нужен `renew` или сигнал активности.
- `403 route_not_allowed` — провайдер не разрешён клиенту.

`GET /v2/leases/{id}` — состояние и `lease_token`, только когда `active`.
`GET /v2/leases/current?provider=opencode` — последний лиз или `404 lease_not_found`.
`POST /v2/leases/{id}/renew` — новый запрос одобрения; допустим из `active`, `denied`,
`unanswered`, `expired`, `revoked`; из `pending` — no-op `202`. Это единственный способ снять
липкий deny. Для `active` одобрение заменяет текущий лиз атомарно; отказ оставляет старый лиз
до его собственного `expires_at`, но помечает клиента `denied` для будущих запросов.
`POST /v2/leases/{id}/activity` — сигнал «в чате агента появилось сообщение». Если состояние
`unanswered` или `expired` и `renewal = on_activity`, переводит в `pending` и отправляет одно
новое сообщение. На `denied`, `active`, `pending`, `revoked` не влияет; всегда возвращает
`{"state": "..."}`.
`POST /v2/leases/{id}/revoke` — идемпотентно переводит `active` в `revoked`.
`GET /v2/whoami` — `{"client": {...}, "providers": [...], "lease": {...}|null}`.
`GET /v2/health` — `{"status":"ok","version":"2.0.0"}`; без аутентификации и без деталей.

### Состояния

```
(нет) ──POST──► pending ──approve──► active ──ttl──► expired
                  │  │                  │
                  │  └──deny──► denied  └──revoke──► revoked
                  └──timeout──► unanswered
denied      ──renew──────────────► pending
unanswered  ──renew | activity───► pending
expired     ──renew | activity───► pending
revoked     ──renew──────────────► pending
```

Инварианты:

- окно одобрения — `session_ttl` (по умолчанию 15 минут); по истечении — `unanswered`,
  автоматических повторов по таймеру нет;
- deny липкий: снимается только `renew`, не активностью и не перезапуском брокера;
- `max_pending = 1` на клиента, независимо от провайдера; новый `init` вытесняет
  висящую заявку (старая карточка помечается «Отменено программой»), а не получает
  `409`: иначе 15-минутное окно блокировало бы любой повторный запрос.
- лиз привязан к клиенту, провайдеру, IP одобрения (при `ip_binding = true`) и сроку;
- клиентский токен хранится на сервере только хешем; lease-токен живёт в памяти сервера на
  время лиза и возвращается владельцу по `GET`, чтобы брокер пережил собственный перезапуск.
  На диск lease-токен не попадает никогда.

### Непрерывное продление и bootstrap-секреты (реализовано)

`POST /api/v1/lease/renew` (детали — `v2-reliability.md`) продлевает **живой**
лиз на месте: lease-токен, прокси-секреты и `approval_ref` не меняются, новый
конверт не выпускается. Включается профилем клиента:

```toml
[defaults]
renewal = "continuous"   # on_activity (по умолчанию) — только карточка
chain_ttl = "7d"         # потолок непрерывной цепочки
renewal_notice = "24h"   # уведомление о продлении; off — не сообщать
approval_reminder = "10m" # одно напоминание до конца окна; off — не напоминать
```

- `200 {"renewed":false,"reason":"policy"|"chain_exhausted"|"expired"|"revoked"}` — отказ,
  клиент откатывается на обычную сессию и карточку; `revoked` — исключение,
  карточка не открывается.
- `401` — лиз неизвестен (в том числе после рестарта сервера); `403` — чужой IP.
- Продление не сбрасывает `approval_ref`: кнопка «Отозвать» на исходной
  карточке остаётся точкой отзыва.

`platform_secrets` клиента — bootstrap-класс: `GET /platform-secret` отдаёт
значение, пока broker жив, **независимо от `expires_at`**. Это единственный
способ сохранить канал, через который человек одобряет следующий лиз.
Одноразовые direct-секреты (`GET /secrets`) по-прежнему требуют живого лиза.
Отзыв отличается от истечения явно: `lease/status` отдаёт `200 state:"revoked"`
для отозванного лиза, `200 state:"expired_or_revoked"` для истёкшего (запись
живёт tombstone'ом час) и `401` для неизвестного токена. Sticky-флаг и zeroize
bootstrap-значений — только на `revoked`; остальные два означают «нужен новый
лиз» и переармятся сообщением в чат.

### Telegram

Заявка на enrollment:

```
🖥 New device
label: hcl-win-prod-02
host: DESKTOP-ABC (203.0.113.20)
code: 7F3K2M
[Approve] [Deny]
```

Заявка на лиз:

```
🔐 Lease request
client: hcl-win-prod-02
provider: opencode
purpose: Hermes agent
ip: 203.0.113.20
ttl: 8h
[Approve] [Deny]
```

После Approve сообщение редактируется: `✅ Active until 2026-12-04 04:00 UTC` + кнопка
`Revoke`. После Deny: `⛔ Denied`. По таймауту: `⌛ Not confirmed in time — access not granted.`

Callback data: `e:<enrollment_id>:a|d` и `l:<lease_id>:a|d|r`. Обрабатываются только из
ожидаемого чата, треда и от approver'а из конфига; остальные молча игнорируются.

## Direct secrets

Прокси-секреты клиенту не выдаются. Direct-секреты (пароли БД и т.п.) — отдельный поток: они
расшифровываются на клиенте, поэтому сохраняют отдельное одобрение и X25519-конверт.

`POST /v2/secrets/request`

```json
{"public_key": "<base64url X25519>"}
```

- `204` — у клиента нет direct-секретов; Telegram не тревожится.
- `202` — создан grant:

```json
{"grant_id":"01J...","server_public_key":"...","kdf_salt":"...","expires_at":"..."}
```

Telegram: `🔑 Direct secrets: hcl-win-prod-01, 2 names [Approve] [Deny]`. Показываются имена,
не значения. Окно — `session_ttl`; молчание = `unanswered`, автоматических повторов нет.
- `409 grant_pending` — уже есть ожидающий grant.
- `403 grant_denied` — предыдущий отклонён; снимается `hcl secrets --renew` или рестартом
  брокера. В отличие от лиза, deny здесь не липкий навсегда: без секретов агент не работает.

`GET /v2/secrets/{grant_id}` — после Approve отдаёт конверт один раз:

```json
{"envelope":"<base64url HCL1>","expires_at":"..."}
```

`POST /v2/secrets/{grant_id}/ack` — `204`, конверт удаляется. Повторный `GET` — `410 grant_used`.
Конверт — существующий HCL1 (X25519 + HKDF + AES-256-GCM); AAD связывает ULID клиента,
`grant_id`, `pk_c`, `pk_s`, `kdf_salt`. Сервер зануляет plaintext после запечатывания. Клиент
расшифровывает, зануляет конверт и держит значения в RAM брокера `secrets_ttl` (по умолчанию
8h). По истечении — новый grant и новое одобрение; по молчанию — без повторов.

## Proxy

`ANY /proxy/{provider}/{path}`

Аутентификация — lease-токен:

```
Authorization: Bearer hcl_l2_...
```

Проверки по порядку:

1. Провайдер существует и разрешён клиенту лизы.
2. Лиз `active`, не истёк, не отозван; клиент `enabled`.
3. При `ip_binding` peer IP совпадает с IP одобрения — иначе `403 lease_ip_mismatch`.
4. Метод входит в `methods` провайдера.
5. `path` начинается с `path_prefix` — иначе `403 route_not_allowed`. Префикс
   сравнивается по границе сегмента: `/v1/` и `/v1` матчат `/v1/chat/completions`,
   но `/v10/...` — нет. `upstream_url` с путём обязан заканчиваться на `/`
   (`https://api.example/provider/`), иначе последний сегмент терялся бы при join.

Затем сервер удаляет `Authorization`, `X-HCL-Lease`, `Host` и hop-by-hop заголовки,
подставляет `header: format` с секретом провайдера и проксирует запрос на
`upstream + path`, сохраняя query, тело и потоковый ответ. Редиректы не преследуются —
3xx возвращается клиенту. Таймаут — `proxy_timeout` (10 минут), чтобы не рвать SSE.

Секрет провайдера не попадает ни в лиз, ни в ответ, ни в лог. Логируются метод, провайдер,
статус, байты, длительность и lease id.

### Каталог моделей

`GET /api/v1/models`, lease-токен.

Документ описывает только метаданные: версию формы (`version: 1`), `label`,
`default_model`, `reject_unknown_models`, маршруты клиента (`name`, `base_url`,
`path_prefix`, `models_source`) и модели (`id`, `route`, `upstream_model`,
`display_name`, `api_mode`, `context_length`, `max_output_tokens`,
`capabilities`, `thinking`, плюс `model_id`/`qualified` у записей с
квалифицированной `<route>/<id>`). Ни значения секрета, ни имя ключа vault не рендерятся.
Пустой `models` — валидный ответ: каталог ещё не задан.

`GET <path_prefix>models` на маршруте с `models_source = catalog` отвечает локально
в OpenAI-совместимой форме `{"object":"list","data":[{"id":...}]}` и не ходит на
upstream; `merge` сначала спрашивает upstream и добавляет его id после каталоговых
(падение upstream деградирует к каталогу, не к ошибке). `upstream` — прежний
pass-through без изменений.

Если одна `id` объявлена на нескольких маршрутах, обе записи в каталоге и в
`/models` получают вид `<route>/<id>`; `model_id` хранит исходную id. Прокси
принимает такую форму только на совпадающем маршруте и переписывает `model` в
`upstream_model`/исходную id; голую id на своём маршруте по-прежнему принимает.

При `reject_unknown_models = true` сервер проверяет верхнеуровневое поле `model`
JSON-тела: неизвестная модель — `400 model_not_in_catalog`, известная с другим
`upstream_model` переписывается побайтово только в значении `model`. Fail-open:
тело больше `max_inspect_bytes`, не-JSON content type, тело без `model` или
неразборчивый JSON форвардятся как есть.

## Ошибки

| HTTP | Код | Когда |
| --- | --- | --- |
| 400 | `invalid_request` | Битое тело, неизвестный провайдер в запросе |
| 400 | `model_not_in_catalog` | `model` не входит в каталог клиента при `reject_unknown_models` |
| 401 | `invalid_credentials` | Неизвестный, отозванный или просроченный клиентский токен |
| 401 | `invalid_enrollment` | Join-секрет неизвестен, использован или просрочен |
| 403 | `client_disabled` | `enabled = false` |
| 403 | `grant_denied` | Запрос direct-секретов отклонён |
| 403 | `lease_denied` | Предыдущий запрос отклонён, нужен `renew` |
| 403 | `lease_ip_mismatch` | IP не совпадает с IP одобрения |
| 403 | `route_not_allowed` | Провайдер или путь запрещён |
| 404 | `grant_not_found` | Нет grant на direct-секреты |
| 404 | `lease_not_found` | Нет лиза с таким id |
| 409 | `grant_pending` | Уже есть ожидающий grant |
| 409 | `lease_unanswered` | Окно закрылось, нужен `renew`/activity |
| 409 | `session_already_pending` | Уже есть pending на другого провайдера |
| 410 | `enrollment_expired` | Poll логина: заявка истекла |
| 410 | `enrollment_used` | Poll логина: токен уже выдан |
| 410 | `grant_expired` | Grant истёк |
| 410 | `grant_used` | Конверт уже выдан и погашен |
| 410 | `lease_expired_or_revoked` | Лиз истёк или отозван |
| 426 | `upgrade_required` | Мажорная версия клиента не совпадает с сервером |
| 429 | `rate_limited` | Превышен лимит; есть `Retry-After` |
| 500 | `internal_error` | Внутренняя ошибка; без деталей наружу |
| 503 | `approval_channel_unavailable` | Telegram недоступен; `Retry-After` |

## Транспорт и лимиты

TLS 1.3, HTTP/1.1 и HTTP/2. Потоковые ответы (SSE, chunked) не буферизуются. Заголовки
ограничены 64 KiB; тело — потоковое. Лимиты: 10 созданных лизов в минуту на клиента,
300 запросов в минуту на лиз. Превышение — `429` с `Retry-After`.

`/v1`, `/api/v1` и старые пути возвращают `404`; совместимости нет.
