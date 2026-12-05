---
id: hcl-api-contract
type: module-design
title: API-контракт и wire-протокол (OpenAPI 3.1)
status: active
parent: hcl-architecture
depends-on: [hcl-crypto-protocol, hcl-configuration]
tags: [api, openapi, http]
---

# API-контракт

Восемь операций (управление сессией выдачи + Secretless Egress Proxy + состояние лиза + каталог моделей + health), один формат ошибки, base64url во всех бинарных полях. Контракт описывает только провод: смысл полей и их криптографическая роль — в `hcl-crypto-protocol`, допустимые значения конфигурации — в `hcl-configuration`.

`GET /api/v1/models` появился в 1.1.0 аддитивно: каталог моделей клиента, только метаданные и только по действующему лизу. Его поля описаны в `specs/openapi.yaml`, чтобы не держать вторую копию схемы.

В 1.2.0 аддитивно добавлен код ошибки `model_not_in_catalog`: прокси сверяет поле
`model` JSON-запроса с каталогом клиента, когда маршрут ему подчинён; правила
инспекции и fail-open описаны в `specs/configuration.md`.

## OpenAPI 3.1

Машиночитаемый контракт — [`openapi.yaml`](openapi.yaml). Он проверяется в CI (`scripts/validate_specs.py`):
версия, уникальность `operationId`, резолвинг всех `$ref`, наличие обязательных ответов и кодов ошибок.

Ниже — правила, которые не выражаются схемой: состояния на проводе, аутентификация, лимиты,
версионирование и пример обмена.

## Состояния на проводе

| `state` в ответе | HTTP | Что делает клиент |
| --- | --- | --- |
| `pending` | `200` | Спит `poll_after_ms` и опрашивает снова |
| `approved` + `payload` | `200` | Расшифровывает, печатает в `stdout`, отправляет `POST /session/{id}/ack`, завершается `0` |
| `denied` | `200` | Завершается с кодом отказа, `stdout` пуст |
| `expired` / `cancelled` | `200` | Завершается с кодом таймаута |
| — (`410 session_closed`) | `410` | Опрос после `ack`: завершается |

Переходы состояний — в `hcl-crypto-protocol`; здесь зафиксировано только их отображение на HTTP. Правило, которое нельзя нарушать: `approved` — единственное состояние, при котором в ответе появляется `payload`; конверт кэшируется в зашифрованном виде до вызова `ack` (или `expires_at`), чтобы обрыв TCP-соединения не приводил к потере уже одобренной выдачи.

## Аутентификация

- `init` принимает `auth_token` в теле **или** в `Authorization: Bearer`. Если переданы оба и они различаются — `400 invalid_request`, а не «победил заголовок»: расхождение означает ошибку сборки конфига.
- `status`, `ack` и `DELETE` принимают `auth_token` только в заголовке `Authorization: Bearer`.
- `GET /api/v1/lease/status` принимает `lease_token` так же, как прокси (заголовок `Authorization: Bearer <lease_token>` или `X-Hcl-Lease-Token`), и проверяет привязку к IP. Известный отозванный или истёкший лиз отдаёт `200 expired_or_revoked`, пока sweeper не удалил его из памяти (не более ~1 с); после этого тот же токен даёт `401 lease_expired_or_revoked`. Клиент должен считать оба ответа «нужен новый лиз». Секретов, маршрутов и идентификаторов тенанта в ответе нет: эндпоинт нужен, чтобы on-host broker замечал отзыв в Telegram за `broker.lease_check_seconds`.
- `/proxy/{route}/{*path}` принимает `lease_token` только в `Authorization: Bearer <lease_token>` или `X-Hcl-Lease-Token`. Прокси не читает `x-api-key` и другие заголовки: SDK, который кладёт ключ в `x-api-key` (например, Anthropic), нужно настроить на `Authorization` или добавить `X-Hcl-Lease-Token` вручную. Перед отправкой запроса во внешний API сервер **удаляет** `lease_token` и подставляет реальный секрет согласно `inject_header` / `inject_format` маршрута.
- Проверка `auth_token` и `lease_token` — доменный `BLAKE3-256` и сравнение через `subtle::ConstantTimeEq`. Неизвестный `client_id` и неверный токен дают одинаковый `401 invalid_credentials`, чтобы нельзя было перечислить тенантов.
- При несовпадении IP-адреса запроса к `/proxy` с IP, для которого был выпущен лиз (`bind_lease_to_peer_ip: true`), возвращается `403 lease_ip_mismatch`; при истёкшем или отозванном кнопкой в Telegram лизе — `401 lease_expired_or_revoked`.

## Кодирование и канонизация

- Бинарные поля (`client_public_key`, `server_public_key`, `salt`, `nonce`, `aad`, `ciphertext`, `session_id`) — base64url без паддинга (RFC 4648 §5).
- Ответы — UTF-8 JSON, `Content-Type: application/json`. Клиент не полагается на порядок полей; криптографическая целостность обеспечивается AAD, а не сериализацией JSON.
- `expires_at` и `decided_at` — RFC 3339, UTC, секундная точность (`2026-02-11T12:01:03Z`).
- Неизвестные поля в ответе клиент игнорирует (прямая совместимость), неизвестные поля в запросе сервер отвергает (обратная совместимость на стороне сервера).

## Заголовки

| Заголовок | Направление | Назначение |
| --- | --- | --- |
| `Authorization: Bearer <token>` | запрос | Аутентификация |
| `X-Request-Id` | оба | Корреляция с логами; сервер генерирует, если не передан |
| `Cache-Control: no-store` | ответ | Запрет кеширования конверта |
| `Retry-After` | ответ (`429`, `503`) | Секунды до повтора |

## Лимиты

| Лимит | По умолчанию | Область | Ответ при превышении |
| --- | --- | --- | --- |
| `init` | 10/мин | `client_id` | `429 rate_limited` |
| `init` | 20/мин | адрес пира | `429 rate_limited` |
| `status` | 60/мин | `client_id` | `429 rate_limited` |
| `/proxy/*` | 300/мин (`proxy_per_minute_per_lease`) | `lease_id` | `429 rate_limited` |
| `/lease/status` | тот же счётчик `proxy_per_minute_per_lease` | `lease_id` | `429 rate_limited` |
| `/models` | тот же счётчик `proxy_per_minute_per_lease` | `lease_id` | `429 rate_limited` |
| Параллельные сессии | `max_pending_sessions` (1) | `client_id` | `409 session_already_pending` |

Ответ `429` содержит `Retry-After`; клиент делает не более одного повтора на запрос, после чего завершается с кодом сетевой ошибки.

## Версионирование

- Версия в пути (`/api/v1`). Совместимые изменения — только добавление необязательных полей и новых значений `state` для клиентов, которые их ещё не знают.
- Изменение смысла существующего поля, удаление поля, ужесточение `pattern` — это `/api/v2`.
- Сервер не отвергает клиентов по версии в `v1`: `client_version` принимается для совместимости и пока не попадает в сообщение approver'у; это не механизм контроля.
- Новое необязательное поле в ответе не должно ломать старый клиент; `additionalProperties: false` в схемах стоит только там, где расхождение обязано падать (тело конверта и ошибки), чтобы не принять молча испорченный ответ.

## Пример обмена

Значения `nonce`, `aad` и `ciphertext` усечены для читаемости; длины остальных полей соответствуют `pattern` из схемы.

```http
POST /api/v1/session/init HTTP/1.1
Host: vault.example.com:8443
Content-Type: application/json

{"client_id":"hermes-win-prod-01","auth_token":"hcl_v1_...","client_public_key":"7Xk2mQ9pLr4sT6vW8yB0cD2eF4gH6iJ8kL0mN2oP4qR","platform":"windows","hostname":"WIN-DC01"}
```

```http
HTTP/1.1 202 Accepted
Content-Type: application/json
Cache-Control: no-store
X-Request-Id: 7f2a91c4e0b3

{"session_id":"7f2a91c4e0b3d7f2a91c4e0","server_public_key":"m1XpQ2hhbmdlTWVBcGxlYXNlQ2hhbmdlTWVBcGxlYXN","kdf":{"alg":"HKDF-SHA256","salt":"c2FsdFNhbHRTYWx0U2FsdFNhbHRTYWx0U2FsdFNhbHR"},"aead":"AES-256-GCM","expires_at":"2026-02-11T12:03:03Z","poll_interval_ms":1000,"approval_channel":"telegram"}
```

```http
GET /api/v1/session/status/7f2a91c4e0b3d7f2a91c4e0 HTTP/1.1
Authorization: Bearer hcl_v1_...
```

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store

{"session_id":"7f2a91c4e0b3d7f2a91c4e0","state":"approved","expires_at":"2026-02-11T12:03:03Z","payload":{"v":1,"alg":"AES-256-GCM","nonce":"3JdQ2hhbmdlTWU","aad":"SENMMS1TRVNTSU9OAAEdaGVybWVzLXdpbi1wcm9kLTAx...","ciphertext":"Y6mQ2hhbmdlTWVBcGxlYXNlQ2hhbmdlTWU..."}}
```

## Ошибки: что ретраить

| Код | Повтор допустим | Обоснование |
| --- | --- | --- |
| `400 invalid_request` | нет | Дефект сборки запроса клиентом; повтор даст тот же `400` |
| `429 rate_limited` | один раз, после `Retry-After` | Ограничение временное |
| `503 approval_channel_unavailable` | один раз, после `Retry-After` | Telegram мог восстановиться; сессия не создана, повтор безопасен |
| `500 internal_error` | один раз на `status`, не на `init` | Повтор `init` создал бы вторую сессию |
| `401`, `403`, `404`, `409`, `410`, `422` | нет | Ошибка конфигурации, отзыв доступа или терминальное состояние |
| Ошибка TLS-пиннинга | нет | Повтор не может исправить несовпадение пина и должен считаться инцидентом |
