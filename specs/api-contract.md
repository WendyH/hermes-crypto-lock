---
id: hcl-api-contract
type: module-design
title: API-контракт и wire-протокол (OpenAPI 3.1)
status: draft
parent: hcl-architecture
depends-on:
  - hcl-crypto-protocol
  - hcl-configuration
tags:
  - api
  - openapi
  - http
---

# API-контракт

Шесть операций (управление сессией выдачи + Secretless Egress Proxy + health), один формат ошибки, base64url во всех бинарных полях. Контракт описывает только провод: смысл полей и их криптографическая роль — в `hcl-crypto-protocol`, допустимые значения конфигурации — в `hcl-configuration`.

## OpenAPI 3.1

```yaml
openapi: 3.1.0
info:
  title: Hermes Crypto Lock — Session & Secretless Egress Proxy API
  version: 1.0.0
  summary: Выдача секретов с подтверждением в Telegram и проксирование внешних API
  description: |
    Wire-контракт для vault-client и Hermes Agent. Шифрование конверта выполняется
    под эфемерный X25519-ключ клиента; внешние API-ключи в режиме `proxy` никогда не
    покидают сервер и подставляются на маршруте `/proxy/{route}/{path}`.
    Семантика состояний и раскладка AAD — в спеке hcl-crypto-protocol.
servers:
  - url: https://vault.example.com:8443
    description: Продакшн-VPS

paths:
  /api/v1/session/init:
    post:
      operationId: initSession
      summary: Создать сессию выдачи
      description: |
        Регистрирует запрос, отправляет сообщение approver'у и возвращает параметры
        сессии. Никогда не возвращает секрет: выдача возможна только после решения
        человека и только через `GET /api/v1/session/status/{session_id}`.
      security:
        - {}
        - bearerAuth: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/SessionInitRequest'
      responses:
        '202':
          description: Сессия создана и ожидает решения
          headers:
            X-Request-Id:
              $ref: '#/components/headers/XRequestId'
            Cache-Control:
              $ref: '#/components/headers/NoStore'
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/SessionInitResponse'
        '400':
          $ref: '#/components/responses/InvalidRequest'
        '401':
          $ref: '#/components/responses/InvalidCredentials'
        '403':
          $ref: '#/components/responses/ClientDisabled'
        '409':
          $ref: '#/components/responses/SessionAlreadyPending'
        '422':
          $ref: '#/components/responses/InvalidPublicKey'
        '429':
          $ref: '#/components/responses/RateLimited'
        '503':
          $ref: '#/components/responses/ApprovalChannelUnavailable'

  /api/v1/session/status/{session_id}:
    get:
      operationId: getSessionStatus
      summary: Опросить состояние сессии и получить конверт
      description: |
        Возвращает текущее состояние. При `state=approved` ответ содержит зашифрованный
        конверт и остаётся идемпотентным при сетевых повторах до тех пор, пока клиент
        не вызовет `POST /api/v1/session/{session_id}/ack` (или не истечёт `expires_at`),
        после чего сессия переходит в `consumed` и возвращает `410 session_closed`.
      security:
        - bearerAuth: []
      parameters:
        - $ref: '#/components/parameters/SessionId'
      responses:
        '200':
          description: Состояние сессии
          headers:
            X-Request-Id:
              $ref: '#/components/headers/XRequestId'
            Cache-Control:
              $ref: '#/components/headers/NoStore'
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/SessionStatusResponse'
        '401':
          $ref: '#/components/responses/InvalidCredentials'
        '404':
          $ref: '#/components/responses/SessionNotFound'
        '410':
          $ref: '#/components/responses/SessionClosed'
        '429':
          $ref: '#/components/responses/RateLimited'

  /api/v1/session/{session_id}/ack:
    post:
      operationId: ackSession
      summary: Подтвердить получение и расшифровку конверта
      description: |
        Переводит `approved`-сессию в терминальное состояние `consumed` и немедленно
        удаляет зашифрованный конверт из памяти сервера. Идемпотентен: повторный вызов
        на уже подтверждённой сессии возвращает `204`.
      security:
        - bearerAuth: []
      parameters:
        - $ref: '#/components/parameters/SessionId'
      responses:
        '204':
          description: Конверт уничтожен, сессия переведена в consumed
        '401':
          $ref: '#/components/responses/InvalidCredentials'
        '404':
          $ref: '#/components/responses/SessionNotFound'
        '409':
          $ref: '#/components/responses/InvalidRequest'

  /api/v1/session/{session_id}:
    delete:
      operationId: cancelSession
      summary: Отменить ожидающую сессию
      description: |
        Идемпотентная отмена. Клиент вызывает её при прерывании ожидания, чтобы
        одобрение не пришло в пустоту. Уже подтверждённая (`consumed`) сессия не отменяется.
      security:
        - bearerAuth: []
      parameters:
        - $ref: '#/components/parameters/SessionId'
      responses:
        '204':
          description: Сессия отменена или уже была отменена
        '401':
          $ref: '#/components/responses/InvalidCredentials'
        '404':
          $ref: '#/components/responses/SessionNotFound'

  /proxy/{route}/{path}:
    parameters:
      - name: route
        in: path
        required: true
        description: Имя маршрута из `proxy_routes` профиля (например, `openai`)
        schema:
          type: string
          pattern: '^[a-z0-9_-]{2,32}$'
      - name: path
        in: path
        required: true
        description: Относительный путь на целевом API (должен начинаться с `path_prefix` маршрута)
        schema:
          type: string
          minLength: 1
    post:
      operationId: proxyPost
      summary: Потоковый вызов внешнего API через Secretless Egress Proxy
      description: |
        Принимает `Authorization: Bearer <lease_token>`, проверяет срок действия лиза,
        IP-адрес хоста и разрешённый префикс пути, заменяет заголовок авторизации
        на реальный секрет из vault и проксирует запрос/ответ (включая `text/event-stream`).
      security:
        - leaseBearerAuth: []
      responses:
        '200':
          description: Потоковый ответ целевого API (JSON или SSE `text/event-stream`)
        '401':
          $ref: '#/components/responses/InvalidCredentials'
        '403':
          $ref: '#/components/responses/ClientDisabled'
        '404':
          $ref: '#/components/responses/SessionNotFound'
        '429':
          $ref: '#/components/responses/RateLimited'
        '502':
          $ref: '#/components/responses/InvalidRequest'
    get:
      operationId: proxyGet
      summary: GET-запрос к внешнему API через Secretless Egress Proxy
      security:
        - leaseBearerAuth: []
      responses:
        '200':
          description: Ответ целевого API
        '401':
          $ref: '#/components/responses/InvalidCredentials'
        '403':
          $ref: '#/components/responses/ClientDisabled'
        '404':
          $ref: '#/components/responses/SessionNotFound'
        '429':
          $ref: '#/components/responses/RateLimited'

  /api/v1/health:
    get:
      operationId: health
      summary: Liveness-проверка
      description: Без аутентификации и без раскрытия версии.
      security: []
      responses:
        '200':
          description: Процесс жив и принял конфигурацию
          content:
            application/json:
              schema:
                type: object
                required: [status]
                properties:
                  status:
                    type: string
                    const: ok

components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
      description: |
        `auth_token` клиента (`hcl_v1_...`) в заголовке `Authorization`. Для `init`
        допускается передача в теле запроса; при наличии обоих значение в заголовке
        должно совпадать с телом, иначе `400 invalid_request`.
    leaseBearerAuth:
      type: http
      scheme: bearer
      description: |
        Временный `lease_token` (`hcl_lease_...`), выданный при одобрении сессии.
        Передаётся в `Authorization: Bearer <lease_token>` или `X-Hcl-Lease-Token`
        при обращении к `/proxy/{route}/{path}` и никогда не пробрасывается во внешний API.

  headers:
    XRequestId:
      description: Идентификатор запроса для корреляции с логами сервера
      schema:
        type: string
        pattern: '^[0-9A-Za-z_-]{8,64}$'
    NoStore:
      description: Ответ не кешируется ни клиентом, ни прокси
      schema:
        type: string
        const: 'no-store'

  parameters:
    SessionId:
      name: session_id
      in: path
      required: true
      description: Base64url от 16 случайных байт
      schema:
        type: string
        pattern: '^[A-Za-z0-9_-]{22}$'

  responses:
    InvalidRequest:
      description: Нарушен контракт запроса
      headers:
        X-Request-Id:
          $ref: '#/components/headers/XRequestId'
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/ErrorEnvelope'
    InvalidCredentials:
      description: Неизвестный client_id или неверный токен
      headers:
        X-Request-Id:
          $ref: '#/components/headers/XRequestId'
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/ErrorEnvelope'
    ClientDisabled:
      description: Профиль отключён администратором
      headers:
        X-Request-Id:
          $ref: '#/components/headers/XRequestId'
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/ErrorEnvelope'
    SessionAlreadyPending:
      description: Достигнут max_pending_sessions
      headers:
        X-Request-Id:
          $ref: '#/components/headers/XRequestId'
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/ErrorEnvelope'
    SessionNotFound:
      description: Сессии нет или она принадлежит другому client_id
      headers:
        X-Request-Id:
          $ref: '#/components/headers/XRequestId'
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/ErrorEnvelope'
    SessionClosed:
      description: Сессия в терминальном состоянии и payload не будет выдан
      headers:
        X-Request-Id:
          $ref: '#/components/headers/XRequestId'
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/ErrorEnvelope'
    InvalidPublicKey:
      description: Ключ неверной длины или низкопорядковая точка X25519
      headers:
        X-Request-Id:
          $ref: '#/components/headers/XRequestId'
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/ErrorEnvelope'
    RateLimited:
      description: Превышен лимит запросов
      headers:
        X-Request-Id:
          $ref: '#/components/headers/XRequestId'
        Retry-After:
          description: Секунды до следующей попытки
          schema:
            type: integer
            minimum: 1
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/ErrorEnvelope'
    ApprovalChannelUnavailable:
      description: Telegram недоступен, сессия не создана
      headers:
        X-Request-Id:
          $ref: '#/components/headers/XRequestId'
        Retry-After:
          description: Секунды до следующей попытки
          schema:
            type: integer
            minimum: 1
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/ErrorEnvelope'

  schemas:
    SessionInitRequest:
      type: object
      additionalProperties: false
      required: [client_id, client_public_key]
      properties:
        client_id:
          type: string
          pattern: '^[a-z0-9][a-z0-9._-]{2,63}$'
        auth_token:
          type: string
          writeOnly: true
          pattern: '^hcl_v1_[A-Za-z0-9_-]{43}$'
          description: |
            Обязателен, если не передан `Authorization: Bearer`. При наличии обоих
            значения должны совпадать, иначе `400 invalid_request`.
        client_public_key:
          type: string
          contentEncoding: base64url
          pattern: '^[A-Za-z0-9_-]{43}$'
          description: Публичный ключ X25519, 32 байта
        client_version:
          type: string
          maxLength: 32
          description: Версия vault-client, только для метаданных сообщения approver'у
        platform:
          type: string
          enum: [windows, macos, linux]
        hostname:
          type: string
          maxLength: 64
          description: Заявленный хост; не является доверенным и не влияет на авторизацию

    SessionInitResponse:
      type: object
      required: [session_id, server_public_key, kdf, aead, expires_at, poll_interval_ms, approval_channel]
      properties:
        session_id:
          type: string
          pattern: '^[A-Za-z0-9_-]{22}$'
        server_public_key:
          type: string
          contentEncoding: base64url
          pattern: '^[A-Za-z0-9_-]{43}$'
        kdf:
          type: object
          additionalProperties: false
          required: [alg, salt]
          properties:
            alg:
              type: string
              const: HKDF-SHA256
            salt:
              type: string
              contentEncoding: base64url
              pattern: '^[A-Za-z0-9_-]{43}$'
              description: 32 случайных байта на сессию
        aead:
          type: string
          const: AES-256-GCM
        expires_at:
          type: string
          format: date-time
        poll_interval_ms:
          type: integer
          minimum: 250
          maximum: 5000
          description: Рекомендуемый интервал опроса
        approval_channel:
          type: string
          enum: [telegram]

    SessionStatusResponse:
      oneOf:
        - $ref: '#/components/schemas/StatusPending'
        - $ref: '#/components/schemas/StatusApproved'
        - $ref: '#/components/schemas/StatusDenied'
        - $ref: '#/components/schemas/StatusExpired'
      discriminator:
        propertyName: state
        mapping:
          pending: '#/components/schemas/StatusPending'
          approved: '#/components/schemas/StatusApproved'
          denied: '#/components/schemas/StatusDenied'
          expired: '#/components/schemas/StatusExpired'
          cancelled: '#/components/schemas/StatusExpired'

    StatusPending:
      type: object
      required: [session_id, state, expires_at, poll_after_ms]
      properties:
        session_id:
          type: string
          pattern: '^[A-Za-z0-9_-]{22}$'
        state:
          type: string
          const: pending
        expires_at:
          type: string
          format: date-time
        poll_after_ms:
          type: integer
          minimum: 250
          maximum: 5000

    StatusApproved:
      type: object
      required: [session_id, state, expires_at, payload]
      properties:
        session_id:
          type: string
          pattern: '^[A-Za-z0-9_-]{22}$'
        state:
          type: string
          const: approved
        expires_at:
          type: string
          format: date-time
        payload:
          $ref: '#/components/schemas/EncryptedEnvelope'

    StatusDenied:
      type: object
      required: [session_id, state, decided_at]
      properties:
        session_id:
          type: string
          pattern: '^[A-Za-z0-9_-]{22}$'
        state:
          type: string
          const: denied
        decided_at:
          type: string
          format: date-time

    StatusExpired:
      type: object
      required: [session_id, state]
      properties:
        session_id:
          type: string
          pattern: '^[A-Za-z0-9_-]{22}$'
        state:
          type: string
          enum: [expired, cancelled]
          description: |
            Отменённая клиентом и истёкшая сессии неотличимы для внешнего
            наблюдателя; обе означают «выдачи не будет».

    EncryptedEnvelope:
      type: object
      additionalProperties: false
      required: [v, alg, nonce, aad, ciphertext]
      properties:
        v:
          type: integer
          const: 1
        alg:
          type: string
          const: AES-256-GCM
        nonce:
          type: string
          contentEncoding: base64url
          pattern: '^[A-Za-z0-9_-]{16}$'
          description: 12 байт
        aad:
          type: string
          contentEncoding: base64url
          minLength: 2
          description: Транскрипт; клиент обязан пересчитать его и сверить байт-в-байт
        ciphertext:
          type: string
          contentEncoding: base64url
          minLength: 2
          description: Шифротекст вместе с 16-байтным тегом GCM

    ErrorEnvelope:
      type: object
      additionalProperties: false
      required: [error]
      properties:
        error:
          type: object
          additionalProperties: false
          required: [code, message, request_id]
          properties:
            code:
              type: string
              enum:
                - invalid_request
                - invalid_credentials
                - lease_expired_or_revoked
                - lease_ip_mismatch
                - route_not_allowed
                - client_disabled
                - session_not_found
                - session_already_pending
                - session_closed
                - invalid_public_key
                - rate_limited
                - approval_channel_unavailable
                - upstream_unavailable
                - internal_error
            message:
              type: string
              maxLength: 256
              description: Стабильный для машины текст без значений секретов
            request_id:
              type: string
```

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
- `/proxy/{route}/{*path}` принимает `lease_token` в `Authorization: Bearer <lease_token>` (или в заголовке `X-Hcl-Lease-Token`, если стандартный SDK клиента кладёт `lease_token` как API-ключ в другой заголовок — например, `x-api-key` для Anthropic). Перед отправкой запроса во внешний API сервер **удаляет** `lease_token` и подставляет реальный секрет согласно `inject_header` / `inject_format` маршрута.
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
| Параллельные сессии | `max_pending_sessions` (1) | `client_id` | `409 session_already_pending` |

Ответ `429` содержит `Retry-After`; клиент делает не более одного повтора на запрос, после чего завершается с кодом сетевой ошибки.

## Версионирование

- Версия в пути (`/api/v1`). Совместимые изменения — только добавление необязательных полей и новых значений `state` для клиентов, которые их ещё не знают.
- Изменение смысла существующего поля, удаление поля, ужесточение `pattern` — это `/api/v2`.
- Сервер не отвергает клиентов по версии в `v1`: `client_version` — метаданные для approver'а, а не механизм контроля.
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
