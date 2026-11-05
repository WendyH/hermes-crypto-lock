# Эксплуатация Hermes Crypto Lock

Короткий runbook для первого стенда. Полные правила — в `specs/configuration.md` и
`crates/vault-server/SPEC.md`.

## 1. Мастер-ключ

32 случайных байта в стандартном base64 (с паддингом), только в памяти процесса:

```bash
python -c "import os,base64; print(base64.b64encode(os.urandom(32)).decode())"
```

Полученную строку положи в `HERMES_MASTER_KEY` (systemd `Environment=`, Windows — переменная
службы или `setx /M`). В файл рядом с конфигом ключ не записывать.

## 2. Конфиг сервера

```bash
cp deploy/server.example.yaml /etc/hermes-crypto-lock/server.yaml
```

Замени: `public_base_url`, пути TLS, токен общего бота, `approver_ids`, `chat_id`,
`allowed_cidrs`, пути vault. `auth_token_hash` появится на шаге 3.

## 3. Профиль и токен

```bash
hcl-server --config /etc/hermes-crypto-lock/server.yaml token new --client hermes-win-prod-01
```

Команда печатает сам `auth_token` в `stdout` (один раз) и готовую строку
`blake3$<hex>` в `stderr`. Строку — в `auth_token_hash` профиля, токен — в `vault.yaml`
целевого хоста. Сам токен больше нигде не хранится.

## 4. Vault

Создать контейнер из JSON на `stdin` (файл с открытым JSON не создаётся):

```bash
printf '%s' '{"direct_secrets":{"LOCAL_DB_PASS":"..."},"proxy_secrets":{"OPENAI_API_KEY":"sk-..."}}' \
  | hcl-server --config /etc/hermes-crypto-lock/server.yaml vault create --client hermes-win-prod-01 --stdin
```

Добавить один секрет без эха:

```bash
hcl-server --config /etc/hermes-crypto-lock/server.yaml vault set --client hermes-win-prod-01 --proxy OPENAI_API_KEY
```

Проверить заголовок без расшифровки:

```bash
hcl-server --config /etc/hermes-crypto-lock/server.yaml vault show-meta --client hermes-win-prod-01
```

## 5. TLS и пин

Сертификат должен быть выпущен на `public_base_url`. Пин — SHA-256 по DER
SubjectPublicKeyInfo, base64url без паддинга:

```bash
openssl x509 -in fullchain.pem -noout -pubkey \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary \
  | openssl base64 -A | tr '+/' '-_' | tr -d '='
```

Результат — в `vault.yaml`, поле `tls.pin_sha256`. Для ротации можно указать два пина
одновременно.

## 6. Проверка и запуск сервера

```bash
hcl-server --config /etc/hermes-crypto-lock/server.yaml check
HERMES_MASTER_KEY='...' hcl-server --config /etc/hermes-crypto-lock/server.yaml serve
```

`check` валидирует конфиг, расшифровывает каждый vault и проверяет наличие всех
`proxy_routes.*.secret_key`; код `0` — успех, `2` — ошибка конфигурации.

## 7. Клиент на целевом хосте

```bash
cp deploy/vault.example.yaml C:/ProgramData/hermes/vault.yaml
vault-client --config C:/ProgramData/hermes/vault.yaml
```

При успехе `stdout` содержит ровно один JSON:

```json
{"lease_expires_at":"...","proxies":{"openai":{"base_url":"https://.../proxy/openai/v1","lease_token":"hcl_lease_..."}},"secrets":{"LOCAL_DB_PASS":"..."}}
```

При ошибке `stdout` пуст, причина — в `stderr` и файле лога. Коды: `2` конфиг, `3` нет конфига,
`4` токен/профиль, `5` лиз, `6` сеть, `7` таймаут, `8` криптография.

## 8. Windows

- `vault-client.exe` — статический бинарник, OpenSSL не нужен.
- Конфиг и лог — в `C:\ProgramData\hermes\`; ACL: только учётка службы и Administrators.
- Для автозапуска — служба Windows или планировщик с учёткой, у которой нет интерактивного входа.
- `HERMES_MASTER_KEY` на сервере, не на хосте.

## 9. Ротация и отзыв

- Отозвать один хост: заменить `auth_token_hash` или `enabled: false`; hot reload в течение 5 с,
  активные лизы профиля удаляются.
- Отозвать одну сессию: кнопка «🛑 Отозвать сессию» в Telegram.
- Ротация мастер-ключа: остановить сервис, `hcl-server rekey --old-key-env OLD --new-key-env NEW`,
  запустить с новым `HERMES_MASTER_KEY`.
- Обновить vault: `vault update --stdin` или `vault set`; работающий сервер подхватит со
  следующего чтения.

## 10. Типовые ошибки

| Симптом | Причина | Что делать |
| --- | --- | --- |
| `401 invalid_credentials` | неверный `auth_token` или профиль удалён | перевыпустить токен, обновить `vault.yaml` |
| `403 client_disabled` | профиль отключён или IP вне `allowed_cidrs` | проверить `enabled` и сеть |
| `409 session_already_pending` | уже есть ожидающая сессия | дождаться TTL или отменить `DELETE` |
| `422 invalid_public_key` | низкопорядковый ключ (баг/атака) | разбираться в клиенте |
| `vault_busy` | параллельная запись vault | повторить после завершения CLI |
| пин-фейл | сертификат заменён, пин старый | пересчитать пин, обновить конфиг |
