# Эксплуатация Hermes Crypto Lock

> Установка с нуля — в [`install.md`](install.md). Этот файл — runbook
> для уже работающего стенда: ротация, отзыв, диагностика.

Короткий runbook для первого стенда. Полные правила — в
[`specs/configuration.md`](../../specs/configuration.md) и
[`crates/vault-server/SPEC.md`](../../crates/vault-server/SPEC.md).

## 1. Мастер-ключ

`install-server.sh` сам создаёт `/etc/hermes-crypto-lock/server.env` с ключом
(0600/0640 root:hermes-crypto-lock) и подключает его через systemd
`EnvironmentFile=`. Ключ живёт только в памяти процесса: 32 случайных байта в
стандартном base64, на диск в открытом виде не пишется.

Если ставите вручную:

```bash
python3 -c "import os,base64; print(base64.b64encode(os.urandom(32)).decode())"
```

Полученную строку положи в `HERMES_MASTER_KEY` (systemd `Environment=` или
`EnvironmentFile=`). Не храните её рядом с vault.

## 2. Конфиг сервера

```bash
cp deploy/server.example.yaml /etc/hermes-crypto-lock/server.yaml
# нужен каталог моделей на сервере — берите version: 2:
# cp deploy/server.example.v2.yaml /etc/hermes-crypto-lock/server.yaml
```

Замени: `public_base_url`, пути TLS, токен общего бота, `approver_ids`, `chat_id`,
`allowed_cidrs`, пути vault. `auth_token_hash` появится на шаге 3.

### Версия схемы и откат

- `version: 1` — прежний формат; работает без изменений.
- `version: 2` — то же самое плюс необязательные `model_catalog` и
  `models_source`. Без них v2 ничем не отличается от v1 по поведению.
- Каталог с `reject_unknown_models: true` (по умолчанию) отвергает неизвестные
  `model` (`400 model_not_in_catalog`, в метриках —
  `hcl_model_not_in_catalog_total`); `reject_unknown_models: false` или
  `max_inspect_bytes: 0` возвращают слепое поведение v1 без перезапуска.
- `version: 1` вместе с полями каталога — `exit 2` с путём поля: «каталог,
  который никто не читает» получить молча нельзя.
- Откат на сервер 1.2.0: старый бинарь не знает новых ключей и отвергнет
  v2-файл при разборе. Держите копию v1-конфига рядом
  (`server.yaml.v1`) и перед откатом верните её на место; каталог — это
  метаданные, поэтому откат ничего не ломает и не требует перевыпуска лизов.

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
  | sudo runuser -u hermes-crypto-lock -- bash -c '
      set -a; . /etc/hermes-crypto-lock/server.env; set +a
      hcl-server --config /etc/hermes-crypto-lock/server.yaml \
        vault create --client hermes-win-prod-01 --stdin'
```

Добавить один секрет без эха:

```bash
sudo runuser -u hermes-crypto-lock -- bash -c '
  set -a; . /etc/hermes-crypto-lock/server.env; set +a
  hcl-server --config /etc/hermes-crypto-lock/server.yaml \
    vault set --client hermes-win-prod-01 --proxy OPENAI_API_KEY'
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
sudo runuser -u hermes-crypto-lock -- bash -c '
  set -a; . /etc/hermes-crypto-lock/server.env; set +a
  hcl-server --config /etc/hermes-crypto-lock/server.yaml check'
HERMES_MASTER_KEY='...' hcl-server --config /etc/hermes-crypto-lock/server.yaml serve
```

`check` валидирует конфиг, расшифровывает каждый vault и проверяет наличие всех
`proxy_routes.*.secret_key`; код `0` — успех, `2` — ошибка конфигурации.

## 7. Клиент и lease-broker на целевом хосте

### 7.1 Одноразовый режим (Windows)

```powershell
Copy-Item deploy\vault.example.yaml C:\ProgramData\hermes\vault.yaml
vault-client --config C:\ProgramData\hermes\vault.yaml
```

При успехе `stdout` содержит ровно один JSON:

```json
{"lease_expires_at":"...","proxies":{"openai":{"base_url":"https://.../proxy/openai/v1","lease_token":"hcl_lease_..."}},"secrets":{"LOCAL_DB_PASS":"..."}}
```

При ошибке `stdout` пуст, причина — в `stderr` и файле лога. Коды: `2` конфиг, `3` нет конфига,
`4` сеть/TLS/пин, `5` токен или профиль, `6` отказ approver'а, `7` таймаут, `8` криптография,
`9` сессия закрыта, `10` rate limit.

### 7.2 Broker (рекомендуется для Hermes)

Добавьте в `vault.yaml` секцию `broker` (см. `deploy/vault.example.yaml`):

```yaml
broker:
  socket: '\\.\pipe\hcl-hermes-win-prod-01'   # POSIX: /run/hermes-crypto-lock/broker.sock
  renew_before_seconds: 600
  auto_renew: false
  lease_check_seconds: 10
  rearm_on_activity: true
```

Запустите broker как службу/задачу планировщика **под той же учётной записью, что и Hermes Agent**:
named pipe на Windows по умолчанию доступен только создавшей его учётке (плюс `SYSTEM` и
`Administrators`), а Unix-сокет — только владельцу (`0600`). Отдельная учётка допустима лишь вместе
с явной настройкой DACL, которой в этой версии нет. Эта учётка не должна быть `LocalSystem`, если
Hermes работает не от неё.

```bash
vault-client --broker --config C:/ProgramData/hermes/vault.yaml
```

Старт ждёт одобрения в Telegram не дольше окна сессии (серверный `session_ttl_seconds`). Если
никто не ответил, broker **не завершается**: он поднимает IPC без лиза и ждёт нового сообщения в
чате или `vault-client --renew`. После одобрения в лог уходит `broker is listening with an approved
lease` (нужен `RUST_LOG=info` — по умолчанию в stderr пишутся только WARN), а `--token` отвечает из
RAM. Второй экземпляр на том же сокете падает до запроса одобрения.

Готовые примеры запуска:

- Linux: [`deploy/systemd/hcl-broker.service.in`](../../deploy/systemd/hcl-broker.service.in) —
  установщик подставляет пользователя и пути; сокет в конфиге
  `/run/hermes-crypto-lock/broker.sock` (создаётся `RuntimeDirectory=0700`),
  `systemctl enable --now hcl-broker`.
- Windows: [`deploy/windows/install-broker-service.ps1`](../../deploy/windows/install-broker-service.ps1)
  из PowerShell администратора — задача планировщика на старт системы, с автоперезапуском. Она
  регистрируется под текущей учётной записью: запускайте скрипт под той же учёткой, что и Hermes.

Проверка без Hermes:

```bash
vault-client --token --route openai --config C:/ProgramData/hermes/vault.yaml
# ровно один объект: {"access_token":"hcl_lease_...","expires_in":3599}

vault-client --secrets --config C:/ProgramData/hermes/vault.yaml
# ровно один объект: {"LOCAL_DB_PASS":"..."}; повторный вызов вернёт {}
```

Коды для `--token`/`--secrets`: `0` успех, `2` нет секции `broker`/несовпадение IPC, `4` broker
недоступен, `5` лиз истёк или отозван. `stdout` при ошибке пуст — Hermes не получит мусор.

### 7.3 Провайдеры Hermes

```yaml
providers:
  openai-via-hcl:
    base_url: "https://vault.example.com:8443/proxy/openai/v1"
    api_mode: chat_completions
    key_cmd: "vault-client --token --route openai --config C:\\ProgramData\\hermes\\vault.yaml"
```

### 7.4 Плагин Hermes

Скопируйте каталог `integrations/hermes/hcl` в `<HERMES_HOME>/plugins/hcl` (в нём лежат
`plugin.yaml`, `__init__.py`, `broker.py`). Файл `integrations/hermes/secrets_hcl.py` —
диагностический CLI, а не плагин. Плагин читает `direct`-секреты через IPC один раз на старте
и не пишет в `os.environ`. Если broker не запущен — предупреждение без значений и пустой словарь
(fail-open).

## 8. Windows

- `vault-client.exe` — статический бинарник, OpenSSL не нужен.
- Менеджер службы должен перезапускать `vault-client --broker`: остановка broker'а — это штатное
  отключение доступа агенту на хосте.
- Конфиг и лог — в `C:\ProgramData\hermes\`; ACL: только учётка службы и Administrators.
- Для автозапуска — служба Windows или планировщик с учёткой, у которой нет интерактивного входа.
- `HERMES_MASTER_KEY` на сервере, не на хосте.

## 9. Ротация и отзыв

- Отозвать один хост: заменить `auth_token_hash` или `enabled: false`; hot reload в течение 5 с,
  активные лизы профиля удаляются.
- Отозвать одну сессию: кнопка «🛑 Закрыть доступ» в Telegram.
- Ротация мастер-ключа: остановить сервис, `hcl-server rekey --old-key-env OLD --new-key-env NEW`,
  запустить с новым `HERMES_MASTER_KEY`.
- Обновить vault: `vault update --stdin` или `vault set`; работающий сервер подхватит со
  следующего чтения.

## 10. Каталог моделей: обновление и откат

Каталог объявлен в `server.yaml` профиля (`version: 2`). После правки:

```bash
hcl-server --config /etc/hermes-crypto-lock/server.yaml check   # код 0
# сервер подхватит файл сам (hot reload); на хосте:
vault-client --write-hermes-config --dry-run                    # посмотреть diff
vault-client --write-hermes-config                              # записать
```

Что важно знать при эксплуатации:

- Генератор на хосте запускается под тем же аккаунтом, что и брокер, и требует
  живого лиза: после «🛑 Закрыть доступ» он ответит `401`, пока доступ не выдадут
  снова.
- Правка каталога на сервере **не отзывает лизы** (это метаданные); смена
  `models_source` меняет `proxy_routes` и лизы отзывает — как любое изменение
  маршрутов.
- Повторный запуск идемпотентен: если каталог не менялся, файл остаётся
  байт-в-байт прежним (`--dry-run` печатает пустой diff). Если человек сам поменял
  выбранную модель в Hermes, генератор её не перетирает — в сводке будет
  `skipped_default`.
- Откат: удалить каталог на сервере и запустить генератор ещё раз — его блоки
  уйдут, остальной конфиг останется. Полный бэкап `config.yaml` перед первым
  запуском всё равно разумен: генератор перезаписывает файл целиком, а
  комментарии YAML при этом не сохраняются (Hermes сам их тоже не сохраняет).

## 11. Типовые ошибки

| Симптом | Причина | Что делать |
| --- | --- | --- |
| `401 invalid_credentials` | неверный `auth_token` или профиль удалён | перевыпустить токен, обновить `vault.yaml` |
| `403 client_disabled` | профиль отключён или IP вне `allowed_cidrs` | проверить `enabled` и сеть |
| `409 session_already_pending` | уже есть ожидающая сессия | дождаться TTL или отменить `DELETE` |
| `422 invalid_public_key` | низкопорядковый ключ (баг/атака) | разбираться в клиенте |
| `vault_busy` | параллельная запись vault | повторить после завершения CLI |
| пин-фейл | сертификат заменён, пин старый | пересчитать пин, обновить конфиг |
| `--token` → код `4` | broker не запущен или сокет не совпадает | запустить `vault-client --broker`, проверить `broker.socket` |
| `--token` → код `5` | лиз отозван в Telegram или истёк | новое сообщение в чате или `vault-client --renew`; отзыв снимается только `--renew`/перезапуском |
| `ipc_version_mismatch` | плагин и broker разных версий | обновить их вместе |
