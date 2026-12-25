---
id: hcl-v2-configuration
type: module-design
title: "Конфигурация 2.0: TOML, производные значения и секреты"
status: draft
parent: hcl-v2-overview
depends-on: [hcl-v2-overview, hcl-crypto-protocol]
tags: [v2, config, toml, secrets]
---

# Конфигурация 2.0

Два файла описывают систему: серверный `config.toml` и клиентский `client.toml`. В обоих нет
секретов, кроме клиентского токена; всё, что выводится из других значений, в файлы не пишется.
Неизвестные ключи — ошибка конфигурации, а не молчаливое игнорирование.

## Расположение и права

| Что | Путь | Владелец | Права |
| --- | --- | --- | --- |
| Конфиг сервера | `/etc/hcl/config.toml` | `root:hcl` | `0600` |
| Секреты окружения сервера | `/etc/hcl/secrets.env` | `root:hcl` | `0600` |
| Мастер-ключ | `/etc/hcl/master.key` | `root:hcl` | `0600` |
| Состояние сервера | `/var/lib/hcl/` | `hcl:hcl` | `0700` |
| Vault провайдеров | `/var/lib/hcl/providers.vault` | `hcl:hcl` | `0600` |
| Direct-vault клиента | `/var/lib/hcl/direct/<ulid>.vault` | `hcl:hcl` | `0600` |
| Конфиг клиента (Windows) | `%LOCALAPPDATA%\HCL\client.toml` | пользователь + SYSTEM | ACL, только владелец |
| Конфиг клиента (Linux) | `~/.config/hcl/client.toml` | пользователь | `0600` |
| CA для клиента | рядом с `client.toml`, файл `ca.pem` | пользователь | `0600` |

Приоритет источника: `--config <path>` > `HCL_CONFIG` > путь по умолчанию. Для эфемерных
CI-запусков допускаются `HCL_SERVER`, `HCL_TOKEN`, `HCL_PIN`: они перекрывают файл, но не
являются основным способом настройки.

## Конфиг сервера

Полный пример для текущего стенда:

```toml
[server]
listen = "0.0.0.0:9443"
url = "https://hcl.example.com:9443"
state_dir = "/var/lib/hcl"
log = "info"                       # error | warn | info | debug

[tls]
mode = "auto"                      # auto | acme | files
days = 365
# pin = "required"                 # required | optional
# domain = "vault.example.com"     # acme
# email = "admin@example.com"      # acme
# cert = "/etc/hcl/tls/cert.pem"   # files
# key = "/etc/hcl/tls/key.pem"     # files

[telegram]
bot_token = "env:HCL_TELEGRAM_BOT_TOKEN"
chat_id = -1001234567890
approvers = [111111111]
# thread_id = 42

[providers.opencode]
upstream = "https://api.opencode.ai"
secret = "OPENCODE_GO_KEY"
header = "Authorization"
format = "Bearer {secret}"
path_prefix = "/v1/"
methods = ["GET", "POST"]

[defaults]
providers = ["opencode"]
allow = "auto"                     # auto | ["cidr", ...]
ip_binding = true
session_ttl = "30m"                # approval window, 30s..30m
lease_ttl = "8h"
secrets_ttl = "8h"
max_pending = 1
renewal = "on_activity"            # on_activity | manual | continuous
chain_ttl = "7d"                   # continuous: cap on one chain
renewal_notice = "24h"             # off | 1m..7d
approval_reminder = "10m"          # off | 1m..24h
proxy_timeout = "10m"

[limits]
enroll_starts_per_minute_per_ip = 5
leases_per_minute_per_client = 10
proxy_per_minute_per_lease = 300

[audit]
enabled = true
path = "/var/log/hcl/audit.jsonl"

[clients.01JEX3K8Q9V7M2N4P6R8T0W2XZ]
label = "hcl-win-prod-01"
allow = ["203.0.113.20/32"]
token_hash = "blake3$7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069"
created = "2026-12-03T20:00:00Z"
enabled = true

# Профиль следующего клиента появится здесь после успешного hcl join.
```

### Поля `[server]`

| Поле | По умолчанию | Смысл |
| --- | --- | --- |
| `listen` | обязательно | Адрес и порт HTTPS |
| `url` | обязательно | Публичный URL; попадает в join URI и ответы |
| `state_dir` | `/var/lib/hcl` | Каталог vault'ов и состояния |
| `log` | `info` | Уровень логов; секреты не логируются никогда |
| `session_header_fallback` | `true` | Подставлять стабильный `x-opencode-session`, если клиент не прислал его; `false` — прозрачный проброс |

### Поля `[tls]`

| Режим | Что делает | `pin` по умолчанию |
| --- | --- | --- |
| `auto` | Генерирует self-signed leaf на `days`, ключ переиспользуется при `tls renew` | `required` |
| `acme` | Получает сертификат у ACME по `domain`; нужны `domain` и `email` | `optional` |
| `files` | Читает `cert` и `key`; продление снаружи | `required` |

`pin = "required"` означает: клиент обязан закрепить SPKI-пин, полученный при enrollment.
`pin = "optional"` — клиент проверяет цепочку и hostname через системные корни; пин не нужен.

`hcl server tls renew` для `auto`/`files` по умолчанию использует существующий ключ, поэтому
пин не меняется. Смена ключа — только явный `--new-key`, и тогда все клиенты должны пройти
повторный enrollment.

### Поля `[telegram]`

`bot_token` принимает либо литерал, либо `env:NAME`. Рекомендуется `env:`: значение лежит в
`/etc/hcl/secrets.env`, который systemd подключает через `EnvironmentFile`. `chat_id` — один
чат на сервер; `thread_id` — необязательный топик. `approvers` — список user id, которым
разрешено нажимать кнопки. Пустой список — ошибка конфигурации.

### Провайдеры

| Поле | Обязательно | Смысл |
| --- | --- | --- |
| `upstream` | да | Базовый URL; только `https` |
| `secret` | да | Имя секрета в `providers.vault`, не значение |
| `header` | да | Заголовок, который инжектится |
| `format` | да | Шаблон с ровно одним `{secret}` |
| `path_prefix` | да | Префикс пути, который разрешён после `/proxy/<name>` |
| `methods` | нет | По умолчанию `["GET", "POST"]`; `["*"]` запрещён |
| `models_source` | нет | Кто отвечает `GET <path_prefix>models`: `upstream` (по умолчанию), `catalog` или `merge`. Не `upstream` требует `GET` в `methods` и каталог с моделями этого провайдера |

Провайдеры задаются один раз. Клиент видит только имя провайдера и не может влиять на
upstream, заголовок или секрет.

### Клиенты

`client add` записывает профиль и `token_hash` сразу. С `--pending` токен не печатается:
он запечатан мастер-ключом в `state/enroll/<sha256(secret)>.vault` и выдаётся один раз через
`POST /v2/enroll/join`. Просроченный код не удаляет профиль — уберите его через `client rm`.

| Поле | По умолчанию | Смысл |
| --- | --- | --- |
| `label` | обязательно | Человеческое имя; попадает в Telegram и `client ls` |
| `allow` | из `[defaults]` | `"auto"` — записать IP при enrollment; список CIDR — фиксированная политика |
| `providers` | из `[defaults]` | Разрешённые провайдеры |
| `session_ttl` | из `[defaults]` | Окно одобрения |
| `lease_ttl` | из `[defaults]` | Срок жизни лиза |
| `max_pending` | из `[defaults]` | Одновременных `pending` на клиента |
| `renewal` | из `[defaults]` | `on_activity`/`manual` — карточка на каждый лиз; `continuous` — сервер продлевает цепочку до `chain_ttl` |
| `chain_ttl` | `7d` | Потолок непрерывной цепочки, `1h..30d`; `0` выключает тихое продление |
| `renewal_notice` | `24h` | Не чаще этого — уведомление о продлении; `off` выключает |
| `approval_reminder` | `10m` | Одно напоминание до конца окна одобрения; `off` выключает |
| `ip_binding` | из `[defaults]` | Привязка лиза к IP одобрения |
| `token_hash` | при создании клиента | `blake3$...`; руками не редактируется |
| `created` | при создании клиента | ISO-8601, информационно |
| `enabled` | `true` | `false` немедленно инвалидирует токен и лизы |

#### `[clients.<id>.catalog]`

Необязательный каталог моделей: что хосту разрешено выбирать, а не как до него дотянуться.
Только метаданные — ни секретов, ни новых ключей в vault. Требует `version = 2`.

```toml
[clients.demo.catalog]
label = "Work"                       # имя провайдера для человека, по умолчанию "HCL"
default_model = "gpt-6-sol"          # обязано быть одним из models[].id
reject_unknown_models = true         # 400 model_not_in_catalog на чужую модель
max_inspect_bytes = 65536            # 0 выключает проверку; не больше 16 MiB

[[clients.demo.catalog.models]]
id = "claude-opus-4.6"               # ровно то, что агент кладёт в `model`
route = "anthropic"                  # существующий провайдер клиента
upstream_model = "claude-opus-4-6"   # отправить вместо id, если отличается
display_name = "Claude Opus 4.6"
api_mode = "chat_completions"        # chat_completions | anthropic_messages | codex_responses
context_length = 200000              # обязателен, больше нуля
max_output_tokens = 32000            # не больше context_length

[clients.demo.catalog.models.capabilities]
vision = true
tools = true
reasoning = true                     # по умолчанию — «есть thinking.supported»

[clients.demo.catalog.models.thinking]
supported = ["none", "low", "medium", "high"]
default = "medium"                   # обязан входить в supported
wire = "extra_body.reasoning"        # reasoning_effort | extra_body.reasoning | extra_body.thinking | none
```

Каталог валидируется при загрузке: уникальные пары `(id, route)`, известный
`route`, ненулевой `context_length`, `default_model` из списка (при одинаковой
`id` на разных маршрутах — в форме `<route>/<id>`), уровни только из словаря
Hermes (`none`, `minimal`, `low`, `medium`, `high`, `xhigh`, `max`, `ultra`).
Одинаковая `id` на двух маршрутах допустима: клиентам она отдаётся как
`<route>/<id>` (исходная id — в `model_id`), чтобы выбор модели был однозначен.
Тело больше `max_inspect_bytes`, не-JSON, без поля `model` или неразбираемое
форвардится без проверки: валидация никогда не отклоняет запрос, который прошёл бы раньше.

Ключ таблицы — ULID, а не label: переименование не ломает токен и лизы. `hcl client ls`
показывает label, ULID и политику; `hcl client rename` меняет только label.

`allow = "auto"` при enrollment добавляет наблюдаемый IP как `/32`. Если IP изменился,
лиз отклоняется с `lease_ip_mismatch`; администратор выполняет
`hcl server client allow <label> <cidr...>` или `--auto`, чтобы переразрешить.

### Прочие блоки

`[limits]` — грубые защиты от перебора и шторма; значения по умолчанию подходят для одного
пользователя. `secrets_ttl` задаёт, сколько брокер держит direct-секреты в RAM после
одобрения. `[audit]` пишет JSONL без секретов и токенов: тип события, ULID, label,
провайдер, IP, решение, время. Каталог `/var/log/hcl` создаётся `0750 hcl:hcl`, файл — `0600`.

## Конфиг клиента

Ровно три обязательные строки:

```toml
server = "https://hcl.example.com:9443"
token = "hcl_c2_..."
pin = "nmUnYj9gYcWo3rHMExGDc23flOF_-PZRvT4kG5wJdJA"
```

`pin` отсутствует, если сервер отдал enrollment без пина (`tls.pin = "optional"`). Если у
клиента разрешено несколько провайдеров, `hcl join` пишет `provider = "opencode"` как
значение по умолчанию; при одном провайдере поле не нужно.

Необязательный список `platform_secrets` помечает direct-секреты, которые брокер держит
доступными **всю жизнь процесса** — это стартовые креденшелы вроде токена бота. Такой
секрет читается по IPC повторно (переживает рестарт гейтвея), не гейтится сроком лиза и
не входит в одноразовый набор `hcl secrets`. Умирает он только на явном отзыве. С
`cache_platform_secrets = true` (по умолчанию) те же значения кладутся в запечатанный
файл (`%LOCALAPPDATA%\HCL\platform-secrets.bin`, DPAPI; на POSIX — `0600`), чтобы
перезапуск брокера не оставлял станцию без канала одобрения:

```toml
platform_secrets = ["TELEGRAM_BOT_TOKEN"]
```

Имя — переменная окружения (`[A-Z_][A-Z0-9_]*`, до 64 символов, не более 16 имён).
Всё, что не перечислено, по-прежнему выдаётся ровно один раз. Ни `client_id`, ни сокет,
ни таймауты, ни логи в файле обязательными не являются; IPC-эндпоинт выводится:

- Windows: `\\.\pipe\hcl-<username>`;
- Linux: `$XDG_RUNTIME_DIR/hcl/broker.sock` (fallback `/run/user/<uid>/hcl/broker.sock`).

## Секреты

### Bot token

`hcl server setup` пишет `/etc/hcl/secrets.env`:

```
HCL_TELEGRAM_BOT_TOKEN=123456:AA...
```

Файл `0600 root:hcl`; конфиг ссылается на него как `env:HCL_TELEGRAM_BOT_TOKEN`. В
`config.toml` значения нет.

### Мастер-ключ

`/etc/hcl/master.key` — 32 случайных байта в base64, `0600`. Генерируется при `setup`.
Контейнерный вариант — `HCL_MASTER_KEY` в окружении; файл имеет приоритет. Ключ не
покидает сервер и не попадает в логи.

### Провайдерские секреты

Один зашифрованный файл `providers.vault`; ключи — имена, на которые ссылаются провайдеры:

```bash
hcl server secret set OPENCODE_GO_KEY     # скрытый ввод, значение не в argv
hcl server secret ls                      # имена и кто использует, без значений
hcl server secret rm OPENCODE_GO_KEY      # отказ, если на имя ссылается провайдер
```

Команда выполняется от root, пишет vault атомарно, выставляет владельца `hcl:hcl` и посылает
`SIGHUP`; сервис подхватывает новое значение без рестарта. Значение не попадает ни в history,
ни в `ps`, ни в лог.

Секрет провайдера **никогда не покидает сервер**: лиз не содержит его, клиент его не видит,
proxy инжектит заголовок сам. Поэтому новый клиент с тем же провайдером не вводит ключ
повторно.

### Direct-секреты

Для секретов, которые агент читает локально (пароль БД и т.п.):

```bash
hcl server secret set --client hcl-win-prod-01 DB_PASS
```

Vault создаётся лениво, запечатан парой `(master_key, ulid)`; другой клиент его не откроет.
Доставка — существующим конвертом X25519 + HKDF + AES-256-GCM, только этому клиенту.
Прокси-секреты в этот vault не попадают.

Если имя перечислено в `platform_secrets` клиентского `client.toml`, брокер при одобрении
откладывает его в отдельный набор: `GET /platform-secret?name=…` возвращает значение
повторно, пока брокер жив, а `GET /secrets` его уже не содержит. Отзыв лиза закрывает
доступ к обоим наборам и стирает кэш.

### Ротация

`hcl server rekey` перешифровывает `providers.vault` и все direct-vault'ы новым мастер-ключом.
Старый ключ нужен для чтения; команда выполняется при остановленном сервере или с блокировкой
записи. Ротация клиентского токена — `hcl server client rotate <label>`: старый токен
инвалидируется сразу, клиент проходит `hcl join`/`hcl login` заново.

## Валидация и перезагрузка

`hcl server config validate` проверяет:

- обязательные поля и типы; неизвестные ключи;
- `url` — `https://`, без пути;
- провайдеры: `https`, `{secret}` ровно один раз, префикс с `/`, непустые методы;
- клиенты: уникальные label, валидные CIDR, существующие провайдеры, `token_hash` формата
  `blake3$` + 64 hex;
- Telegram: непустые `chat_id` и `approvers`;
- TLS: файлы существуют и читаются, ключ соответствует сертификату;
- vault'ы: расшифровываются, имена секретов совпадают с ссылками.

Перезагрузка:

- файл перечитывается по inotify и по `SIGHUP` (`hcl server reload`);
- невалидный конфиг **не применяется**, старый остаётся, в лог уходит ошибка;
- применение атомарное: новые запросы видят новый конфиг, активные лизы продолжают работать;
- удаление клиента или `enabled = false` немедленно инвалидирует его токен и лизы;
- удаление провайдера инвалидирует лизы, которые на него ссылаются;
- изменение TTL действует на новые лизы, не на выданные.

`hcl server tls renew` пишет новый сертификат и посылает `SIGHUP`; рестарт не нужен.
