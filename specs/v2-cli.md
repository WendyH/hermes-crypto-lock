---
id: hcl-v2-cli
type: module-design
title: "CLI 2.0: один бинарь, команды, коды возврата, установка"
status: draft
parent: hcl-v2-overview
depends-on: [hcl-v2-overview, hcl-v2-configuration, hcl-v2-api]
tags: [v2, cli, install, systemd, windows]
---

# CLI 2.0

Один бинарь `hcl` на сервер и клиент. Серверные команды собраны под `hcl server`, клиентские —
в корне. Это убирает двусмысленность «какая это сторона» и позволяет ставить один артефакт.

```
hcl server setup | serve | client | secret | tls | doctor | config | reload | rekey
hcl join | login | status | token | renew | activity | broker | logout | doctor
```

Глобальные флаги: `--config <path>`, `--json`, `--quiet`, `--verbose`, `--version`.
Приоритет конфига: `--config` > `HCL_CONFIG` > путь по умолчанию. Логи всегда в stderr;
stdout — только полезный результат.

## Сервер

### setup

```bash
sudo hcl server setup
```

Мастер спрашивает: публичный URL (по умолчанию — первый не-loopback IP), listen, bot token
(скрытый ввод), chat id (может определить сам через `getUpdates` после «напиши боту»),
approver id, режим TLS. Пишет `/etc/hcl/config.toml`, `secrets.env`, `master.key`, генерирует
сертификат, ставит systemd-юнит, запускает сервис и печатает:

```
Server: https://hcl.example.com:9443
Pin:    nmUnYj9gYcWo3rHMExGDc23flOF_-PZRvT4kG5wJdJA
Next:   hcl server client add <name>
```

Неинтерактивный режим: `--non-interactive` + `HCL_URL`, `HCL_TELEGRAM_BOT_TOKEN`,
`HCL_CHAT_ID`, `HCL_APPROVERS`. Bot token из argv не принимается — только env или скрытый
ввод.

### client

```bash
hcl server client add hcl-win-prod-02
# hcl://join/eyJ2IjoyLCJ1IjoiaHR0cHM6...

hcl server client add hcl-win-prod-02 --expires 30m --allow auto --providers opencode
hcl server client add hcl-win-prod-02 --json
hcl server client ls
hcl server client rename hcl-win-prod-02 DESKTOP-ABC
hcl server client allow hcl-win-prod-02 203.0.113.20/32
hcl server client allow hcl-win-prod-02 --auto
hcl server client enable hcl-win-prod-02
hcl server client rotate hcl-win-prod-02   # старый токен умирает сразу
hcl server client disable hcl-win-prod-02  # лизы отзываются немедленно
hcl server client rm hcl-win-prod-02
hcl server client ls --pending             # ещё не погашенные join-коды
```

`add` создаёт профиль и vault сразу. С `--pending` печатает одноразовый `hcl://enroll/...`:
токен лежит в запечатанном `state/enroll/<sha256(secret)>.vault` и выдаётся ровно один раз
через `POST /v2/enroll/join`. Без `--pending` печатает `hcl://join/...` с токеном внутри.
`--json` возвращает `{"client_id":"...","enroll_uri"|"join_uri":"hcl://...","expires_at":"...","single_use":bool}`.
`ls --pending` пока не реализован; просроченный pending-клиент удаляется через `client rm`.

### secret

```bash
hcl server secret set OPENCODE_GO_KEY              # скрытый ввод
hcl server secret set --client hcl-win-prod-01 DB_PASS
hcl server secret ls
hcl server secret rm OPENCODE_GO_KEY
```

Значение никогда не передаётся аргументом. `--from-file <path>` — только для автоматизации,
файл `0600`, читается целиком. `secret set` обновляет vault атомарно и посылает `SIGHUP`.

### tls

```bash
hcl server tls show                 # subject, not_after, pin, режим
hcl server tls renew                # тот же ключ; пин не меняется
hcl server tls renew --new-key      # пин меняется; все клиенты переподключаются
hcl server tls renew --days 365
```

### doctor

```bash
hcl server doctor
```

Проверяет: конфиг и права файлов, мастер-ключ, расшифровку vault'ов, сертификат и его срок
(предупреждение меньше 30 дней), Telegram `getMe` и доступность чата, listen/порт, systemd,
рассинхронизацию часов, место на диске. Код возврата `0` — всё зелёное, `1` — есть ошибки,
`2` — предупреждения. `--json` — машинный вывод.

### config и reload

```bash
hcl server config show
hcl server config validate
hcl server config edit       # $EDITOR, затем validate; при ошибке файл не применяется
hcl server reload            # SIGHUP, если watcher не сработал
```

### rekey

```bash
hcl server rekey --new-key-file /root/hcl-master.new
```

Перешифровывает `providers.vault` и все direct-vault'ы. Выполняется при остановленном сервисе
или с блокировкой записи.

## Клиент

### join

```bash
hcl join 'hcl://join/eyJ2IjoyLCJ1Ijoi...'
hcl join                 # скрытый ввод URI, чтобы не попасть в history
hcl join -               # URI из stdin
```

Погашает секрет, пишет `client.toml` (0600), сохраняет `ca.pem`, печатает:

```
Enrolled as hcl-win-prod-02 (01JEX...).
Broker: installed and started.
Next: hcl status
```

Если брокер уже установлен как сервис — перезапускает его. Если нет — печатает команду
`hcl broker --install`.

### login

Админ сначала резервирует клиента (токен остаётся запечатанным на сервере):

```bash
hcl server client add hcl-win-prod-02 --pending
```

Устройство:

```bash
hcl login https://hcl.example.com:9443 --pin <pin> \
  --client hcl-win-prod-02 --ca cert.pem
```

`--client` обязателен; `--ca` — PEM сервера (для self-signed alpha). Команда отправляет
заявку, печатает «Одобрите вход в Telegram…» и опрашивает сервер каждые 2 с. После
одобрения пишет `client.toml`/`client.yaml` так же, как `join`, и с `--start` запускает
брокер. Таймаут — 10 минут; `Ctrl-C` оставляет заявку до истечения TTL, `DELETE`
отменяет её. Токен в stdout не печатается.

### Повседневные команды

```bash
hcl status
hcl status --json
hcl token                  # JSON-строка для key_cmd
hcl token opencode
hcl secrets                # direct-секреты из RAM брокера
hcl platform-secret NAME   # стартовый секрет, читается повторно до отзыва
hcl secrets --renew        # новое одобрение после deny/истечения
hcl renew                  # попросить новое одобрение
hcl activity               # сигнал из плагина Hermes
hcl write-hermes-config    # каталог моделей → providers в config.yaml Hermes
hcl logout                 # отозвать активный лиз
hcl trust --pin <pin>      # обновить пин/CA после tls renew --new-key, без нового enrollment
hcl doctor
hcl broker --install       # scheduled task / systemd --user
hcl broker --uninstall
hcl broker --foreground    # для отладки
```

`hcl trust --pin <pin>` обновляет `pin` и `ca.pem` в конфиге, проверяя новый отпечаток через
`GET /v2/whoami`; клиентский токен и лизы не меняются. Нужен после `tls renew --new-key`.

`status`:

```
server:  https://hcl.example.com:9443
client:  hcl-win-prod-02 (01JEX...)
lease:   active opencode, expires in 7h 58m
broker:  running (pid 4242)
```

`status --json`:

```json
{"server":"https://...","client":{"label":"...","id":"..."},"lease":{"provider":"opencode","state":"active","expires_at":"..."},"broker":{"running":true,"pid":4242}}
```

### Контракт `hcl token`

Единственный stdout — один JSON-объект и перевод строки:

```json
{"access_token":"hcl_l2_...","expires_in":28799,"provider":"opencode"}
```

Ни логов, ни предупреждений в stdout. Ошибки — в stderr. Брокер отвечает меньше чем за
секунду, если лиз активен; в approval не ходит. Hermes вызывает `hcl token` через `key_cmd`
с бюджетом 15 секунд, поэтому ожидание человека здесь недопустимо.

### Контракт `hcl secrets`

Один JSON-объект с direct-секретами из RAM брокера:

```json
{"DB_PASS":"...","SMTP_PASSWORD":"..."}
```

Если direct-секретов нет — `{}`. Если grant отсутствует или истёк — код 5; deny — 6;
unanswered — 7. `--renew` инициирует новое одобрение. Значения никогда не пишутся на диск
и не попадают в логи.

### Контракт `hcl platform-secret`

Стартовый креденшел (токен бота и т.п.), который брокер держит всю жизнь лиза. В отличие от
`hcl secrets` вызов не расходует значение, поэтому его можно повторять после рестарта
гейтвея:

```json
{"v":1,"name":"TELEGRAM_BOT_TOKEN","value":"123456:AA..."}
```

Имя должно быть перечислено в `platform_secrets` клиентского `client.toml`; иначе брокер
отвечает `platform_secret_not_allowed`, а если лиз не доставил это имя —
`platform_secret_unavailable`. Истечение лиза чтению больше не мешает (bootstrap-класс
живёт всю жизнь брокера); `revoked` — обнуляет значение и оно перестаёт отдаваться.

### `hcl write-hermes-config`

Каталог моделей сервера проецируется в `config.yaml` Hermes Agent. Команда ничего не
спрашивает и не ходит в approval: каталог отдаёт локальный брокер по своему живому лизу
(`GET /catalog` по IPC), поэтому на уже одобренном хосте это обычная локальная операция.

```bash
hcl write-hermes-config --dry-run                  # diff в stderr, файл не меняется
hcl write-hermes-config                            # записать
hcl write-hermes-config --pin-thinking             # ещё и agent.reasoning_overrides
hcl write-hermes-config --hermes-config /path/config.yaml
```

Путь по умолчанию: `$HERMES_HOME/config.yaml`, иначе `~/.hermes/config.yaml`, иначе
`%LOCALAPPDATA%\hermes\config.yaml` (на Windows; `~/.hermes` без файла не создаётся, если
конфиг есть в `%LOCALAPPDATA%\hermes`). На stdout — один JSON-объект:

```json
{"ok":true,"target":"...","written":true,"changed":true,"providers":["hcl-opencode"],
 "models":7,"model_default_applied":true,"reasoning_effort_seeded":true,
 "skipped_default":null,"conflicts":[],"diff":"--- current\n+++ after\n..."}
```

Гарантии merge:

- провайдеры, созданные генератором, помечены `x-hcl-catalog: model-catalog`; чужие
  провайдеры и незнакомые ключи файла не трогаются, а при коллизии имени наш получает
  суффикс `-hcl`;
- устаревшие наши записи (маршрут/лейбл ушёл из каталога) удаляются; повторный прогон по
  своему же результату даёт те же байты (`changed: false`);
- `model.provider`/`model.default` пишутся только если человек ещё не выбрал модель или
  выбрал нашу; `agent.reasoning_effort` — только если его нет;
- CRLF сохраняется, запись атомарная (`.yaml.tmp` + rename).

Два поля провайдера — не «косметика»: `key_cmd` **заключается в кавычки целиком** (Hermes
запускает его через `subprocess.run(..., shell=True)`, и путь с пробелом вроде
`C:\Program Files\...` иначе не стартует), а `ssl_ca_cert` указывает на абсолютный путь к
`ca.pem` клиента — без него self-signed сервер отвергается TLS-хендшейком и каждый ход
падает как «Provider temporarily unavailable».

## Коды возврата

| Код | Значение |
| --- | --- |
| 0 | Успех |
| 2 | Ошибка использования или конфига |
| 3 | Клиент не enrolled / нет конфига |
| 4 | Сервер недоступен, сеть, таймаут |
| 5 | Нет активного лиза (pending, истёк, не запрашивался) |
| 6 | Одобрение отклонено (`denied`) |
| 7 | Окно закрылось без ответа (`unanswered`) |
| 8 | TLS: пин, сертификат, hostname |
| 9 | Токен недействителен или клиент отключён |
| 10 | Брокер недоступен или внутренняя ошибка |

Коды 5/6/7 различаются, чтобы плагин и человек понимали, что делать: `renew`, ждать
сообщение или разбираться с доступом.

## Установка

### Сервер

```bash
BASE=https://github.com/WendyH/hermes-crypto-lock/releases/latest/download
curl -fsSL "$BASE/install.sh" | sudo bash
```

Скрипт: определяет arch, скачивает релиз, проверяет SHA256 и подпись minisign встроенным
публичным ключом, ставит `/usr/local/bin/hcl`, создаёт пользователя `hcl`, каталоги
`/etc/hcl` и `/var/lib/hcl`, запускает `hcl server setup`, ставит и стартует
`hcl.service`. Неинтерактивный вариант:

```bash
curl -fsSL "$BASE/install.sh" | sudo HCL_URL=https://... HCL_TELEGRAM_BOT_TOKEN=... \
  HCL_CHAT_ID=... HCL_APPROVERS=111 bash
```

Юнит:

```ini
[Service]
User=hcl
EnvironmentFile=/etc/hcl/secrets.env
ExecStart=/usr/local/bin/hcl server serve
Restart=on-failure
```

### Windows-клиент

```powershell
$base = "https://github.com/WendyH/hermes-crypto-lock/releases/latest/download"
$i = "$env:TEMP\hcl-install.ps1"
irm "$base/install.ps1" -OutFile $i
& $i -Join 'hcl://join/eyJ2IjoyLCJ1Ijoi...'
```

Без администратора: бинарь в `%LOCALAPPDATA%\HCL\hcl.exe`, конфиг рядом, задача
`HCL Broker` на вход пользователя, плагин Hermes в `%LOCALAPPDATA%\hermes\plugins\hcl`.
Флаги: `-Login <url> -Pin <pin>`, `-NoHermes`, `-System` (Program Files + системная задача),
`-Version 2.0.0`, `-Uninstall`.

Установщик проверяет SHA256, пишет ACL «только владелец + SYSTEM», регистрирует задачу,
запускает брокер и просит одно одобрение в Telegram.

### Linux-клиент

```bash
BASE=https://github.com/WendyH/hermes-crypto-lock/releases/latest/download
curl -fsSL "$BASE/install.sh" | bash -s -- --join 'hcl://join/...'
```

Ставит `~/.local/bin/hcl`, конфиг `~/.config/hcl/client.toml`, systemd user unit
`hcl-broker.service`, включает linger только по явному `--linger`.

## Интеграция с Hermes

Провайдеров пишет `hcl write-hermes-config` (его вызывает установщик), а не установщик
вручную. Один маршрут — один провайдер:

```yaml
providers:
  hcl-opencode:
    x-hcl-catalog: model-catalog
    name: HCL (opencode)
    base_url: https://hcl.example.com:9443/proxy/opencode/v1
    api_mode: chat_completions
    key_cmd: "\"C:\\Users\\<user>\\AppData\\Local\\HCL\\bin\\hcl.exe\" --token --route opencode --config \"C:\\Users\\<user>\\AppData\\Local\\HCL\\client.toml\""
    ssl_ca_cert: C:\Users\<user>\AppData\Local\HCL\ca.pem
    models:
      deepseek/deepseek-v4.1-flash:
        context_length: 272000
        max_output_tokens: 64000
        reasoning: true
        reasoning_levels: [none, low, medium, high, xhigh, max]
        reasoning_wire: reasoning_effort
```

Обе части `key_cmd` в кавычках и путь к бинарю абсолютный, потому что гейтвей Hermes не
наследует PATH пользователя и запускает `key_cmd` через `shell=True`. `ssl_ca_cert`
обязателен для self-signed сервера 2.0. Вручную эти два поля не правятся: их выводит
`hcl write-hermes-config` из `client.toml` и `ca.pem`.

Установщик подставляет путь к бинарю сам; `--hermes-config` позволяет указать другой файл.

Плагин на каждое сообщение пользователя вызывает `hcl activity` (fail-open, таймаут 2 с,
секретов не читает). `hcl status --json` используется для health-индикатора. После установки
плагина гейтвей Hermes перезапускается один раз.

## Совместимость

Версия CLI и сервера должна совпадать по мажору. `hcl --version` печатает
`hcl 2.0.0 (api v2)`. Клиент с другой мажорной версией получает `426 upgrade_required` на
любом `/v2`-запросе — это единственная проверка совместимости, которая остаётся.
