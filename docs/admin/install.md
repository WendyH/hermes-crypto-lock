# Установка Hermes Crypto Lock

Пошаговая инструкция для релизов с GitHub. Для человека, который просто нажимает кнопки, есть [быстрый старт](../user/quickstart.md). Эксплуатационный
runbook (ротация, отзыв, типовые ошибки) — в
[`operations.md`](operations.md), устройство и модель угроз — в
[`engineering/index.md`](../engineering/index.md), требования — в
[`product.md`](../engineering/product.md).

## Что в релизе

| Файл | Назначение |
| --- | --- |
| `hermes-crypto-lock-<ver>-x86_64-unknown-linux-gnu.tar.gz` | сервер и клиент для Linux x86_64 |
| `hermes-crypto-lock-<ver>-x86_64-pc-windows-msvc.zip` | клиент для Windows x86_64 (сервер под Windows не поддерживается) |
| `install-server.sh` | установщик сервера (Linux, systemd) |
| `install-client.sh` | установщик клиента и broker-юнита (Linux) |
| `install-client.ps1` | установщик клиента и задачи планировщика (Windows) |
| `install-helpers.ps1` | общие функции Windows-установщика; нужен рядом с `install-client.ps1` |
| `SHA256SUMS` | контрольные суммы всех файлов релиза |

Сервер рассчитан на Linux VPS. Клиент собирается под Windows Server 2019+ и
Linux; бинарник Windows статический — OpenSSL и Visual C++ Redistributable не
нужны.

## Требования

- Сервер: Linux x86_64, systemd, root, открытый порт из `bind` (обычно 8443).
- Клиент Linux: тот же дистрибутив, что у Hermes Agent; `systemd` — для broker.
- Клиент Windows: Windows Server 2019 / Windows 10+, PowerShell 5.1+.
- Telegram-бот (@BotFather) и `chat_id` владельца — для одобрения запросов.
- TLS-сертификат на имя из `public_base_url` (Let's Encrypt или приватный CA).

## Доступ к релизу

Репозиторий публичный, токен не нужен. Скачайте установщик через `gh`:

```bash
gh release download v1.2.5 -R WendyH/hermes-crypto-lock \
  -p install-server.sh -p install-client.sh -p install-client.ps1 \
  -p install-helpers.ps1 -p SHA256SUMS
```

Без `gh` откройте <https://github.com/WendyH/hermes-crypto-lock/releases> и
скачайте нужные файлы в браузере. `HCL_GITHUB_TOKEN` остаётся опциональным:
он нужен только если GitHub ограничивает частоту анонимных запросов.

## Сервер

### Быстрая установка

```bash
gh release download v1.2.5 -R WendyH/hermes-crypto-lock \
  -p install-server.sh -p SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing

sudo bash install-server.sh --version 1.2.5
```

Скрипт идемпотентен:

- ставит `hcl-server` и `vault-client` в `/opt/hermes-crypto-lock/bin`;
- создаёт системного пользователя `hermes-crypto-lock`;
- создаёт `/etc/hermes-crypto-lock` (0750) и `/var/lib/hermes-crypto-lock/vaults` (0700);
- генерирует `/etc/hermes-crypto-lock/server.env` с мастер-ключом (`0640 root:<сервисный пользователь>`;
  если сервисного пользователя нет — `0600`);
- кладёт `server.yaml` из примера, **не перезаписывая** существующий;
- ставит и включает `hcl-server.service`;
- проверяет SHA-256 скачанного архива.

Полезные флаги: `--prefix`, `--config-dir`, `--state-dir`, `--user`,
`--binary-dir` (офлайн-установка из локальной сборки), `--no-service`,
`--start`, `--yes`.

Офлайн-вариант:

```bash
cargo build --release -p vault-server -p vault-client
sudo bash deploy/install-server.sh --binary-dir target/release --version 1.2.5
```

### Настройка

Отредактируйте `/etc/hermes-crypto-lock/server.yaml`:

- `public_base_url` — внешний URL, например `https://vault.example.com:8443`;
- `bind` — адрес и порт прослушивания, `metrics_bind` — метрики на localhost;
- `tls.cert_path` / `tls.key_path` — сертификат и ключ, `tls.min_protocol`;
- `telegram_shared_bot_token` — токен бота (или отдельный `bot_token` в
  `clients[].telegram` при `mode: dedicated`);
- `clients[]` — `client_id`, `telegram.mode`/`telegram.chat_id`, `approver_ids`,
  `allowed_cidrs`, `vault_file_path`, `session_ttl_seconds` (30..300),
  `lease_ttl_seconds` (300..86400), `bind_lease_to_peer_ip`, `proxy_routes`;
  `enabled: false` временно отключает клиента.

### Каталог моделей (необязательно, `version: 2`)

Список моделей можно объявить на сервере, а не собирать руками в конфиге Hermes
на каждом хосте. Формат — `deploy/server.example.v2.yaml`;
план и границы — [`model-catalog-plan.md`](../engineering/model-catalog-plan.md).

```yaml
version: 2                     # v1 продолжает работать без изменений
clients:
  - client_id: "hermes-win-prod-01"
    proxy_routes:
      openai:
        # ... прежние поля ...
        allowed_methods: ["GET", "POST"]
        models_source: catalog   # GET /proxy/openai/v1/models отвечает сервер
    model_catalog:
      default_model: "gpt-6-sol"
      models:
        - id: "gpt-6-sol"         # ровно то, что Hermes пишет в `model`
          route: openai
          context_length: 272000
          thinking:
            supported: ["none", "low", "medium", "high", "xhigh", "max"]
            default: "medium"
            wire: reasoning_effort
```

Что это даёт уже сейчас:

- `GET /api/v1/models` по лизу отдаёт каталог клиента (проверить вручную:
  `curl -H "x-hcl-lease-token: $lease" https://<server>/api/v1/models`);
- при `models_source: catalog|merge` штатный пикер моделей Hermes видит список
  из каталога: `GET https://<server>/proxy/openai/v1/models` отвечает
  `{"data":[{"id":"gpt-6-sol"}]}` и в интернет не ходит.

Проверка конфига по-прежнему одна:

```bash
hcl-server --config /etc/hermes-crypto-lock/server.yaml check
```

Дубли `id`, неизвестный `route`, `context_length: 0`, уровень thinking вне
словаря Hermes или `models_source` без `GET` в `allowed_methods` — код `2` с путём
поля.

TLS-файлы должны быть доступны пользователю сервиса:

```bash
sudo install -d -m 0750 /etc/hermes-crypto-lock/tls
sudo cp fullchain.pem /etc/hermes-crypto-lock/tls/fullchain.pem
sudo cp privkey.pem   /etc/hermes-crypto-lock/tls/privkey.pem
sudo chown root:hermes-crypto-lock /etc/hermes-crypto-lock/tls
sudo chown root:hermes-crypto-lock /etc/hermes-crypto-lock/tls/*
sudo chmod 0750 /etc/hermes-crypto-lock/tls
sudo chmod 0640 /etc/hermes-crypto-lock/tls/*
```

Let's Encrypt:

```bash
sudo certbot certonly --standalone -d vault.example.com
# затем скопируйте файлы из /etc/letsencrypt/live/vault.example.com/ по шагам выше
```

Самоподписанный **leaf** для теста (не CA! rustls отклоняет `CaUsedAsEndEntity`,
даже если SPKI-пин совпадает):

```bash
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 7 \
  -subj "/CN=vault.example.com" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=DNS:vault.example.com" \
  -keyout /etc/hermes-crypto-lock/tls/privkey.pem \
  -out /etc/hermes-crypto-lock/tls/fullchain.pem
sudo chown root:hermes-crypto-lock /etc/hermes-crypto-lock/tls/{privkey,fullchain}.pem
sudo chmod 0640 /etc/hermes-crypto-lock/tls/{privkey,fullchain}.pem
```

Если Telegram доступен только через SOCKS-прокси, обязательно задайте
`TELOXIDE_PROXY` в окружении сервиса: `Bot::new()` не читает переменные прокси,
поэтому без этого polling уходит в вечный `TimedOut`. Сборка включает
`reqwest/socks`. Дополнительно можно задать `HTTPS_PROXY`, `HTTP_PROXY` и
`ALL_PROXY`. Например, в `/etc/systemd/system/hcl-server.service.d/proxy.conf`:

```ini
[Service]
Environment="TELOXIDE_PROXY=socks5h://user:password@proxy.example:1080"
Environment="HTTPS_PROXY=socks5h://user:password@proxy.example:1080"
Environment="ALL_PROXY=socks5h://user:password@proxy.example:1080"
```

Если URL прокси содержит `%`, экранируйте его как `%%` (systemd раскрывает
спецификаторы в `Environment=`), либо используйте `EnvironmentFile=` с правами
`0600`.

Пин SPKI для клиента:

```bash
openssl x509 -in /etc/hermes-crypto-lock/tls/fullchain.pem -noout -pubkey \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary \
  | openssl base64 -A | tr '+/' '-_' | tr -d '='
```

### Профиль, токен и vault

Токен печатается один раз: сам токен — в `stdout`, `blake3$...` — в `stderr`.
Хеш вставьте в `clients[].auth_token_hash`, токен — в клиентский `vault.yaml`.

```bash
sudo runuser -u hermes-crypto-lock -- \
  /opt/hermes-crypto-lock/bin/hcl-server \
  --config /etc/hermes-crypto-lock/server.yaml \
  token new --client hermes-win-prod-01
```

Vault создаётся только из JSON на `stdin` (файл с открытым JSON не создаётся):

```bash
printf '%s' '{"direct_secrets":{"LOCAL_DB_PASS":"..."},"proxy_secrets":{"OPENAI_API_KEY":"sk-..."}}' \
  | sudo runuser -u hermes-crypto-lock -- bash -c '
      set -a; . /etc/hermes-crypto-lock/server.env; set +a
      /opt/hermes-crypto-lock/bin/hcl-server \
        --config /etc/hermes-crypto-lock/server.yaml \
        vault create --client hermes-win-prod-01 --stdin'
```

Vault-файлы создаются с правами `0600` от имени сервиса — сервер сможет их
прочитать, а другие пользователи хоста нет. Команды `vault create/update/set`
нужно запускать от имени сервисного пользователя (`runuser -u ...`), иначе
владельцем файла станет `root` и горячая перезагрузка конфига будет отклонена.

### Реальный провайдер ИИ (пример: OpenCode Go)

Секрет провайдера хранится только в vault и подставляется в заголовок прокси.
Например, для Go-тарифа OpenCode (`hy4-flash-free`, `hy3` и другие):

```yaml
proxy_routes:
  opencode:
    upstream_url: "https://opencode.ai/inference/go/openai"
    secret_key: "OPENCODE_GO_KEY"
    inject_header: "Authorization"
    inject_format: "Bearer {secret}"
    path_prefix: "/v1/"
    allowed_methods: ["GET", "POST"]
```

Ключ кладётся скрыто: `hcl-server ... vault set --client <id> --proxy OPENCODE_GO_KEY`.
Клиент обращается к `https://<server>/proxy/opencode/v1/chat/completions` и
должен передавать свой `key_cmd` (`vault-client --token --route opencode ...`).

Go-шлюз требует стабильный `x-opencode-session` и без него отвечает
`400 Request is missing x-opencode-session`. Начиная с `1.2.5` сервер подставляет
его сам, если клиент заголовок не прислал: значение детерминировано от
`client_id` и лизы, поэтому одинаково для всех запросов и ретраев одной лизы
(в журнале — `DEBUG`, если сработал fallback). OpenCode relay `1.2.5+`
присылает заголовок сам; старые relay и остальные клиенты (Hermes, прямой
`curl`) защищены серверным fallback, а присланное клиентом значение
проксируется без изменений. Поэтому и прямой `curl` без заголовка работает;
проверка каталога — `curl -H "x-hcl-lease-token: <access_token>" .../v1/models`.

Проверка и запуск:

```bash
sudo runuser -u hermes-crypto-lock -- bash -c '
  set -a; . /etc/hermes-crypto-lock/server.env; set +a
  /opt/hermes-crypto-lock/bin/hcl-server \
    --config /etc/hermes-crypto-lock/server.yaml check'
sudo systemctl restart hcl-server
sudo systemctl status hcl-server
curl -s https://vault.example.com:8443/api/v1/health
```

`check` расшифровывает все vault и проверяет наличие `proxy_routes.*.secret_key`;
код `0` — успех, `2` — ошибка конфигурации.

### Обновление

```bash
gh release download v1.2.5 -R WendyH/hermes-crypto-lock -p install-server.sh
sudo bash install-server.sh --version 1.2.5
sudo systemctl restart hcl-server
```

Конфиг, мастер-ключ и vault не перезаписываются. Перед обновлением сделайте
резервную копию `/etc/hermes-crypto-lock` и `/var/lib/hermes-crypto-lock`.

### Удаление

```bash
sudo systemctl disable --now hcl-server
sudo rm -f /etc/systemd/system/hcl-server.service
sudo systemctl daemon-reload
sudo rm -rf /opt/hermes-crypto-lock /etc/hermes-crypto-lock /var/lib/hermes-crypto-lock
sudo userdel hermes-crypto-lock 2>/dev/null || true
```

`/var/lib/hermes-crypto-lock` содержит зашифрованные vault; без мастер-ключа
из `server.env` они бесполезны, но удаляйте каталог осознанно.

## Клиент Linux

```bash
gh release download v1.2.5 -R WendyH/hermes-crypto-lock -p install-client.sh
sudo bash install-client.sh --broker --user "$USER"
```

При первом запуске установщик сам спросит `server_url`, `client_id`, токен
(ввод скрыт) и pin и заполнит `vault.yaml`. Для необслуживаемой установки
передайте `--server-url`, `--client-id`, `--auth-token`, `--pin` (лучше через
`HCL_AUTH_TOKEN`) и `--no-prompt`. Сокет брокера по умолчанию —
`/run/hermes-crypto-lock/broker.sock`.

С `--broker` установщик делает всё, что на Windows делает одна команда: ставит
`vault-client`, пишет `vault.yaml`, поднимает `hcl-broker.service`, копирует
плагин в `$HERMES_HOME/plugins/hcl`, включает `plugins.hcl` и `secrets.hcl`,
ждёт одобрения в Telegram и записывает провайдеров через
`--write-hermes-config`. Каталог Hermes берётся из `$HERMES_HOME` (иначе
`/home/<user>/.hermes`); флаги `--skip-hermes`, `--skip-hermes-config`,
`--hermes-home` отключают или перенаправляют эту часть.

Скрипт ставит `vault-client` в `/usr/local/bin` и создаёт
`/etc/hermes-crypto-lock/vault.yaml` (0600) из примера. Заполните:

- `server_url` — `https://vault.example.com:8443`;
- `client_id` и `auth_token` — из шага «Профиль и токен»;
- `tls.pin_sha256` — пин сервера; для приватного CA ещё `ca_file` и
  `verify_platform_roots: false`;
- `broker.socket` — `/run/hermes-crypto-lock/broker.sock`.

При установке от root файл получает права `0640 root:<пользователь>` (по
умолчанию `$SUDO_USER`), чтобы broker и Hermes Agent могли его читать, а
остальные пользователи — нет.

Проверка одноразовой выдачи (в Telegram придёт запрос):

```bash
vault-client --config /etc/hermes-crypto-lock/vault.yaml
```

### Broker как служба

Broker должен работать под **той же учётной записью**, что и Hermes Agent:
Unix-сокет создаётся с правами `0600`. Юнит ставится тем же `--broker` (см.
выше) и запускается установщиком; перезапуск вручную:

```bash
sudo systemctl restart hcl-broker
journalctl -u hcl-broker -f
```

Проверка без Hermes:

```bash
vault-client --token --route openai --config /etc/hermes-crypto-lock/vault.yaml
vault-client --secrets --config /etc/hermes-crypto-lock/vault.yaml
```

## Клиент Windows

Одна команда в обычном PowerShell — **права администратора не нужны**, файлы
заранее качать не нужно:

```powershell
powershell -ExecutionPolicy Bypass -Command "iwr -UseBasicParsing https://raw.githubusercontent.com/WendyH/hermes-crypto-lock/main/deploy/install-client.ps1 -OutFile $env:TEMP\hcl-install.ps1; & $env:TEMP\hcl-install.ps1"
```

Установка по умолчанию пользовательская: программа в
`%LOCALAPPDATA%\HermesCryptoLock`, `vault.yaml` — в `%LOCALAPPDATA%\hermes`,
автозапуск брокера — запись `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
(старт при входе пользователя). Машинная установка для всех пользователей
остаётся доступной: запустите из PowerShell от администратора и добавьте
`-Dest "$env:ProgramFiles\HermesCryptoLock" -ConfigDir "C:\ProgramData\hermes" -RegisterBroker`
(тогда брокер ставится задачей планировщика `HCL-LeaseBroker`).

Мастер спросит адрес сервера, `client_id` и токен (ввод скрыт), затем сам
скачает корневой CA и SPKI-pin, опубликованные рядом с релизом (ассеты
`*-root-ca.pem` и `*-root-ca.pem.pin`), покажет SHA-256 и subject
сертификата для сверки и заполнит `vault.yaml`. В конце установщик
зарегистрирует и запустит задачу `HCL-LeaseBroker`, дождётся нажатия
**Одобрить** в чате Telegram-бота и пропишет провайдеров моделей в
`config.yaml` Hermes (отключается `-SkipFirstRun`).

Если CA/pin не опубликованы с релизом, передайте `-CaFile` и `-Pin` явно.
Можно скачать `install-client.ps1` из Releases и запустить файл: скачанные
из браузера `.ps1` несут маркер Zone.Identifier, и при политике
`AllSigned`/`Restricted` запуск падает с `UnauthorizedAccess` — снимается в
текущем окне: `Unblock-File .\install-client.ps1` +
`Set-ExecutionPolicy -Scope Process Bypass` (установщик с 1.2.2 самодостаточен,
`install-helpers.ps1` больше не обязателен).

Для необслуживаемой установки передайте `-ServerUrl`, `-ClientId`,
`-AuthToken` (лучше через `$env:HCL_AUTH_TOKEN`), `-Pin`, `-CaFile` и
`-NoPrompt`. Краткий путь — [quickstart](../user/quickstart.md).

Скрипт:

- скачивает zip релиза и сверяет SHA-256 с `SHA256SUMS`;
- ставит `vault-client.exe` в `%LOCALAPPDATA%\HermesCryptoLock` (машинная
  установка — с `-Dest`);
- создаёт `%LOCALAPPDATA%\hermes\vault.yaml` (не перезаписывая существующий);
- ограничивает ACL: для пользовательской установки — только текущая учётная
  запись; для машинной — Administrators, SYSTEM и учётная запись, запустившая
  установщик (если Hermes работает под отдельной, добавьте её через `icacls`);
- добавляет каталог в `PATH` пользователя (машинный — только для
  `-Dest "$env:ProgramFiles\..."`);
- копирует `integrations/hermes/hcl` в `<HERMES_HOME>/plugins/hcl` и включает
  `secrets.hcl` в `<HERMES_HOME>/config.yaml` (backup создаётся рядом); отключить
  можно `-SkipHermesPlugin` / `-SkipHermesConfig`, а `<HERMES_HOME>` задать через
  `-HermesHome`;
- с `-RegisterBroker` регистрирует автозапуск брокера: задачу планировщика
  `HCL-LeaseBroker` (машинная установка, от администратора, `S4U`, без
  сохранения пароля) или запись `HKCU\...\Run` (пользовательская установка,
  старт при входе);
- если релиз публикует ассеты `*-root-ca.pem` (и опционально
  `*-root-ca.pem.pin`), скачивает корневой CA и SPKI-pin, показывает SHA-256 и
  subject для сверки и подтверждает вопросами;
- после установки (если не `-SkipFirstRun`) запускает брокер, ждёт лизу через
  `--catalog` (5 секунд между попытками, до 5 минут) и при успехе выполняет
  `--write-hermes-config`.

Для необслуживаемой установки можно сразу передать `-ServerUrl`, `-ClientId`,
`-AuthToken`, `-Pin` и `-BrokerSocket` — сгенерированный `vault.yaml` будет
записан без BOM (serde_yaml не принимает BOM).

Офлайн-установка:

```powershell
.\install-client.ps1 -SourceZip .\hermes-crypto-lock-1.2.5-x86_64-pc-windows-msvc.zip
```

Для установки в пользовательский каталог без прав администратора (это теперь
режим по умолчанию, флаги нужны только чтобы указать другой путь):

```powershell
.\install-client.ps1 -Dest "$env:LOCALAPPDATA\HermesCryptoLock" `
  -ConfigDir "$env:LOCALAPPDATA\hermes" -NoPath
```

Проверка (путь зависит от режима установки):

```powershell
& "$env:LOCALAPPDATA\HermesCryptoLock\vault-client.exe" --config "$env:LOCALAPPDATA\hermes\vault.yaml"
# машинная установка:
& "$env:ProgramFiles\HermesCryptoLock\vault-client.exe" --config C:\ProgramData\hermes\vault.yaml
```

Для пользовательской установки (`-Dest`/`-ConfigDir` в `%LOCALAPPDATA%`)
подставьте эти пути вместо `Program Files` и `ProgramData`.

## Удаление клиента (деинсталлятор)

Windows — одна команда в PowerShell **от администратора**:

```powershell
powershell -ExecutionPolicy Bypass -Command "iwr -UseBasicParsing https://raw.githubusercontent.com/WendyH/hermes-crypto-lock/main/deploy/uninstall-client.ps1 -OutFile $env:TEMP\hcl-uninstall.ps1; & $env:TEMP\hcl-uninstall.ps1"
```

Снимается всё, что поставил установщик: задача `HCL-LeaseBroker` (и процессы
`vault-client.exe` из каталога установки), `C:\Program Files\HermesCryptoLock`
с записью в машинном `PATH`, `C:\ProgramData\hermes\vault.yaml` и CA из
`tls\`, а со стороны Hermes — каталог `plugins\hcl`, запись `hcl` в
`plugins.enabled`, блок `secrets.hcl` и все провайдеры, созданные генератором
(узнаются по маркеру `x-hcl-catalog`). Чужие провайдеры, `model` и `agent`
не трогаются; висящая ссылка `model.provider` на удалённый провайдер
снимается; `config.yaml` перед правкой копируется рядом
(`config.yaml.bak-hcl-<timestamp>`). Флаги: `-KeepData` (оставить
`vault.yaml` и CA — например для переустановки), `-SkipHermes`, `-NoPrompt`,
`-NoBackup`, `-Dest`/`-ConfigDir`/`-HermesHome` для нестандартных путей.

Linux:

```bash
sudo bash install-client.sh --uninstall          # остановить hcl-broker.service, снять бинарь
sudo bash install-client.sh --uninstall --purge  # то же + удалить /etc/hermes-crypto-lock
```

`vault.yaml` и CA по умолчанию остаются (`--purge` удаляет каталог целиком).
Сторону Hermes на Linux правьте руками: каталог `plugins/hcl`, `secrets.hcl`,
запись `hcl` в `plugins.enabled` и блоки провайдеров с маркером
`x-hcl-catalog: model-catalog`.

Срок лиза на сервере деинсталляция не отменяет: чтобы закрыть доступ совсем,
выключите профиль в `server.yaml` (`enabled: false`) и перезапустите
`hcl-server` — отзыв токена как отдельной команды CLI пока нет.

## Подключение Hermes Agent

Провайдер через прокси (настоящий ключ остаётся на VPS):

```yaml
providers:
  openai-via-hcl:
    base_url: "https://vault.example.com:8443/proxy/openai/v1"
    api_mode: chat_completions
    key_cmd: "vault-client --token --route openai --config /etc/hermes-crypto-lock/vault.yaml"
```

Если на сервере объявлен каталог моделей (см. выше), этот блок писать руками не
нужно — его создаёт генератор по данным сервера:

```bash
# посмотреть, что будет записано, ничего не меняя
vault-client --write-hermes-config --dry-run
# записать (по умолчанию $HERMES_HOME/config.yaml, иначе ~/.hermes/config.yaml)
vault-client --write-hermes-config
# другой файл
vault-client --write-hermes-config --hermes-config /home/hermes/.hermes/config.yaml
```

Генератор работает через живой лиз брокера, поэтому нового одобрения в Telegram не
просит. Он владеет только блоком `providers.<label>[-<route>]`, который сам создаёт
(метка `x-hcl-catalog: model-catalog` — Hermes её игнорирует): остальные ключи,
чужие провайдеры и уже выбранная модель не меняются, повторный запуск не трогает
файл, а исчезнувшие с сервера модели вычищаются. Ключи в Hermes при этом обычные:

- выбор модели — `hermes model` или `/model` (провайдер `HCL-<route>`);
- уровень размышления — `agent.reasoning_effort` (команда `/reasoning`), а при
  `--pin-thinking` ещё и `agent.reasoning_overrides` из значений по умолчанию
  каталога. Без этого флага генератор overrides не пишет: они перекрывают
  `/reasoning`, и человек теряет переключение.

Секретов в конфиге нет: `key_cmd` (`vault-client --token --route <route> --config
<vault.yaml>`) печатает только короткоживущий лиз, настоящий ключ остаётся в vault
на сервере.

Secret-source плагин для `direct`-секретов: скопируйте **каталог**
`integrations/hermes/hcl` в `<HERMES_HOME>/plugins/hcl` (в нём `plugin.yaml`,
`__init__.py`, `broker.py`). Файл `integrations/hermes/secrets_hcl.py` —
диагностический CLI, а не плагин: переименовывать его в `secrets.hcl` нельзя.
Плагин читает значения через тот же IPC один раз на старте и не пишет в
`os.environ`.

## Проверка после установки

Сначала смотрите, что видно человеку: в Telegram придёт сообщение «Вас просят пустить программу к ключам» с именем компьютера, адресом и кнопками «Одобрить» / «Не пускать». Нажмите «Одобрить» — и рядом простым текстом появится «Готово…». Только после этого проверяйте технические детали:

1. `curl -s https://<server>/api/v1/health` → `{"status":"ok"}` (сервер отвечает).
2. `sudo runuser -u hermes-crypto-lock -- bash -c 'set -a; . /etc/hermes-crypto-lock/server.env; set +a; /opt/hermes-crypto-lock/bin/hcl-server --config /etc/hermes-crypto-lock/server.yaml check'` → код `0` (настройки в порядке).
3. `vault-client` (одноразово) → ровно один JSON в `stdout`, в Telegram пришёл запрос. Это нормально: эту строку читает Hermes, человеку рядом выводится обычное «Готово».
4. «Одобрить» → клиент завершился `0`; «Не пускать» → код `6`.
5. `curl -H "Authorization: Bearer <lease_token>" https://<server>/proxy/<route>/...` → ответ сервиса в интернете; после нажатия «🛑 Закрыть доступ» — `401 lease_expired_or_revoked`.
6. `vault-client --token --route openai --config vault.yaml` при живом помощнике → `{"access_token":...,"expires_in":...}` (весь JSON, как требует `key_cmd`). Для ручного `curl` извлеките **поле** `access_token`, а не всю строку:
   ```bash
   lease=$(vault-client --token --route openai --config /etc/hermes-crypto-lock/vault.yaml \
     | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
   curl -H "x-hcl-lease-token: $lease" https://<server>/api/v1/lease/status
   ```
   Подстановка всей строки вместо поля даёт `401 lease_expired_or_revoked`.
   Настоящий `access_token` имеет префикс `hcl_lease_` и длину 53.

## Типовые проблемы

| Симптом | Причина | Решение |
| --- | --- | --- |
| `401 invalid_credentials` | неверный `auth_token` или хеш | перевыпустить токен, обновить `auth_token_hash` и `vault.yaml` |
| `403 client_disabled` | профиль выключен или IP вне `allowed_cidrs` | проверить `enabled` и сеть |
| `409 session_already_pending` | уже есть ожидающая сессия | дождаться TTL или `DELETE` |
| `422 invalid_public_key` | низкопорядковый ключ | обновить клиент, разбираться как с атакой |
| пин-фейл `CaUsedAsEndEntity` / `invalid peer certificate` | сертификат не той роли или старый пин | выпустить leaf от CA, пересчитать пин |
| `--token` → код `4` | broker не запущен или сокет не совпадает | запустить `--broker`, проверить `broker.socket` |
| `--token` → код `5` | лиз отозван или истёк | новый запрос одобрения (`renew`) |
| сервер стартует, но approval не приходит | неверный токен бота / бот не начат | `journalctl -u hcl-server`, начать диалог с ботом |
| `vault_busy` | параллельная запись vault | повторить после завершения CLI |

## Релизы

Релиз собирается workflow `.github/workflows/release.yml` по тегу `v*`:
Linux-архив, Windows-zip, установщики и `SHA256SUMS` публикуются как assets.
Проверить целостность:

```bash
sha256sum -c SHA256SUMS
```
