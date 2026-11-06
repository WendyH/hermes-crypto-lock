# Установка Hermes Crypto Lock

Пошаговая инструкция для релизов с GitHub. Эксплуатационный runbook (ротация,
отзыв, типовые ошибки) — в [`README.md`](README.md), требования и модель угроз —
в [`../goal-and-requirements.md`](../goal-and-requirements.md).

## Что в релизе

| Файл | Назначение |
| --- | --- |
| `hermes-crypto-lock-<ver>-x86_64-unknown-linux-gnu.tar.gz` | сервер и клиент для Linux x86_64 |
| `hermes-crypto-lock-<ver>-x86_64-pc-windows-msvc.zip` | клиент и сервер для Windows x86_64 |
| `install-server.sh` | установщик сервера (Linux, systemd) |
| `install-client.sh` | установщик клиента и broker-юнита (Linux) |
| `install-client.ps1` | установщик клиента и задачи планировщика (Windows) |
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

Репозиторий приватный. Установщики умеют скачивать assets через GitHub API,
если задан токен с правом `Contents: read`:

```bash
export HCL_GITHUB_TOKEN=github_pat_...   # fine-grained token, Contents: read
```

Скачать сами установщики удобнее через `gh` (или из веб-интерфейса Releases):

```bash
gh release download v1.0.0 -R WendyH/hermes-crypto-lock \
  -p install-server.sh -p install-client.sh -p install-client.ps1 -p SHA256SUMS
```

Без `gh` откройте <https://github.com/WendyH/hermes-crypto-lock/releases> под
своей учётной записью и скачайте нужные файлы. Если репозиторий станет
публичным, прямые `curl`-ссылки заработают без токена.

## Сервер

### Быстрая установка

```bash
export HCL_GITHUB_TOKEN=github_pat_...
gh release download v1.0.0 -R WendyH/hermes-crypto-lock \
  -p install-server.sh -p SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing

sudo --preserve-env=HCL_GITHUB_TOKEN bash install-server.sh --version 1.0.0
```

Скрипт идемпотентен:

- ставит `hcl-server` и `vault-client` в `/opt/hermes-crypto-lock/bin`;
- создаёт системного пользователя `hermes-crypto-lock`;
- создаёт `/etc/hermes-crypto-lock` (0750) и `/var/lib/hermes-crypto-lock/vaults` (0700);
- генерирует `/etc/hermes-crypto-lock/server.env` с мастер-ключом (0600);
- кладёт `server.yaml` из примера, **не перезаписывая** существующий;
- ставит и включает `hcl-server.service`;
- проверяет SHA-256 скачанного архива.

Полезные флаги: `--prefix`, `--config-dir`, `--state-dir`, `--user`,
`--binary-dir` (офлайн-установка из локальной сборки), `--no-service`,
`--start`, `--yes`.

Офлайн-вариант:

```bash
cargo build --release -p vault-server -p vault-client
sudo bash deploy/install-server.sh --binary-dir target/release --version 1.0.0
```

### Настройка

Отредактируйте `/etc/hermes-crypto-lock/server.yaml`:

- `public_base_url` — внешний URL, например `https://vault.example.com:8443`;
- `bind` — адрес и порт прослушивания;
- `tls.cert_path` / `tls.key_path` — сертификат и ключ;
- `telegram_shared_bot_token` — токен бота;
- `clients[]` — `client_id`, `telegram.chat_id`, `approver_ids`,
  `allowed_cidrs`, `vault_file_path`, `proxy_routes`.

TLS-файлы должны быть доступны пользователю сервиса:

```bash
sudo install -d -m 0750 /etc/hermes-crypto-lock/tls
sudo cp fullchain.pem /etc/hermes-crypto-lock/tls/cert.pem
sudo cp privkey.pem   /etc/hermes-crypto-lock/tls/key.pem
sudo chown root:hermes-crypto-lock /etc/hermes-crypto-lock/tls/*
sudo chmod 0640 /etc/hermes-crypto-lock/tls/*
```

Let's Encrypt:

```bash
sudo certbot certonly --standalone -d vault.example.com
# затем скопируйте файлы из /etc/letsencrypt/live/vault.example.com/ по шагам выше
```

Пин SPKI для клиента:

```bash
openssl x509 -in /etc/hermes-crypto-lock/tls/cert.pem -noout -pubkey \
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
прочитать, а другие пользователи хоста нет.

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
gh release download v1.0.0 -R WendyH/hermes-crypto-lock -p install-server.sh
sudo --preserve-env=HCL_GITHUB_TOKEN bash install-server.sh --version 1.0.0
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
export HCL_GITHUB_TOKEN=github_pat_...
gh release download v1.0.0 -R WendyH/hermes-crypto-lock -p install-client.sh
sudo --preserve-env=HCL_GITHUB_TOKEN bash install-client.sh --version 1.0.0
```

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
Unix-сокет создаётся с правами `0600`.

```bash
sudo bash install-client.sh --version 1.0.0 --broker --user hermes
sudo systemctl start hcl-broker
journalctl -u hcl-broker -f
```

Проверка без Hermes:

```bash
vault-client --token --route openai --config /etc/hermes-crypto-lock/vault.yaml
vault-client --secrets --config /etc/hermes-crypto-lock/vault.yaml
```

## Клиент Windows

Запустите PowerShell **от администратора**:

```powershell
$env:HCL_GITHUB_TOKEN = "github_pat_..."
gh release download v1.0.0 -R WendyH/hermes-crypto-lock -p install-client.ps1
.\install-client.ps1 -Version 1.0.0
```

Если `gh` нет — скачайте `install-client.ps1` из Releases в браузере; токен всё
равно нужен, чтобы установщик забрал zip и `SHA256SUMS`.

Скрипт:

- скачивает zip релиза и сверяет SHA-256 с `SHA256SUMS`;
- ставит `vault-client.exe` в `C:\Program Files\HermesCryptoLock`;
- создаёт `C:\ProgramData\hermes\vault.yaml` (не перезаписывая существующий);
- ограничивает ACL конфига и бинарника (чтение — Administrators, SYSTEM и
  учётная запись, запустившая установщик; если Hermes работает под отдельной
  учёткой, добавьте её в ACL через `icacls`);
- добавляет каталог в машинный `PATH`;
- с `-RegisterBroker` регистрирует задачу планировщика `HCL-LeaseBroker` на
  старт системы под текущей учёткой.

Офлайн-установка:

```powershell
.\install-client.ps1 -SourceZip .\hermes-crypto-lock-1.0.0-x86_64-pc-windows-msvc.zip
```

Для установки в пользовательский каталог без прав администратора:

```powershell
.\install-client.ps1 -Dest "$env:LOCALAPPDATA\HermesCryptoLock" `
  -ConfigDir "$env:LOCALAPPDATA\hermes" -NoPath
```

Проверка:

```powershell
& "$env:ProgramFiles\HermesCryptoLock\vault-client.exe" --config C:\ProgramData\hermes\vault.yaml
```

## Подключение Hermes Agent

Провайдер через прокси (настоящий ключ остаётся на VPS):

```yaml
providers:
  openai-via-hcl:
    base_url: "https://vault.example.com:8443/proxy/openai/v1"
    api_mode: chat_completions
    key_cmd: "vault-client --token --route openai --config /etc/hermes-crypto-lock/vault.yaml"
```

Secret-source плагин для `direct`-секретов: скопируйте
`integrations/hermes/secrets_hcl.py` в каталог плагинов Hermes как
`secrets.hcl` (см. `integrations/hermes/README.md`). Плагин читает значения
через тот же IPC один раз на старте и не пишет в `os.environ`.

## Проверка после установки

1. `curl -s https://<server>/api/v1/health` → `{"status":"ok"}`.
2. `hcl-server check` → код `0`.
3. `vault-client` (одноразово) → ровно один JSON в `stdout`, в Telegram пришёл
   запрос.
4. «Одобрить» → клиент завершился `0`; «Отклонить» → код `6`.
5. `curl -H "Authorization: Bearer <lease_token>" https://<server>/proxy/<route>/...`
   → ответ внешнего API; после «🛑 Отозвать сессию» — `401 lease_expired_or_revoked`.
6. `vault-client --token ...` при живом broker → `{"access_token":...,"expires_in":...}`.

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
