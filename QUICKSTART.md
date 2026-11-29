# Быстрый старт: клиент Hermes Crypto Lock

Установка занимает две команды: скачать установщик и запустить его. Установщик
сам спросит недостающие настройки, скачает бинарник, проверит SHA-256, напишет
`vault.yaml`, включит плагин `hcl` в Hermes и (при правах администратора)
зарегистрирует broker как службу.

## Что нужно заранее

1. Репозиторий приватный — нужен GitHub-токен с правом `Contents: read`:
   ```bash
   export HCL_GITHUB_TOKEN=github_pat_...   # или ghp_...
   ```
   Если `gh` не установлен, установщик всё равно сможет скачать релиз: он сам
   использует этот токен через GitHub API.
2. От администратора сервера: HTTPS-адрес, `client_id`, токен `hcl_v1_…` и
   SPKI SHA-256 pin сертификата. При самоподписанном CA ещё и путь к CA-файлу.
   Как их получить — [deploy/INSTALL.md](deploy/INSTALL.md), раздел «Сервер».

## Windows

Скачайте один файл и запустите его (PowerShell, при желании от администратора):

```powershell
$env:HCL_GITHUB_TOKEN = "github_pat_..."
gh release download v1.0.1 -R WendyH/hermes-crypto-lock -p install-client.ps1
powershell -ExecutionPolicy Bypass -File .\install-client.ps1
```

Без `gh` скачайте `install-client.ps1` со страницы
[Releases](https://github.com/WendyH/hermes-crypto-lock/releases) в браузере и
запустите последнюю команду.

Установщик задаст четыре вопроса (адрес, `client_id`, токен — ввод скрыт, pin),
спросит про CA и регистрацию broker. Готово: `vault.yaml` уже заполнен, плагин
`hcl` включён, сокет брокера синхронизирован с кастом Hermes.

## Linux

```bash
export HCL_GITHUB_TOKEN=github_pat_...
gh release download v1.0.1 -R WendyH/hermes-crypto-lock -p install-client.sh
sudo --preserve-env=HCL_GITHUB_TOKEN bash install-client.sh --broker --user "$USER"
```

Мастер задаст те же вопросы. Сокет брокера будет создан как
`/run/hermes-crypto-lock/broker.sock`; пользователь в `--user` должен совпадать
с тем, под которым работает Hermes Agent.

## Проверка

После установки в Telegram придёт запрос одобрения — нажмите «✅ Одобрить»,
затем проверьте токен:

```powershell
# Windows (установка от администратора)
& "$env:ProgramFiles\HermesCryptoLock\vault-client.exe" --token --route openai `
  --config "$env:ProgramData\hermes\vault.yaml"
```

```bash
# Linux
vault-client --token --route openai --config /etc/hermes-crypto-lock/vault.yaml
```

Вывод — один JSON `{"access_token":"hcl_lease_...","expires_in":...}`. Для
ручного `curl` берите **поле** `access_token`, а не всю строку (иначе `401`).
Подробнее — [deploy/INSTALL.md](deploy/INSTALL.md#проверка-после-установки).
Перезапустите Hermes, чтобы подключить secret-source плагин `hcl`.

## Без вопросов (автоматизация)

Передайте значения параметрами или через переменные окружения — мастер будет
пропущен. Токен лучше передавать через env, чтобы он не попадал в список
процессов.

```powershell
$env:HCL_SERVER_URL='https://vault.example.com:9443'
$env:HCL_CLIENT_ID='hcl-win-prod-01'
$env:HCL_AUTH_TOKEN='hcl_v1_...'
$env:HCL_PIN='...'
powershell -ExecutionPolicy Bypass -File .\install-client.ps1 -NoPrompt -RegisterBroker
```

```bash
sudo --preserve-env=HCL_GITHUB_TOKEN,HCL_SERVER_URL,HCL_CLIENT_ID,HCL_AUTH_TOKEN,HCL_PIN \
  bash install-client.sh --broker --user "$USER" --no-prompt
```

Поддерживаются `HCL_SERVER_URL`, `HCL_CLIENT_ID`, `HCL_AUTH_TOKEN`, `HCL_PIN`,
`HCL_CA_FILE`, `HCL_BROKER_SOCKET` и те же имена в виде параметров
(`--server-url`, `--client-id`, `--auth-token`, `--pin`, `--ca-file`, `--socket`
для Linux; `-ServerUrl`, `-ClientId`, `-AuthToken`, `-Pin`, `-CaFile`,
`-BrokerSocket` для Windows).

## Что дальше

- [deploy/INSTALL.md](deploy/INSTALL.md) — сервер, TLS/пиннинг, vault, обновление, удаление.
- [README.md](README.md) — архитектура и карта спеков.
- [scripts/e2e_smoke.ps1](scripts/e2e_smoke.ps1) — автоматическая проверка живого лиза и proxy (только коды и boolean'ы).
