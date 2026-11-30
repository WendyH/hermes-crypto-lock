# Перевод Windows-хоста на «только hermes-crypto-lock»

Пошаговая инструкция: **убрать все настройки моделей/API-ключей из Hermes Agent и оставить единственный путь к моделям — через HCL-прокси**. Разделы 2–4 выполняются **на этом ПК**, раздел 1 — на VPS.

> Всё, что ниже, — инструкция, а не автоматическое изменение: скрипты из неё нужно запускать осознанно. Перед любым удалением делается backup.

---

## 0. Что уже найдено на этом компьютере

| Объект | Фактическое состояние |
| --- | --- |
| `HERMES_HOME` | `C:\Users\WendyH\AppData\Local\hermes` (в env записано строчными буквами — это тот же каталог) |
| `hermes.exe` | `C:\Users\WendyH\AppData\Local\hermes\bin\hermes.exe`, рабочий исходник — `hermes-agent\` внутри `HERMES_HOME` |
| `config.yaml` | `model.provider: commandcode`, `model.default: deepseek/deepseek-v4.1-flash`; `model.aliases.groq` с `base_url: https://api.groq.com/openai/v1` + `key_env`; `fallback_providers: opencode-go, openrouter`; `auxiliary.compression.fallback_chain` с теми же провайдерами; `plugins.enabled: [homeassistant, hcl]`; `secrets.hcl` включён |
| `.env` | Активные ключи: `OPENROUTER_API_KEY`, `OPENCODE_GO_API_KEY`, `OPENCODE_GO_BASE_URL`, `FIREWORKS_API_KEY`, `GROQ_API_KEY`, `OLLAMA_API_KEY`, `GITHUB_TOKEN`; сетевой обход геоблокировок: `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`; плюс `TELEGRAM_*` (это платформа, не модели) |
| Резервные копии | `.env.bak.1793955794`, `.env.bak.hardening-*`, `.env.bak.opencode-update`, 6 × `config.yaml.bak-hcl-*` — **все содержат старые значения ключей** |
| `auth.json` | `credential_pool`: `opencode-go`, `ollama-cloud`, `fireworks`, `fireworks-ai`, `fw`, `openrouter`; `providers: []`, `active_provider: null` |
| HCL-клиент | `C:\Users\WendyH\AppData\Local\HermesCryptoLock\vault-client.exe` (уже стоит, пользовательская установка без прав админа) |
| HCL-конфиг (до миграции) | `C:\Users\WendyH\AppData\Local\hermes\vault.yaml`: `server_url: https://147.45.216.66:9443`, `client_id: hcl-e2e-win01`, pin + `hcl-e2e-ca.pem`, `broker.socket: \\.\pipe\hcl-hcl-e2e-win01` |
| HCL-плагин | `C:\Users\WendyH\AppData\Local\hermes\plugins\hcl\` уже установлен |
| Env User/Machine | API-ключей в системных переменных **нет** (только `HERMES_HOME`, `HERMES_GIT_BASH_PATH`) — чистить не нужно |
| Прочие credential-файлы | `~/.commandcode`, `~/.opencode`, `~/.qwen`, `~/.gemini`, Windows Credential Manager — пусто |

**Вывод:** готовая HCL-инфраструктура на хосте уже есть, но Hermes всё ещё настроен на `commandcode` + fallback-провайдеры с локальными ключами. Нужно (а) решить, использовать ли существующий e2e-профиль, (б) вычистить старые ключи, (в) переключить `model.provider` на HCL-провайдер.

---

## 1. Сервер (VPS) — что должно быть готово

Если сервер уже развёрнут и профиль `hcl-e2e-win01` рабочий, можно перейти к разделу 2. Для нового/боевого профиля:

### 1.1 Установка сервера (если ещё нет)

```bash
export HCL_GITHUB_TOKEN=github_pat_...
gh release download v1.0.1 -R WendyH/hermes-crypto-lock -p install-server.sh
sudo --preserve-env=HCL_GITHUB_TOKEN bash install-server.sh --version 1.0.1
```

Установщик создаст `/opt/hermes-crypto-lock/bin/hcl-server`, `/etc/hermes-crypto-lock/server.env` с мастер-ключом и `systemd`-службу `hcl-server`. Подробности — `deploy/INSTALL.md`, раздел «Сервер».

### 1.2 Профиль и маршрут модели в `server.yaml`

```yaml
clients:
  - client_id: hcl-win-prod-01                # новый client_id для этого ПК
    auth_token_hash: "blake3$..."              # вставить из `token new`
    vault_file_path: /var/lib/hermes-crypto-lock/vaults/hcl-win-prod-01.vault
    telegram:
      mode: shared
      chat_id: -1001234567890
    approver_ids: [111111111]
    allowed_cidrs: ["203.0.113.7/32"]         # ВНЕШНИЙ IP этого ПК!
    session_ttl_seconds: 120
    lease_ttl_seconds: 28800
    bind_lease_to_peer_ip: true
    proxy_routes:
      opencode:                               # имя маршрута = --route в key_cmd
        upstream_url: "https://opencode.ai/inference/go/openai"
        secret_key: "OPENCODE_GO_KEY"          # ключ из vault-файла
        inject_header: "Authorization"
        inject_format: "Bearer {secret}"
        path_prefix: "/v1/"
        allowed_methods: ["GET", "POST"]
    enabled: true
```

`upstream_url`, `inject_header` и `inject_format` зависят от провайдера; например для OpenAI — `https://api.openai.com` + `Authorization: Bearer {secret}`, для Anthropic — `https://api.anthropic.com` + `x-api-key: {secret}`. Маршрутов может быть несколько — у каждого свой `secret_key`, то есть свой API-ключ в vault.

> Важно: `allowed_cidrs` и `bind_lease_to_peer_ip` должны соответствовать реальному исходящему IP хоста. Если на ПК включён `HTTPS_PROXY`, сервер увидит IP прокси, а не хоста — поэтому proxies из `.env` нужно убрать (раздел 2.2).

### 1.3 Pin, токен, vault

```bash
# SPKI SHA-256 pin (base64url) — отдать администратору клиента
openssl x509 -in /etc/hermes-crypto-lock/tls/cert.pem -noout -pubkey \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary \
  | openssl base64 -A | tr '+/' '-_' | tr -d '='

# токен: открытый печатается ОДИН РАЗ, хеш blake3$... — в stderr → в server.yaml
sudo runuser -u hermes-crypto-lock -- \
  /opt/hermes-crypto-lock/bin/hcl-server \
  --config /etc/hermes-crypto-lock/server.yaml \
  token new --client hcl-win-prod-01

# секрет кладётся в vault только через stdin (открытого файла на диске нет)
printf '%s' '{"direct_secrets":{},"proxy_secrets":{"OPENCODE_GO_KEY":"<настоящий ключ>"}}' \
  | sudo runuser -u hermes-crypto-lock -- bash -c '
      set -a; . /etc/hermes-crypto-lock/server.env; set +a
      /opt/hermes-crypto-lock/bin/hcl-server \
        --config /etc/hermes-crypto-lock/server.yaml \
        vault create --client hcl-win-prod-01 --stdin'

# проверка и запуск
sudo runuser -u hermes-crypto-lock -- bash -c '
  set -a; . /etc/hermes-crypto-lock/server.env; set +a
  /opt/hermes-crypto-lock/bin/hcl-server \
    --config /etc/hermes-crypto-lock/server.yaml check'
sudo systemctl restart hcl-server
curl -s https://vault.example.com:9443/api/v1/health
```

От администратора сервера нужны четыре значения: **`server_url`, `client_id`, `auth_token` (`hcl_v1_…`), pin** (плюс путь к CA-файлу, если CA частный).

---

## 2. Очистка старых настроек моделей на этом ПК

### 2.1 Остановить Hermes и сделать backup

```powershell
Get-Process -Name hermes,hermes-desktop -ErrorAction SilentlyContinue | Stop-Process -Force

$bk = Join-Path $env:USERPROFILE ("hcl-migration-backup\" + (Get-Date -Format yyyyMMdd-HHmmss))
New-Item -ItemType Directory -Path $bk -Force | Out-Null
$h = "$env:LOCALAPPDATA\hermes"
Copy-Item -LiteralPath "$h\config.yaml","$h\.env","$h\auth.json","$h\vault.yaml" -Destination $bk -Force
```

> Backup содержит открытые API-ключи. После успешной проверки удалите его (`Remove-Item -Recurse $bk`) или положите в защищённое хранилище.

### 2.2 Вычистить `.env`

Удалить строки с ключами провайдеров и сетевыми обходами. `GITHUB_TOKEN` и `HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY` — опционально: удалите их из `$DROP`, если они нужны для не-модельных задач (например, GitHub или Telegram через прокси). `TELEGRAM_*` **не трогать**, если используется Hermes-платформа Telegram.

```powershell
@'
from pathlib import Path
import re
h = Path(r"C:\Users\WendyH\AppData\Local\hermes")
DROP = {
    "OPENROUTER_API_KEY", "OPENCODE_GO_API_KEY", "OPENCODE_GO_BASE_URL",
    "FIREWORKS_API_KEY", "GROQ_API_KEY", "OLLAMA_API_KEY", "GITHUB_TOKEN",
    "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY",
}
p = h / ".env"
lines = p.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
out = [ln for ln in lines
       if not (m := re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=", ln)) or m.group(1) not in DROP]
p.write_text("".join(out), encoding="utf-8")
# старые копии тоже содержат ключи
for pattern in (".env.bak*", "config.yaml.bak*"):
    for f in h.glob(pattern):
        f.unlink()
print("cleaned", p)
'@ | python -
```

### 2.3 Очистить credential pool Hermes

Перезаписать `%LOCALAPPDATA%\hermes\auth.json`:

```json
{"version": 1, "providers": [], "active_provider": null, "credential_pool": {}}
```

### 2.4 Убрать упоминания старых провайдеров в `config.yaml`

**Вариант А — вручную (рекомендуется, сохраняет комментарии):**

- `model.provider` → `hcl-opencode` (имя нового провайдера из раздела 3.2);
- `model.default` → ID модели маршрута, например `hy4-flash-free`;
- удалить весь блок `model.aliases.groq`;
- удалить `fallback_providers: [...]`;
- в `auxiliary.compression`: `provider: hcl-opencode`, `model: hy4-flash-free`, удалить `fallback_chain`;
- оставить `plugins.enabled: [homeassistant, hcl]` и `secrets.hcl: {enabled: true, socket: ...}`.

**Вариант Б — автоматически (PyYAML перезапишет файл, комментарии потеряются):**

```powershell
@'
import yaml
from pathlib import Path
p = Path(r"C:\Users\WendyH\AppData\Local\hermes\config.yaml")
cfg = yaml.safe_load(p.read_text(encoding="utf-8"))
name, route, model = "hcl-opencode", "opencode", "hy4-flash-free"
base = "https://147.45.216.66:9443"
key_cmd = (r"C:\Users\WendyH\AppData\Local\HermesCryptoLock\vault-client.exe "
           r"--token --route " + route + r" --config "
           r"C:\Users\WendyH\AppData\Local\hermes\vault.yaml")
cfg.setdefault("providers", {})[name] = {
    "name": name,
    "base_url": f"{base}/proxy/{route}/v1",
    "api_mode": "chat_completions",
    "key_cmd": key_cmd,
}
cfg.setdefault("model", {})["provider"] = name
cfg["model"]["default"] = model
cfg["model"].pop("aliases", None)
cfg.pop("fallback_providers", None)
comp = cfg.setdefault("auxiliary", {}).setdefault("compression", {})
comp["provider"], comp["model"] = name, model
comp.pop("fallback_chain", None)
cfg.setdefault("plugins", {}).setdefault("enabled", [])
if "hcl" not in cfg["plugins"]["enabled"]:
    cfg["plugins"]["enabled"].append("hcl")
cfg.setdefault("secrets", {}).setdefault("hcl", {})["enabled"] = True
p.write_text(yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False), encoding="utf-8")
print("rewrote", p)
'@ | python -
```

---

## 3. Клиент HCL на этом ПК

### 3.1 Если используется уже установленный клиент

Проверьте, что он рабочий и указывает на нужный сервер:

```powershell
$client = "$env:LOCALAPPDATA\HermesCryptoLock\vault-client.exe"
$cfg    = "$env:LOCALAPPDATA\hermes\vault.yaml"
& $client --config $cfg --secrets              # одноразовая выдача direct-секретов (если есть)
Get-Content -LiteralPath $cfg | Select-String 'server_url|client_id|socket'
# health брокера — только через IPC, см. 3.3
```

Если сервер/профиль менялись — перенесите старый `vault.yaml` в backup (раздел 2.1 уже сделал это) и переустановите клиент, как в 3.2.

### 3.2 Свежая установка / переустановка

Из **PowerShell от администратора**, с токеном GitHub (репозиторий приватный):

```powershell
$env:HCL_GITHUB_TOKEN = 'github_pat_...'
gh release download v1.0.1 -R WendyH/hermes-crypto-lock -p install-client.ps1

$h     = "$env:LOCALAPPDATA\hermes"
$env:HCL_AUTH_TOKEN = '<hcl_v1_... из token new>'
powershell -ExecutionPolicy Bypass -File .\install-client.ps1 -Version 1.0.1 `
  -Dest "$env:LOCALAPPDATA\HermesCryptoLock" `
  -ConfigDir $h -HermesHome $h `
  -ServerUrl 'https://147.45.216.66:9443' `
  -ClientId 'hcl-win-prod-01' `
  -Pin '<43 символа base64url>' `
  -CaFile 'C:\Users\WendyH\AppData\Local\hermes\hcl-e2e-ca.pem' `
  -NoPrompt -RegisterBroker -Force
```

Установщик: проверит SHA-256, обновит `vault-client.exe`, **не перезапишет существующий `vault.yaml`**, выставит ACL, добавит плагин `hcl` в `<HERMES_HOME>/plugins/hcl`, включит `secrets.hcl` в `config.yaml` (создав `.bak-hcl-*`) и зарегистрирует задачу `HCL-LeaseBroker`. Если CA публичный — `-CaFile` не нужен.

Сокет брокера выводится из `vault.yaml` (`broker.socket`); при новом `client_id` по умолчанию — `\\.\pipe\hcl-<client_id>`. Если плагин и брокер используют разные имена, задайте `HCL_BROKER_SOCKET` или `secrets.hcl.socket` вручную.

> Плагин и брокер должны работать под одной учётной записью: named pipe доступен создателю, `SYSTEM` и `Administrators`.

### 3.3 Проверка брокера и лизы

```powershell
# Запуск брокера вручную (если задача ещё не стартовала)
Start-Process -FilePath "$env:LOCALAPPDATA\HermesCryptoLock\vault-client.exe" `
  -ArgumentList @('--broker','--config',"$env:LOCALAPPDATA\hermes\vault.yaml") -WindowStyle Hidden

# health брокера через IPC (без значений секретов)
python 'E:\Projects\hermes-crypto-lock\integrations\hermes\secrets_hcl.py' `
  --socket '\\.\pipe\hcl-hcl-win-prod-01' --health

# key_cmd: ровно один JSON {access_token, expires_in}
& "$env:LOCALAPPDATA\HermesCryptoLock\vault-client.exe" --token --route opencode `
  --config "$env:LOCALAPPDATA\hermes\vault.yaml"
```

В Telegram после старта брокера придёт запрос — нажмите «✅ Одобрить». Ожидаемый вывод `key_cmd`: `{"access_token":"hcl_lease_…","expires_in":…}` (у токена префикс `hcl_lease_` и длина 53). Настоящего `sk-…` в выводе быть не должно.

---

## 4. Финальная конфигурация Hermes и проверка

### 4.1 Итоговый фрагмент `%LOCALAPPDATA%\hermes\config.yaml`

```yaml
model:
  provider: hcl-opencode
  default: hy4-flash-free

providers:
  hcl-opencode:
    name: hcl-opencode
    base_url: "https://147.45.216.66:9443/proxy/opencode/v1"
    api_mode: chat_completions
    key_cmd: 'C:\Users\WendyH\AppData\Local\HermesCryptoLock\vault-client.exe --token --route opencode --config C:\Users\WendyH\AppData\Local\hermes\vault.yaml'
    ssl_ca_cert: 'C:\Users\WendyH\AppData\Local\hermes\hcl-e2e-ca.pem'
    ssl_verify: true
    session_affinity_header: x-opencode-session

plugins:
  enabled: [homeassistant, hcl]
secrets:
  hcl:
    enabled: true
    socket: '\\.\pipe\hcl-hcl-win-prod-01'
```

> Боевой профиль создан: `client_id: hcl-win-prod-01`, маршрут `opencode`, модель `hy4-flash-free`, сокет `\\.\pipe\hcl-hcl-win-prod-01`. Два поля выше обязательны: `ssl_ca_cert` — Hermes должен доверять сертификату VPS (иначе `APIConnectionError`), `session_affinity_header: x-opencode-session` — шлюз OpenCode Go отклоняет запросы без этого заголовка (`HTTP 400`). Поскольку `base_url` указывает на HCL, а не на `opencode.ai`, Hermes не подставляет заголовок автоматически.

Если нужно несколько модельных провайдеров — добавьте ещё маршруты в `proxy_routes` на сервере и ещё записи в `providers:` с уникальными `base_url`/`--route`. Все они будут получать токены из одного брокера, но сервер подставит разные API-ключи.

### 4.2 Перезапуск и проверка

```powershell
Get-Process -Name hermes,hermes-desktop -ErrorAction SilentlyContinue | Stop-Process -Force
& "$env:LOCALAPPDATA\hermes\bin\hermes.exe" doctor
```

Контрольные точки:

1. `Get-Content $env:LOCALAPPDATA\hermes\.env | Select-String 'API_KEY|TOKEN'` — только `TELEGRAM_BOT_TOKEN` (если нужен), никаких LLM-ключей.
2. `Get-Content $env:LOCALAPPDATA\hermes\auth.json` — пустой `credential_pool`.
3. `config.yaml` — нет `fallback_providers`, `model.aliases.*` с чужими `base_url`, `commandcode`/`openrouter`/`opencode-go` в качестве активного провайдера.
4. `key_cmd` из 3.3 возвращает JSON с `hcl_lease_` за миллисекунды без сети и без человека.
5. Тестовый запрос к модели идёт на `/proxy/opencode/v1/chat/completions`; сервер подставляет ключ; в логах агента нет `sk-…`.
6. Нажмите «🛑 Закрыть доступ» в Telegram → в течение `lease_check_seconds` (10 с) `vault-client --token` вернёт код `5`, а старый лиз даст `401 lease_expired_or_revoked`.

### 4.3 Новая сессия после отзыва (автоматически)

`key_cmd` по-прежнему только читает лиз из RAM брокера и никогда не делает handshake
сам. Но **брокер сам инициирует новую сессию**: отзыв кнопкой в Telegram, `401` от
прокси, а также любой `--token`/`--secrets` с истёкшим или отозванным лизом будит
цикл продления, и в Telegram приходит **свежее сообщение** с кнопками
«Одобрить/Не пускать». Никаких действий на сервере и ручного `renew` не требуется.

Пока человек не нажал «Одобрить», `--token` продолжает возвращать код `5`, а агент
видит `lease expired or revoked` — молчаливого продления по старому решению нет.
Повторы авто-запросов ограничены одним разом в минуту; явный «Отклонить» останавливает
авто-запросы до следующего одобрения. Для истечения лиза по времени `auto_renew: true`
заставляет брокера инициировать тот же запрос за `renew_before_seconds` до конца срока.

При желании новую сессию можно запросить вручную (без рестарта Hermes):

```powershell
$p = [IO.Pipes.NamedPipeClientStream]::new('.', 'hcl-hcl-win-prod-01', [IO.Pipes.PipeDirection]::InOut)
$p.Connect(5000)
$b = [Text.Encoding]::UTF8.GetBytes("POST /renew?v=1`n")
$p.Write($b, 0, $b.Length); $p.Flush()
$answer = [IO.StreamReader]::new($p, [Text.Encoding]::UTF8).ReadLine()
$p.Dispose()
```

Или перезапустить брокер (полный цикл `init → approve → status → ack`):

```powershell
Get-Process -Name vault-client -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Process "$env:LOCALAPPDATA\HermesCryptoLock\vault-client.exe" `
  -ArgumentList @('--broker','--config',"$env:LOCALAPPDATA\hermes\vault.yaml") -WindowStyle Hidden
```

### 4.4 Что удалять НЕ нужно

- `HERMES_HOME`, `bin\hermes.exe`, `hermes-agent\` — сам агент;
- `plugins\homeassistant`, `mcp_servers` (`onecops`, `thinkrail`), настройки `agent/terminal/browser/gateway/telemetry` — не относятся к моделям;
- `TELEGRAM_*`, `TELEGRAM_PROXY` — если Hermes всё ещё работает как Telegram-бот (это отдельно от одобрений HCL, которые идут через бота на VPS).

---

## 5. Откат

1. Остановить брокер: `Unregister-ScheduledTask -TaskName HCL-LeaseBroker -Confirm:$false` (или `Stop-Process -Name vault-client`).
2. Из backup из раздела 2.1 вернуть `config.yaml`, `.env`, `auth.json`, `vault.yaml`.
3. Перезапустить Hermes.
4. Удалить backup только после успешного отката.

---

## Ссылки

- `QUICKSTART.md` — shortest path установки клиента
- `deploy/INSTALL.md` — сервер, TLS/пиннинг, vault, обновление, удаление
- `specs/hermes-integration.md` — IPC v1, `key_cmd`, брокер
- `specs/configuration.md` — `proxy_routes`, формат vault, токены
- `integrations/hermes/README.md` — secret-source плагин
