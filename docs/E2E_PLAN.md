# План E2E-проверок и доработок — Hermes Crypto Lock

Документ для передачи состояния в новую сессию. **Никаких секретных значений здесь нет**: только пути к файлам, куда они уже записаны с правами 0600.

## 1. Текущее состояние (на момент передачи)

### VPS `lostcut.net`

- SSH: `ssh wendyh@lostcut.net -p 3766` (ключ есть, `sudo -n` работает).
- Публичный IP: `147.45.216.66`.
- Сервер: `hcl-server` через systemd, активен, слушает `0.0.0.0:9443`, health:
  `curl -sS --cacert ~/hcl-e2e/cert.pem https://147.45.216.66:9443/api/v1/health` → `{"status":"ok"}`.
- Конфиг: `/etc/hermes-crypto-lock/server.yaml`; мастер-ключ: `/etc/hermes-crypto-lock/server.env`;
  vault: `/var/lib/hermes-crypto-lock/vaults/hcl-e2e-win01.vault`.
- TLS: self-signed **leaf** (обязательно `CA:FALSE`, иначе rustls → `CaUsedAsEndEntity`),
  SAN `IP:147.45.216.66`, cert/key в `/etc/hermes-crypto-lock/tls/`.
  Локальные копии: `~/hcl-e2e/cert.pem`, `~/hcl-e2e/pin.txt`.
- Telegram: используется токен локального Hermes. Gateway **остановлен** (задача запланирована, процесса нет).
  Telegram доступен только через SOCKS-прокси; в `/etc/systemd/system/hcl-server.service.d/proxy.conf`
  заданы `TELOXIDE_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` (значения не печатать).
- Исходники и билды на VPS: `~/hcl-e2e/src`, `~/hcl-e2e/src/target/release/hcl-server`,
  `.../vault-client`. Установленные бинарники: `/opt/hermes-crypto-lock/bin/`.
- Временные секретные файлы на VPS (не печатать): `~/hcl-e2e/telegram.json`, `token.out`,
  `hash.out`, `proxy.txt`, `proxy.conf`, `pin.txt`, `cert.pem`, `server.generated.yaml`.

### Локальная Windows-машина

- `%LOCALAPPDATA%\HermesCryptoLock\vault-client.exe` — установленный клиент.
- `%LOCALAPPDATA%\Hermes\vault.yaml` — конфиг с токеном, пином, `ca_file`, `broker.socket`.
- `%LOCALAPPDATA%\Hermes\hcl-e2e-ca.pem` — копия VPS-сертификата.
- `%LOCALAPPDATA%\Hermes\plugins\hcl\` — установленный Hermes secret-source.
- `%LOCALAPPDATA%\Hermes\config.yaml` — `plugins.enabled` содержит `hcl`; `secrets.hcl.enabled=true`.
- Broker запускается вручную:
  `vault-client.exe --broker --config <vault.yaml>`; PID в
  `C:\Users\WendyH\AppData\Local\Temp\2\hcl-broker.pid`, логи `hcl-broker.{out,err}.log`.
- Vault client `--token` печатает **JSON** `{"access_token":"hcl_lease_...","expires_in":...}`.
  Настоящий lease token: префикс `hcl_lease_`, длина 53.

## 2. Важное уточнение про последний `401`

`401 lease_expired_or_revoked` в предыдущей сессии был получен из-за ошибки проверки:
в заголовок `x-hcl-lease-token` подставлялась **вся JSON-строка** вывода `--token` (длина 90),
а не поле `access_token`. Broker health при этом корректно показывал живой lease до
`2026-11-29T16:03:08Z`, `routes=["e2e"]`, `revoked=false`.

Правильный парсинг:

```powershell
$exe = 'C:\Users\WendyH\AppData\Local\HermesCryptoLock\vault-client.exe'
$cfg = 'C:\Users\WendyH\AppData\Local\Hermes\vault.yaml'
$json  = & $exe --token --route e2e --config $cfg
$lease = ($json | ConvertFrom-Json).access_token   # НЕ печатать
# проверить только: $lease -like 'hcl_lease_*' и $lease.Length -eq 53
```

Если к моменту начала lease истёк — перейти сразу к Фазе B1 (новая сессия).

## 3. Фаза A — проверить текущий/новый lease и proxy

1. Прочитать IPC health брокера через named pipe `\\.\pipe\hcl-hcl-e2e-win01`:
   `GET /health?v=1` → `ok=true`, `revoked=false`, `routes=["e2e"]`, `lease_expires_at` в будущем.
2. Достать `access_token` правильно (см. выше).
3. `GET /api/v1/lease/status` с `x-hcl-lease-token: <access_token>` →ожидаем `200`,
   `revoked=false`, `expires_at` в будущем.
4. `GET /proxy/e2e/headers` с тем же заголовком и `--cacert <cert.pem>` → ожидаем `200`.
   - проверить наличие `X-E2e-Hcl: Bearer proxy-e2e-value`;
   - проверить отсутствие `x-hcl-lease-token` в upstream-ответе.
5. Негативные проверки:
   - без заголовка → `401`;
   - `/proxy/unknown/headers` → `route_not_allowed`;
   - `/proxy/e2e/v1/../secret` → отказ;
   - `POST /proxy/e2e/headers` → отказ (разрешён только `GET`).
6. Journal сервера: absence of secret values, `wrong address`, `TimedOut`.

Критерий: A пройдена → proxy/direct подтверждены; перейти к B и cleanup.

## 4. Фаза B — жизненный цикл одобрения в Telegram

Пользователь согласен нажимать кнопки. Для каждого сценария — **новая сессия**; TTL сессии 300 с.

| Сценарий | Действие | Ожидаемый результат |
|---|---|---|
| B1 Approve | перезапустить broker → новая сессия → «✅ Одобрить» | lease/status 200, proxy inject OK, `--secrets` один раз выдаёт `HCL_E2E_DIRECT` |
| B2 Deny | новая сессия → «⛔ Отклонить» | broker завершается с ошибкой, секретов нет, лог `denied`, Telegram показывает отказ |
| B3 Revoke | approve → получить token → «🛑 Отозвать сессию» | в течение `lease_check_seconds=10` broker revoked, proxy → 401, `--token` → `lease_expired_or_revoked` |
| B4 Expiry (опционально) | временно `lease_ttl_seconds: 300` (минимум по валидации `300..=86400`; `60` отклоняется reload'ом), approve, выждать ~5 мин | автоматический отказ; вернуть 3600 |

Фиксировать только префиксы `session`/`approval_ref`; токены и значения секретов не печатать.

## 5. Фаза C — Windows/Hermes

1. `hermes plugins list` → `hcl enabled`.
2. `config.yaml`: `plugins.enabled` содержит `hcl`, `secrets.hcl.enabled=true`.
3. Вызвать `secrets_hcl.py` / bulk `register` — direct secret читается через IPC без сети.
4. Повторный `install-client.ps1 -SourceZip` — идемпотентно, backup конфига создаётся.
5. Проверить `-RegisterBroker` валидацией параметров (без реальной регистрации задачи без админ-прав).
6. Убедиться, что в логах Hermes нет значений секретов.

## 6. Фаза D — доработки

1. Добавить в README/INSTALL явный пример, что `--token` печатает JSON `key_cmd`,
   и как получить `access_token` для ручного `curl`. Это устраняет ложный `401`.
2. Добавить лёгкую проверку/тест, что `access_token` из `TokenOutput` имеет префикс
   `hcl_lease_` и длину 53 — ранняя ловля ошибок подстановки.
3. Если A снова даёт 401 с корректным токеном: отладить `LeaseStore::insert`,
   `revoke_by_approval_ref`, возможный hot reload/second envelope build, `peer_ip`
   и `bind_lease_to_peer_ip`; добавить временный debug-лог хеша (без токена).
4. Cleanup после E2E: вернуть Hermes Gateway, остановить broker, удалить temp-файлы
   с токенами/ключами, убрать `integrations/hermes/__pycache__`.

## 7. Фаза E — финальные проверки

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python scripts/validate_specs.py
git status --short
```

Убедиться, что в diff только ожидаемые файлы и нет секретов.

## 8. Ограничения

- Не печатать bot token, auth token, master key, lease/direct secret значения и прокси-URL с credentials.
- Не поднимать Hermes Gateway до завершения E2E.
- Session TTL ограничено 30..300 с; lease TTL 3600 с.
- Пин SPKI и `verify_platform_roots: false` обязательны для self-signed сертификата.
- Сборка VPS включает `reqwest/socks`; `TELOXIDE_PROXY` обязателен для polling.
