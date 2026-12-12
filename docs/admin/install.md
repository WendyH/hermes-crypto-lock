# Установка сервера и клиента (2.0)

Сервер — Linux x86_64 с systemd. Клиент — Windows или Linux, без прав
администратора. Клиентскую часть можно отдать пользователю: [установка
клиента](../user/install.md).

## Что в релизе

| Файл | Назначение |
| --- | --- |
| `hermes-crypto-lock-<ver>-x86_64-unknown-linux-gnu.tar.gz` | `bin/hcl`, `bin/hcl-server`, `bin/vault-client`, `deploy/` — сервер и клиент для Linux |
| `hermes-crypto-lock-<ver>-x86_64-pc-windows-msvc.zip` | `bin\hcl.exe`, `bin\vault-client.exe`, плагин Hermes, `deploy\` — клиент для Windows |
| `install.sh` | установка сервера одной командой (Linux, root) |
| `install-hcl.ps1` | установка клиента (Windows, без администратора) |
| `install-hcl-client.sh` | установка клиента (Linux, systemd-user) |
| `SHA256SUMS` | контрольные суммы всех файлов релиза |

Сервер под Windows не поддерживается. Windows-бинарник статический: OpenSSL и
Visual C++ Redistributable не нужны.

## Требования

- сервер: Linux x86_64, systemd, root, открытый порт (по умолчанию 9443);
- TLS-сертификат на имя из `--url` — самоподписанный (создаётся при установке)
  или выданный вашим CA / Let's Encrypt;
- бот Telegram от [@BotFather](https://t.me/BotFather) и числовой `chat_id`
  владельца;
- клиент: Windows 10/11 или Linux x86_64, Hermes Agent 0.22.7+.

## Сервер

```bash
export HCL_TELEGRAM_BOT_TOKEN='…'
curl -fsSL https://raw.githubusercontent.com/WendyH/hermes-crypto-lock/main/deploy/install.sh \
  | sudo bash -s -- --url https://hcl.example.com:9443 \
      --chat-id 123456789 --approvers 123456789
```

Скрипт:

- скачивает `bin/hcl` из релиза и кладёт в `/opt/hermes-crypto-lock/bin/hcl`;
- создаёт системного пользователя `hermes-crypto-lock`;
- создаёт `/etc/hermes-crypto-lock/config.toml`, `master.key` (0600) и
  `/var/lib/hermes-crypto-lock` (0750);
- выпускает самоподписанный сертификат в `<state>/tls/cert.pem`;
- пишет и запускает юнит `hcl.service`.

Токен бота читается только из `HCL_TELEGRAM_BOT_TOKEN` или
`--telegram-token-file`, никогда из argv. Повторный запуск обновляет бинарник и
юнит, но **не** пересоздаёт конфиг и не перезапускает службу; для пересоздания
конфига есть `--force`, для офлайн-установки — `--binary-dir DIR`.

Полезные флаги: `--listen ADDR`, `--prefix`, `--config-dir`, `--state-dir`,
`--user`, `--days N` (срок сертификата), `--no-start`, `--no-service`.

### Свой сертификат вместо самоподписанного

Положите `cert.pem`, `key.pem` и корневой CA сервера в `/etc/hermes-crypto-lock/tls`
и укажите их в `config.toml`:

```toml
[tls]
mode = "files"
cert = "/etc/hermes-crypto-lock/tls/cert.pem"
key = "/etc/hermes-crypto-lock/tls/key.pem"
ca = "/etc/hermes-crypto-lock/tls/root-ca.pem"
```

`ca` — тот сертификат, который получат клиенты как `ca.pem`. После смены TLS
службу нужно перезапустить: сертификат читается при старте.

Проверить действующий сертификат и pin:

```bash
sudo -u hermes-crypto-lock hcl server tls show
```

## Провайдеры и секреты

```bash
sudo -u hermes-crypto-lock hcl server provider add commandcode \
  --upstream https://api.example.com/provider/ \
  --secret COMMANDCODE_API_KEY

sudo -u hermes-crypto-lock hcl server secret set COMMANDCODE_API_KEY
```

`secret set` спрашивает значение без эха; `--stdin` читает его из pipe,
`--kind direct` кладёт секрет в direct-набор. `hcl server secret ls` показывает
только имена. Секреты остаются в волте сервера: клиенты получают доступ к
прокси, а не сам ключ.

## Клиенты

```bash
# код подключения (join URI) — удобно, когда файл можно передать не через чат
sudo -u hermes-crypto-lock hcl server client add laptop-01 \
  --allow 203.0.113.20/32 --json

# вход по одобрению устройства: печатает одноразовый hcl://enroll/…
sudo -u hermes-crypto-lock hcl server client add laptop-01 \
  --allow 203.0.113.20/32 --expires 30m --pending
```

- `--allow` — внешний IP клиента: при `ip_binding = true` лиз привязывается к
  адресу пира, и чужой IP получит `403 client_disabled`.
- `--expires` — срок жизни кода (по умолчанию 15 минут). Для `--pending`
  столько же живёт запись, из которой устройство получает токен.
- Код подключения содержит токен клиента. Не отправляйте его в чат: передайте
  файлом или используйте вход по одобрению.

Исправить адрес у существующего клиента: `hcl server client allow <id> <cidr>`.
Выпустить новый код: `hcl server client rotate <id>` (старый токен умирает).

## Проверка после установки

```bash
# с клиентской машины или локально с ca.pem
curl --cacert ca.pem https://hcl.example.com:9443/api/v1/health   # {"status":"ok"}

sudo -u hermes-crypto-lock hcl server config validate
sudo -u hermes-crypto-lock hcl server doctor
```

Затем на клиенте: `hcl doctor` — все пункты `ok` (см. [установку
клиента](../user/install.md)).

## Обновление

```bash
sudo systemctl stop hcl
sudo install -m 0755 hcl /opt/hermes-crypto-lock/bin/hcl
sudo -u hermes-crypto-lock hcl server config validate
sudo systemctl start hcl
```

Перезапуск отзывает все лизы: клиенты переподтвердят доступ в Telegram.
Правка `config.toml` подхватывается вотчером без перезапуска, но изменение
`proxy_routes`, токена клиента или пути волта отзывает лизы этого клиента.
Обновляйте сервер и клиентов согласованно, если релиз меняет протокол.

## Удаление

```bash
sudo systemctl disable --now hcl
sudo rm -f /etc/systemd/system/hcl.service
sudo rm -rf /opt/hermes-crypto-lock /etc/hermes-crypto-lock /var/lib/hermes-crypto-lock
sudo userdel hermes-crypto-lock
```

В `/var/lib/hermes-crypto-lock` лежат зашифрованные волты. Без `master.key` они
бесполезны, но удаляйте каталог осознанно.

## Типовые проблемы

| Симптом | Причина | Решение |
| --- | --- | --- |
| `403 client_disabled` | IP клиента не в `allow` или профиль выключен | `hcl server client allow`, проверить `enabled` |
| `UnknownIssuer` у клиента | в `ca.pem` не тот сертификат | выдать корневой CA, а не листовой сертификат |
| `ApplicationVerificationFailure` | pin не совпадает с сертификатом | `hcl server tls show`, обновить pin у клиента |
| карточка не приходит | неверный токен бота или бот не начат | `journalctl -u hcl`, начать диалог с ботом |
| клиент не подключается после `client rotate` | старый токен в `client.toml` | повторить `hcl install --join` с новым кодом |
| сервис не стартует после правки конфига | конфиг не прошёл валидацию | `hcl server config validate`, исправить, затем `systemctl start` |
