# Эксплуатация Hermes Crypto Lock (2.0)

Установка с нуля — в [`install.md`](install.md). Это runbook для работающего
стенда: ключи, клиенты, секреты, ротация, диагностика.

## Мастер-ключ

`hcl server setup` создаёт `<config-dir>/master.key` — 32 случайных байта в
base64, файл `0600`, владелец — сервисная учётная запись. Сервер и админ-CLI
читают ключ оттуда; `HERMES_MASTER_KEY` используется, только если файла нет
(ручная установка).

Ключом запечатаны **все** волты. Потеря ключа означает потерю секретов:
бэкапьте его отдельно от `/var/lib/...`. Перевыпуска ключа в CLI нет: смена
ключа — это пересоздание волтов и повторный ввод секретов.

## Конфигурация

```bash
sudo -u hermes-crypto-lock hcl server config validate
sudo -u hermes-crypto-lock hcl server config show     # без секретов
```

Конфиг — `/etc/hermes-crypto-lock/config.toml`. Вотчер подхватывает правку за
несколько секунд, перезапуск не нужен. Но изменение `proxy_routes`, токена
клиента (`token_hash`), пути волта или `enabled` отзывает лизы этого клиента —
он переподтвердит доступ в Telegram. Сертификат читается при старте, его смена
требует `systemctl restart hcl`.

## Клиенты

```bash
sudo -u hermes-crypto-lock hcl server client ls
sudo -u hermes-crypto-lock hcl server client add laptop-01 --allow 203.0.113.20/32 --json
sudo -u hermes-crypto-lock hcl server client add laptop-01 --allow 203.0.113.20/32 --pending
sudo -u hermes-crypto-lock hcl server client rotate laptop-01 --json
sudo -u hermes-crypto-lock hcl server client allow laptop-01 --cidrs 203.0.113.0/24
sudo -u hermes-crypto-lock hcl server client disable laptop-01
sudo -u hermes-crypto-lock hcl server client enable laptop-01
sudo -u hermes-crypto-lock hcl server client rm laptop-01 --yes
```

- `add` без `--pending` печатает `hcl://join/…` с токеном: передавайте файлом,
  не через чат.
- `add --pending` печатает одноразовый `hcl://enroll/…` и резервирует клиента
  для входа по одобрению; запись живёт `--expires` (по умолчанию 15 минут).
- `rotate` выпускает новый токен и убивает старый **во всех** конфигах, где он
  есть. Для нового компьютера нужен `add`, а не `rotate` существующего id.
- `rm` удаляет профиль и его волт без возможности восстановления.

При `ip_binding = true` лиз привязан к IP пира: адрес клиента должен входить в
`allow`, иначе запрос получит `403 client_disabled`.

## Секреты и провайдеры

```bash
# провайдер один раз на сервере; клиенты наследуют его из [defaults]
sudo -u hermes-crypto-lock hcl server provider add commandcode \
  --upstream https://api.example.com/provider/ --secret COMMANDCODE_API_KEY

# значение вводится без эха (или --stdin из pipe)
sudo -u hermes-crypto-lock hcl server secret set COMMANDCODE_API_KEY
sudo -u hermes-crypto-lock hcl server secret set LOCAL_DB_PASS --kind direct

sudo -u hermes-crypto-lock hcl server secret ls
sudo -u hermes-crypto-lock hcl server secret rm OPENCODE_GO_KEY --yes
```

Прокси-секреты лежат в общем providers-vault и шаблоне; `client add` переносит
их в профиль нового клиента (и печатает, откуда взял). Direct-секреты
принадлежат конкретному клиенту: `--client <id>`.

Стартовые креденшелы (токен бота для Hermes, токен внешнего API) помечаются на
клиенте в `client.toml`:

```toml
platform_secrets = ["TELEGRAM_BOT_TOKEN"]
```

Брокер держит такой секрет всю жизнь процесса: `hcl platform-secret TELEGRAM_BOT_TOKEN`
возвращает значение повторно, переживает истечение лиза и рестарт гейтвея — это
канал, через который человек одобряет следующий лиз. Значение обнуляется при
явном отзыве (`state: revoked` в `lease/status`) и при остановке брокера;
`hcl secrets` его не содержит. Всё, что не перечислено, по-прежнему выдаётся
один раз и требует живого лиза.

## TLS и pin

```bash
sudo -u hermes-crypto-lock hcl server tls show     # сертификат, pin, срок
sudo -u hermes-crypto-lock hcl server tls renew    # перевыпуск тем же ключом
```

`tls show` печатает pin — SHA-256 по DER SubjectPublicKeyInfo, base64url без
паддинга. Перевыпуск с тем же `key.pem` pin не меняет; новый ключ меняет pin у
всех клиентов, и каждому нужен `hcl trust --pin … --ca …`.

При самоподписанном сертификате клиентам выдаётся он сам как `ca.pem`; при
сертификате от CA — корневой сертификат из `[tls] ca`.

## Служба и диагностика

```bash
systemctl status hcl
journalctl -u hcl -n 100 --no-pager
curl --cacert ca.pem https://hcl.example.com:9443/api/v1/health   # {"status":"ok"}
sudo -u hermes-crypto-lock hcl server doctor
```

На клиентской машине: `hcl status`, `hcl doctor`, `hcl broker --status`,
`hcl token --provider <route>`. Лог брокера —
`%LOCALAPPDATA%\hermes-crypto-lock\vault-client.log` (Linux:
`~/.cache/hermes-crypto-lock/vault-client.log`).

## Обновление

Сервер:

```bash
sudo systemctl stop hcl
sudo install -m 0755 hcl /opt/hermes-crypto-lock/bin/hcl
sudo -u hermes-crypto-lock hcl server config validate
sudo systemctl start hcl
```

Перезапуск отзывает все лизы: клиенты переподтвердят доступ. Клиент: новый
`hcl.exe` через `hcl install --install-self --skip-join`, затем перезапуск
брокера по PID, обновление плагина Hermes и `hermes gateway restart`.

## Ротация и отзыв

- один хост: `client rotate` (новый токен) или `client disable` (доступ
  закрыт, профиль сохранён);
- одна активная сессия: кнопка «Закрыть доступ» в карточке Telegram;
- навсегда: `client rm --yes` (вместе с волтом);
- подозрение на утечку прокси-ключа: `hcl server secret set <NAME>` с новым
  значением; сервер подхватит его без перезапуска.

## Типовые ошибки

| Симптом | Причина | Что делать |
| --- | --- | --- |
| `403 client_disabled` | IP не в `allow` или профиль выключен | `client allow`, проверить `enabled` |
| `UnknownIssuer` после join | выдан листовой сертификат вместо CA | выдать корневой CA, проверить `[tls] ca` |
| `ApplicationVerificationFailure` | pin не совпадает | `hcl server tls show`, `hcl trust --pin` |
| карточка не приходит | неверный токен бота / бот не начат | `journalctl -u hcl`, начать диалог с ботом |
| `authentication rejected` | токен отозван ротацией | новый `client rotate` + `hcl install --join` |
| лиз истёк, новый не спрошен | нет сообщения в чате | `hcl renew` или сообщение агенту |
| `cannot bind broker socket` | два брокера на одном pipe | `hcl broker --install` (удаляет лишние записи автозапуска) |
