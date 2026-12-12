---
id: hcl-v2-acceptance
type: acceptance-criteria
title: "Критерии приёмки 2.0"
status: draft
parent: hcl-v2-overview
depends-on: [hcl-v2-overview, hcl-v2-configuration, hcl-v2-api, hcl-v2-cli]
tags: [v2, acceptance, tests]
---

# Критерии приёмки 2.0

Каждый критерий — проверяемое утверждение. Колонка «Проверка» называет тест или
`план: <имя>` до его написания. Релиз 2.0.0 невозможен, пока в блоке P0 есть статус `нет`.

## Установка и сервер

| ID | Критерий | Проверка | Статус |
| --- | --- | --- | --- |
| AC-V2-01 | `install.sh` на чистом Debian/Ubuntu ставит `hcl`, создаёт пользователя и каталоги, поднимает `hcl.service`; `hcl server doctor` зелёный | план: install-server-e2e | нет |
| AC-V2-02 | `setup` неинтерактивно работает с `HCL_URL/HCL_TELEGRAM_BOT_TOKEN/HCL_CHAT_ID/HCL_APPROVERS`; bot token не виден в `ps`/argv | план: setup-noninteractive | нет |
| AC-V2-03 | `config.toml`, `secrets.env`, `master.key` — `0600 root:hcl`; `state_dir` — `0700 hcl:hcl` | план: setup-permissions | нет |
| AC-V2-04 | `tls.mode=auto` выпускает сертификат на 365 дней; `tls show` печатает пин, совпадающий с SPKI из `openssl` | план: tls-auto-pin | нет |
| AC-V2-05 | `doctor` предупреждает, если сертификату меньше 30 дней, и завершается кодом 2 | план: doctor-cert-expiry | нет |

## Конфигурация и секреты

| ID | Критерий | Проверка | Статус |
| --- | --- | --- | --- |
| AC-V2-06 | Неизвестный ключ, `http://` upstream, `format` без `{secret}` или с двумя, префикс без `/` отвергаются; сервер не стартует/не применяет конфиг | план: config-validation | нет |
| AC-V2-07 | Клиентский `client.toml` после `join` содержит только `server`, `token`, `pin` (и опциональный `provider`); прав `0600` | план: client-config-minimal | нет |
| AC-V2-08 | Два клиента используют один `OPENCODE_GO_KEY`; второй клиент не вводит секрет повторно | план: shared-provider-secret | нет |
| AC-V2-09 | `secret set` не принимает значение из argv; значение не попадает в history, логи и `ps` | план: secret-set-hidden | нет |
| AC-V2-10 | Direct-vault клиента A не расшифровывается ключом B; токен B не получает секрет A | план: direct-secret-isolation | нет |
| AC-V2-11 | Hot reload добавляет клиента и провайдера без рестарта; активные лизы продолжают работать | план: reload-adds-client | нет |
| AC-V2-12 | `enabled=false` или удаление клиента немедленно инвалидирует токен и активные лизы | план: disable-revokes | нет |

## Enrollment A (join URI)

| ID | Критерий | Проверка | Статус |
| --- | --- | --- | --- |
| AC-V2-13 | `client add` печатает URI один раз; `join` создаёт конфиг и (с `--start`) запускает брокер | `crates/hcl/tests/cli.rs`, ручной стенд | есть |
| AC-V2-14 | Повторный `join` тем же секретом и истёкший секрет дают `401 invalid_enrollment` | `crates/vault-server/tests/api_flow.rs::enrollment_secret_is_single_use`, ручной стенд | есть |
| AC-V2-15 | При `allow=auto` IP наблюдаемый при join записывается как `/32`; лиз с другого IP — `403 lease_ip_mismatch` | план: join-binds-ip | нет |

## Enrollment C (device login)

| ID | Критерий | Проверка | Статус |
| --- | --- | --- | --- |
| AC-V2-16 | `login --client …` ждёт одобрения в Telegram; Approve выдаёт токен ровно один раз | `vault-server/tests/api_flow.rs::device_login_releases_the_token_after_approval_once` | есть |
| AC-V2-17 | Deny и истечение не выдают токен; CLI завершается с ошибкой | deny: `login::tests::deny_is_sticky_and_revokes_authorization`; истечение — код есть, теста нет | частично |
| AC-V2-18 | Callback из чужого чата, треда или от не-approver'а игнорируется | `device_login_releases_the_token_after_approval_once` проверяет `authorization` для login-ref; scope — общий с сессиями | есть |
| AC-V2-19 | Не более 10 `enroll/start` в минуту с IP и 3 pending на IP; превышение — `429` | `device_login_limits_pending_requests_per_ip` | есть |

## Лизы и одобрение

| ID | Критерий | Проверка | Статус |
| --- | --- | --- | --- |
| AC-V2-20 | `POST /leases` создаёт pending; в Telegram есть label, провайдер, purpose, IP, TTL; Approve делает лиз active | план: lease-approve | нет |
| AC-V2-21 | Молчание в окне `session_ttl` даёт `unanswered`; автоматических повторных запросов нет и через 2×TTL | план: silence-no-retry | нет |
| AC-V2-22 | Сигнал `activity` после `unanswered` открывает ровно один новый запрос; повторные сигналы не плодят сообщения | план: activity-rearm-once | нет |
| AC-V2-23 | Deny липкий: `activity` его не снимает, `renew` — снимает; после `renew` снова pending | план: deny-sticky | нет |
| AC-V2-24 | `max_pending=1`: второй лиз на другого провайдера — `409`; повтор на того же — существующий лиз | план: max-pending | нет |
| AC-V2-25 | `revoke`/`hcl logout` инвалидирует лиз немедленно; прокси отвечает `410` | план: revoke-lease | нет |

## Proxy

| ID | Критерий | Проверка | Статус |
| --- | --- | --- | --- |
| AC-V2-26 | Заголовок провайдера инжектится; клиентский `Authorization` и `X-HCL-Lease` удаляются | план: proxy-injects-secret | нет |
| AC-V2-27 | Метод вне `methods` и путь вне `path_prefix` дают `403`; `..` не выводит за префикс | план: proxy-path-policy | нет |
| AC-V2-28 | SSE/chunked проходит потоком, без буферизации и обрыва на 10 минутах | план: proxy-stream | нет |
| AC-V2-29 | Лиз с чужим IP — `403`; истёкший — `410`; отозванный — `410` | план: proxy-lease-checks | нет |

## TLS и эксплуатация

| ID | Критерий | Проверка | Статус |
| --- | --- | --- | --- |
| AC-V2-30 | `tls renew` тем же ключом сохраняет пин; клиенты продолжают работать без изменений | план: tls-renew-same-key | нет |
| AC-V2-31 | `tls renew --new-key` меняет пин; старый клиент получает код 8, пока не выполнит `hcl trust --pin <новый>` | план: tls-renew-new-key | нет |
| AC-V2-32 | Рестарт сервера теряет лизы; клиент не зацикливается, а ждёт `activity`/`renew` | план: restart-no-loop | нет |
| AC-V2-33 | Audit JSONL содержит enroll/lease/revoke/tls события и не содержит секретов и токенов | план: audit-no-secrets | нет |

## CLI и Hermes

| ID | Критерий | Проверка | Статус |
| --- | --- | --- | --- |
| AC-V2-34 | `hcl token` при активном лизе печатает ровно одну JSON-строку и отвечает меньше секунды | план: token-fast-json | нет |
| AC-V2-35 | `hcl token` без лиза завершается 5, при deny — 6, при unanswered — 7; stdout пуст | план: token-exit-codes | нет |
| AC-V2-36 | `key_cmd` Hermes укладывается в 15 секунд при активном лизе и не блокируется на одобрении | план: hermes-key-cmd | нет |
| AC-V2-37 | Брокер переживает перезагрузку/логин; после рестарта сервера новый лиз — только по сообщению или `renew` | план: broker-autostart | нет |
| AC-V2-38 | Плагин вызывает `activity` на каждое сообщение, fail-open, и не читает секреты | план: plugin-activity-hook | нет |
| AC-V2-39 | Direct-секреты выдаются только после отдельного Approve в Telegram; прокси-секретов в конверте нет | план: secrets-approval | нет |
| AC-V2-40 | Конверт расшифровывается только ключом клиента; чужой клиент и повторный GET получают отказ | план: secrets-envelope | нет |
| AC-V2-41 | Брокер держит секреты в RAM `secrets_ttl`, после рестарта просит новое одобрение; молчание не ретраится | план: secrets-cache | нет |
| AC-V2-42 | `hcl write-hermes-config` пишет `providers.hcl-<route>` с `key_cmd` в кавычках и `ssl_ca_cert` из `ca.pem`; второй прогон — `changed: false` | `write_hermes_config_quotes_key_cmd_and_sets_ssl_ca_cert`, `windows_key_cmd_paths_are_quoted`, `generator_is_idempotent` | покрыт |

## Ручной чек-лист перед релизом

1. Чистый сервер: `curl | bash`, `setup`, `doctor`, `client add`, join с Windows, одно одобрение.
2. Проверить, что в `config.toml` нет ни одного секрета: `rg -i 'token|secret|key' /etc/hcl/config.toml`.
3. Проверить, что `hcl token` возвращает лиз, а прямой запрос к `/proxy/...` без лизa — 401.
4. Перезапустить сервер и убедиться, что автоматических запросов в Telegram нет.
5. Написать агенту сообщение и увидеть ровно один новый запрос.
6. `tls renew`, убедиться, что пин не изменился и клиент работает.
