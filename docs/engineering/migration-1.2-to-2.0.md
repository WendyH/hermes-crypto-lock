# План перехода на 2.0 (стенд lostcut.net)

Живой 1.2.x при этом не останавливается до последнего шага: 2.0 поднимается
рядом на другом порту, проверяется на реальном клиенте, и только потом
переключается systemd-юнит.

## Что даёт 2.0 (и почему это ответ на «простоту установки»)

| Шаг сейчас (1.2.x) | В 2.0 |
| --- | --- |
| Админ зовёт `hcl-server token new`, передаёт `hcl_v1_…` человеку, тот вставляет его на хосте | `hcl server client add <label> --pending` печатает одноразовый `hcl://enroll/…`; на хосте `hcl join '<uri>' --start` |
| Токен и пин вписываются в `vault.yaml` руками | `join` скачивает CA, пин, пишет `client.toml`, запускает брокер |
| Ключи провайдеров кладутся в vault JSON-ом на stdin | `hcl server secret set OPENCODE_GO_KEY` (ввод без эха) один раз в общий providers-vault |
| Профиль клиента = блок YAML из 30 строк | один `[clients.<id>]` в TOML, большая часть — из `[defaults]` |
| Мастер-ключ в `/etc/.../server.env` | `master.key` рядом с конфигом + `secrets.env` |
| Ручной CA, ручной пин, ручной `--write-hermes-config` | `setup` печатает CA/пин, `join` их подхватывает |

## Состояние кода 2.0 (проверено на `public-release`, `db1fee1`)

- Собирается, `cargo fmt`/`clippy -D warnings`/`cargo test` зелёные.
- Единый бинарь `hcl`: `server setup|serve|client|secret|provider|tls|doctor|config`,
  клиентские `join|login|status|token|secrets|renew|activity|broker|trust|logout|doctor`,
  плюс `write-hermes-config` (порт 1.2.4: каталог моделей → `providers` в Hermes).
- **Чего в 2.0 нет и что придётся вернуть**: фикс `path_prefix` (сейчас в 2.0 снова
  `starts_with`), фикс `SIGHUP` (сервер умирает от `systemctl reload`), валидация
  хвостового `/` в `upstream_url`.
- Установщики `deploy/install-hcl.ps1` / `install-hcl-client.sh` ставят бинарь и
  брокер; Windows-установщик после `hcl broker --install` вызывает
  `hcl write-hermes-config` (пропускается `-SkipHermes`), чтобы агент сразу видел
  провайдеров.
- Миграции `server.yaml` → `config.toml` нет: `hcl server setup` генерирует
  **новый** мастер-ключ, старые vault-файлы им не расшифруются.

Пункты из блока «чего нет» закрываются в ветке `feat/2.0-hermes`
(два параллельных порта из 1.2.4 + три серверных фикса).

## Порядок выкатки (без простоя)

1. **Собрать и залить на сервер рядом.** `hcl` в
   `/opt/hermes-crypto-lock/bin/hcl` (1.2.x-бинари не трогаем). Слушает 9444.
2. **Перенести мастер-ключ, а не генерировать новый.** `hcl server setup`
   создаёт свежий `master.key`; вместо него положить существующий
   `HERMES_MASTER_KEY` из `/etc/hermes-crypto-lock/server.env` в
   `/etc/hcl/master.key` (0600 root:hcl). Это единственное, что нельзя
   «пересоздать»: без него старые vault нечитаемы.
3. **Перенести секреты один раз:** `hcl server secret set` для
   `COMMANDCODE_API_KEY` и `OPENCODE_GO_KEY` (общий providers-vault 2.0),
   плюс `[providers.commandcode]`/`[providers.opencode-go]` в `config.toml`.
4. **Сертификат.** Два варианта: (а) `[tls] mode="files"` с текущими
   `/etc/hermes-crypto-lock/tls/cert.pem|key.pem` — клиенты и пин остаются
   те же, ничего перевыпускать не нужно; (б) новым self-signed от `setup`
   (тогда клиенты делают `hcl trust --pin … --ca …`, без нового enrollment).
   Для первого переключения выбираю (а).
5. **Проверка на живом клиенте вручную, до systemd:** на этом хосте
   `hcl join '<enroll-uri>' --config …/client-2.0.toml --start`, затем
   `hcl token` и прямой POST через `/proxy/<route>/v1/chat/completions`.
   Telegram-одобрение — один раз.
6. **Модельный каталог.** Перенести блок каталога в `config.toml`
   (7 моделей, `route`, `context_length`, thinking) и проверить
   `GET /api/v1/models` + `hcl write-hermes-config --dry-run` на копии
   `config.yaml`.
7. **Переключение.** Остановить 1.2.x юнит, поднять 2.0 на 9443
   (`hcl server serve`, unit `hcl.service`), вернуть клиента на 9443,
   `hcl write-hermes-config`, перезапуск шлюза Hermes. Откат: вернуть старый
   юнит и старый `vault.yaml` (они не тронуты).
8. **Через несколько дней** — почистить 1.2.x (`hcl-server`, `vault-client`,
   `/etc/hermes-crypto-lock`, юнит), когда 2.0 проживёт без замечаний.

## Три неочевидные вещи, которые я уже проверил на 1.2.x

- `path_prefix` надо сравнивать посегментно, иначе каждый проксируемый вызов
  получает `403 route_not_allowed`, а `/models` работает (его отдаёт сервер).
- `upstream_url` с путём обязан заканчиваться `/`: иначе `Url::join` съедает
  последний сегмент (`/provider` → `/v1/...`, реальный 404 от провайдера).
- `key_cmd` в провайдере Hermes — в кавычках, и у провайдера обязателен
  `ssl_ca_cert`, иначе «провайдер временно недоступен» на каждом ходу.

## Риски

- **Смена ключа/каталога ломает лизы.** Любое материальное изменение профиля
  (токен, vault-путь, маршруты) отзывает лизы клиента — планировать на окно,
  когда можно один раз нажать «Одобрить».
- **2.0 — alpha.** 155 тестов и живые проверки есть, но миграционных тестов
  нет; первый прогон на отдельном порту обязателен.
- **Обратный путь.** После переключения на 2.0 откат к 1.2.x возможен, пока
  старые `server.yaml` + vault-файлы на месте; поэтому шаг 8 отложен.
