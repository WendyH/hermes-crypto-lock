# Настройки клиента (`client.toml`)

Файл пишет `hcl join`/`hcl install`, но все ключи можно задать и руками. После
правки перезапустите брокер: `hcl broker --install` (он же перепишет автозапуск).

```toml
server = "https://hcl.example.com:9443"
token = "hcl_v1_…"          # выдаёт сервер, вручную не менять
pin = "nmUnYj9gYcWo3rHMExGDc23flOF_-PZRvT4kG5wJdJA"           # SPKI-пин сервера
client_id = "hcl-laptop"

# Необязательные:
socket = '\\\\.\\pipe\\hcl-hcl-laptop'   # свой endpoint, если id совпадает с другим профилем
renew_before_seconds = 600                    # за сколько секунд до истечения просить продление
auto_renew = true                             # просить продление заранее, а не после обрыва
rearm_on_activity = true                      # новое сообщение в чате может открыть один запрос
log_level = "warn"                            # error | warn | info | debug
log_file = "C:/Users/me/AppData/Local/HCL/hcl.log"
```

## Про продление

`auto_renew = true` (по умолчанию) означает: за `renew_before_seconds` до
истечения брокер **сам отправляет карточку в Telegram**. Решение всё равно
остаётся за человеком — брокер не продлевает доступ молча.

Почему так: с `auto_renew = false` хост живёт ровно один лиз. Когда срок
кончается посреди работы, Hermes получает `key_cmd exited 5` и уходит в fallback
на прямое подключение, а в канал одобрения ничего не приходит — новый запрос
некому инициировать.

## Если доступ всё-таки кончился

`hcl status` показывает состояние и **причину**:

- `lease: unavailable`, `detail: unanswered` — карточка была доставлена, но никто
  не нажал; `hcl renew` откроет новую;
- `detail: the server revoked this lease …` — лиз отозвали до срока (перезапуск
  сервера, перезагрузка конфига, ротация токена); `hcl renew` тоже нужен, но
  стоит проверить, не менялся ли токен;
- `detail: the approval request never reached Telegram (…)` — карточка **не
  дошла**: неверный `bot_token`, удалённый чат или таймаут отправки. Чинится на
  сервере, `hcl renew` не поможет.

## Где лежит лог

`log_file`, иначе — кэш ОС (`%LOCALAPPDATA%\hermes-crypto-lock\vault-client.log`
на Windows). Брокер пишет туда же решения об одобрении, отзывы лизов и причины
отказов; без этого файла разбор «почему агент перестал работать» невозможен.
