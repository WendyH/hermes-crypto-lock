# Установка клиента HCL 2.0

Один бинарник, права администратора не нужны: всё ставится в профиль
пользователя. Клиентская установка занимает пару минут.

## Что нужно

- Windows 10/11 или Linux x86_64;
- Hermes Agent 0.22.7 или новее, если планируете работать через него;
- от администратора сервера — **одно из двух**:
  - код подключения `hcl://join/…`: в нём уже адрес сервера, `client_id`,
    токен, pin и корневой CA. Код одноразовый и живёт 15 минут, поэтому
    просите его прямо перед установкой;
  - для входа по одобрению устройства: адрес сервера, `client_id`, pin
    (43 символа) и файл `ca.pem`.

Ключи провайдеров моделей на клиент не попадают: они остаются в волте сервера.

## Windows

```powershell
# 1. Скачайте zip из Releases и распакуйте — нужен только bin\hcl.exe
#    https://github.com/WendyH/hermes-crypto-lock/releases
# 2. Запустите из распакованного каталога, НЕ от администратора
.\hcl.exe install --install-self --join "hcl://join/…"
```

Вход по одобрению вместо кода подключения:

```powershell
.\hcl.exe install --install-self `
  --server https://hcl.example.com:9443 `
  --client-id laptop-01 `
  --pin <pin> `
  --ca .\ca.pem
```

## Linux

```bash
# из релизного tar.gz
tar -xzf hermes-crypto-lock-2.0.0-x86_64-unknown-linux-gnu.tar.gz
./hermes-crypto-lock-2.0.0/bin/hcl install --install-self --join "hcl://join/…"
```

Вход по одобрению: те же флаги `--server`, `--client-id`, `--pin`, `--ca`.
Системный root не нужен: бинарник ставится в `~/.local/bin`, конфиг — в
`~/.config/hcl`, брокер — systemd-**user** unit `hcl-broker.service`.

## Что делает `install`

- копирует бинарник в `%LOCALAPPDATA%\HCL\bin\hcl.exe` (`~/.local/bin/hcl`) и
  добавляет каталог в пользовательский PATH;
- пишет `client.toml`, `client.yaml` и `ca.pem` рядом с бинарником
  (`%LOCALAPPDATA%\HCL`, `~/.config/hcl`);
- регистрирует автозапуск брокера (`HCL-Broker` в `HKCU\…\Run`, systemd-user
  unit) и запускает его;
- ставит плагин Hermes и записывает провайдеров `hcl-<route>` в `config.yaml`;
- ждёт одобрения в Telegram до 300 секунд и запускает `hcl doctor`.

Повторный запуск безопасен. Полезные флаги: `--skip-join` (использовать
существующий `client.toml`), `--skip-hermes` (не трогать Hermes), `--no-broker`,
`--hermes-home DIR`, `--wait N`.

## Одобрение

При первом запуске в Telegram приходят карточки: вход устройства (если вы вошли
через `--server`) и доступ брокера к прокси. Нажмите **Одобрить** в обеих — это
разные разрешения, и без второго Hermes не получит токен. Лиз живёт 8 часов;
пока он жив, агент берёт токен у локального брокера и в Telegram не ходит.

## Проверка

```powershell
hcl doctor
hcl status
hcl token --provider <route>
```

`doctor` — все пункты `ok`; `status` — `lease: active` и `broker.running: true`
с ненулевым `pid`; `token` — JSON с `access_token` и `expires_in` (сам токен
никуда не печатайте).

## Обновление

```powershell
# 1. Скачайте новый zip и запустите новый hcl.exe оттуда:
.\hcl.exe install --install-self --skip-join
# 2. Перезапустите брокера по PID — лиз отзывается, потребуется новое одобрение
# 3. Перезапустите шлюз Hermes, чтобы он загрузил новый плагин:
hermes gateway restart
```

Обновление поверх работающего брокера не ломает его: занятый `hcl.exe`
переименовывается в `hcl.exe.old`, а новый встаёт на место и начнёт работать
после перезапуска брокера.

## Удаление

```powershell
hcl broker --uninstall
Remove-Item -Recurse "$env:LOCALAPPDATA\HCL"
```

Плагин (`%LOCALAPPDATA%\hermes\plugins\hcl`), провайдеры `hcl-*` и секцию
`secrets.hcl` в `config.yaml` Hermes уберите вручную или переустановите Hermes.

## Если не получилось

- `broker is unavailable` — `hcl broker --install` перепишет автозапуск, затем
  `hcl broker`.
- `403 client_disabled` — внешний IP машины не входит в `allow` профиля.
  Сообщите администратору фактический адрес (`curl -s https://api.ipify.org`).
- `UnknownIssuer` / `ApplicationVerificationFailure` — в `ca.pem` или `pin` не
  тот сертификат. Возьмите у администратора корневой CA и `hcl server tls show`.
- Подробнее: [troubleshooting](troubleshooting.md).
