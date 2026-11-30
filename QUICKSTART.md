# Быстрый старт

Установка занимает две команды: скачать установщик и запустить его. Установщик сам спросит недостающие настройки, скачает программу, проверит её подпись, заполнит настройки и включит помощника. Ничего вручную править не нужно.

## Что взять у администратора сервера

- **Адрес сервера**, например `https://vault.example.com:9443`.
- **Имя вашего компьютера в системе** (`client_id`) — как его называет администратор.
- **Токен** вида `hcl_v1_…` — как пароль, только для программы. При установке ввод скрыт.
- **Отпечаток сервера** — метка, по которой программа поймёт, что перед ней настоящий сервер, а не подставной.
- Если сервер использует свой собственный сертификат, ещё и **файл подтверждения** (CA).

Где взять эти значения — [инструкция по установке](deploy/INSTALL.md), раздел про сервер.

## Windows

Скачайте один файл и запустите его. Достаточно прав обычного пользователя, но лучше от администратора:

```powershell
$env:HCL_GITHUB_TOKEN = "github_pat_..."
gh release download v1.0.1 -R WendyH/hermes-crypto-lock -p install-client.ps1
powershell -ExecutionPolicy Bypass -File .\install-client.ps1
```

Без `gh`: скачайте `install-client.ps1` со страницы [Releases](https://github.com/WendyH/hermes-crypto-lock/releases) в браузере и запустите последнюю команду.

Установщик задаст четыре вопроса (адрес, имя компьютера, токен, отпечаток), спросит про файл подтверждения и про запуск помощника. Готово: настройки уже заполнены, плагин включён.

## Linux

```bash
export HCL_GITHUB_TOKEN=github_pat_...
gh release download v1.0.1 -R WendyH/hermes-crypto-lock -p install-client.sh
sudo --preserve-env=HCL_GITHUB_TOKEN bash install-client.sh --broker --user "$USER"
```

Вопросы те же. Имя в `--user` должно совпадать с тем, под которым работает Hermes.

## Как проверить, что всё работает

1. В Telegram придёт сообщение «Вас просят пустить программу к ключам». Проверьте имя компьютера и нажмите «Одобрить». Если это были не вы — «Не пускать».
2. Проверьте, что пропуск получен.

   Windows:
   ```powershell
   & "$env:ProgramFiles\HermesCryptoLock\vault-client.exe" --token --route openai `
     --config "$env:ProgramData\hermes\vault.yaml"
   ```

   Linux:
   ```bash
   vault-client --token --route openai --config /etc/hermes-crypto-lock/vault.yaml
   ```

3. В ответе будет одна строка вида `{"access_token":"***","expires_in":28800}`. Это нормально: именно так её читает Hermes. Рядом простым текстом программа напишет: «Готово. Временный пропуск работает ещё 8 ч. Hermes заберёт его сам — вводить ничего не надо». Если вы проверяете вручную через `curl`, берите из строки فقط поле `access_token`, а не всю строку — иначе сервер ответит отказом.
4. Перезапустите Hermes, чтобы подключить плагин.

Подробнее — [инструкция по установке](deploy/INSTALL.md#проверка-после-установки).

## Если вы настраиваете много компьютеров

Передайте значения сразу, без вопросов. Токен лучше передавать через переменную окружения, чтобы он не светился в списке процессов.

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

Можно использовать `HCL_SERVER_URL`, `HCL_CLIENT_ID`, `HCL_AUTH_TOKEN`, `HCL_PIN`, `HCL_CA_FILE`, `HCL_BROKER_SOCKET` или те же имена параметрами (`--server-url`, `--client-id`, `--auth-token`, `--pin`, `--ca-file`, `--socket` в Linux; `-ServerUrl`, `-ClientId`, `-AuthToken`, `-Pin`, `-CaFile`, `-BrokerSocket` в Windows).

## Что дальше

- [Инструкция по установке и настройке](deploy/INSTALL.md) — сервер, сертификаты, обновление, удаление.
- [Словарь терминов](docs/GLOSSARY.md) — если в документах встретилось непонятное слово.
- [Как всё устроено, для инженеров](docs/FOR-ENGINEERS.md).
- [Проверка живого доступа](scripts/e2e_smoke.ps1) — только для настраивающего.
