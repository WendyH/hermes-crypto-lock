# Hermes secret-source плагин

`secrets_hcl.py` — тонкий мост между Hermes Agent и lease-broker'ом
(`vault-client --broker`). Плагин получает `direct`-секреты тенанта через локальный
IPC один раз на старте Hermes и возвращает их оркестратору как `dict[str, str]`.

Прокси-секреты плагину не нужны: провайдеры ходят на `/proxy/{route}/...`, а токен
берут через `key_cmd` (`vault-client --token --route <name>`).

## Установка

1. Запустите broker на хосте (см. `deploy/README.md`, раздел 7.2) под той же учётной записью,
   что и Hermes: named pipe и Unix-сокет доступны только владельцу.
2. Скопируйте каталог `hcl/` в `<HERMES_HOME>/plugins/hcl`. Это полноценный
   secret-source плагин Hermes: `plugin.yaml` + `__init__.py` (регистрирует
   источник `hcl`) + `broker.py` (IPC v1). `install-client.ps1` делает это сам,
   если не передан `-SkipHermesPlugin`.
3. Включите источник в `<HERMES_HOME>/config.yaml` (инсталлер добавит это сам,
   если не передан `-SkipHermesConfig`):

   ```yaml
   plugins:
     enabled: [hcl]
   secrets:
     hcl:
       enabled: true
       socket: '\\.\pipe\hcl-hermes'
   ```

4. При необходимости задайте путь к сокету:

   | Платформа | По умолчанию | Переопределение |
   | --- | --- | --- |
   | Windows | `\\.\pipe\hcl-hermes` | `HCL_BROKER_SOCKET` или `socket` в конфиге плагина |
   | POSIX | `/run/hermes-crypto-lock/broker.sock` | то же |

   Практичнее указать в конфиге плагина тот же `broker.socket`, что в `vault.yaml`.

## Поведение

- Успех: `{"KEY": "VALUE", ...}` — ровно то, что вернул broker.
- Broker недоступен, отвечает ошибкой или говорит на другой версии IPC: предупреждение в
  `stderr` без значений и пустой словарь. Hermes стартует (fail-open), агент просто не получает
  `direct`-секретов.
- Повторный `fetch()` в рамках жизни broker'а вернёт пустой словарь: `direct`-секреты выдаются
  один раз и зануляются. Новая выдача — только после `renew` (новое одобрение в Telegram).
- Плагин не пишет в `os.environ`, не логирует значения и не хранит их после возврата.

## Диагностика

```bash
# здоровье broker'а: версия, срок лиза, маршруты (без значений)
python secrets_hcl.py --socket '\\.\pipe\hcl-hermes' --health

# разовая выдача direct-секретов (то же делает --secrets в vault-client)
python secrets_hcl.py --socket '\\.\pipe\hcl-hermes'
```

Код возврата `4` — broker недоступен, `0` — ответ получен.
