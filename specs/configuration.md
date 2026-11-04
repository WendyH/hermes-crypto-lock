---
id: hcl-configuration
type: module-design
title: "Схемы конфигурации: ClientProfile, клиент, мастер-ключ"
status: draft
parent: hcl-architecture
depends-on:
  - hcl-crypto-protocol
tags:
  - config
  - serde
  - operations
---

# Конфигурация

Два файла и одна переменная окружения описывают всю систему: `server.yaml` с реестром тенантов, `vault.yaml` на каждом хосте и `HERMES_MASTER_KEY` в памяти сервера. Всё остальное выводится из них.

## Файлы, расположение, приоритет

| Что | Путь по умолчанию | Владелец и права |
| --- | --- | --- |
| Конфиг сервера | `/etc/hermes-crypto-lock/server.yaml` (`C:\ProgramData\hermes-crypto-lock\server.yaml` на Windows) | `root`/`SYSTEM` + `Administrators`, `0600` |
| Vault-файлы | каталог из `vault_file_path`, по соглашению `/var/lib/hermes-crypto-lock/vaults/<client_id>.vault` | сервисный пользователь, `0600`, каталог `0700` |
| Конфиг клиента | `/etc/hermes-crypto-lock/vault.yaml`, `%ProgramData%\hermes-crypto-lock\vault.yaml` | `root`/`SYSTEM` + `Administrators`, `0600` |
| Файл лога клиента | кэш-каталог ОС, см. таблицу ниже | владелец процесса, `0600` |

Приоритет источника конфига клиента: `--config <path>` > `HCL_CLIENT_CONFIG` > путь по умолчанию. Для сервера: `--config` > `HERMES_CONFIG` > `/etc/...`.

## Конфиг сервера

```yaml
version: 1

bind: "0.0.0.0:8443"
metrics_bind: "127.0.0.1:9101"

tls:
  cert_path: "/etc/hermes-crypto-lock/tls/fullchain.pem"
  key_path: "/etc/hermes-crypto-lock/tls/privkey.pem"
  min_protocol: "tls13"

telegram_shared_bot_token: "123456789:AAH..."

limits:
  init_per_minute_per_client: 10
  status_per_minute_per_client: 60
  init_per_minute_per_ip: 20

clients:
  - client_id: "hermes-win-prod-01"
    description: "Windows Server 2019, DC-01"
    auth_token_hash: "argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaA"
    vault_file_path: "/var/lib/hermes-crypto-lock/vaults/hermes-win-prod-01.vault"
    telegram:
      mode: shared
      chat_id: -1001234567890
      message_thread_id: 42
    approver_ids: [111111111]
    allowed_cidrs: ["203.0.113.0/24"]
    max_pending_sessions: 1
    session_ttl_seconds: 120
    enabled: true

  - client_id: "hermes-mac-design"
    auth_token_hash: "argon2id$v=19$m=65536,t=3,p=4$YW5vdGhlcnNhbHQ$YW5vdGhlcmhhc2g"
    vault_file_path: "/var/lib/hermes-crypto-lock/vaults/hermes-mac-design.vault"
    telegram:
      mode: dedicated
      bot_token: "987654321:AAF..."
      chat_id: 222222222
    approver_ids: [222222222, 333333333]
    max_pending_sessions: 1
    session_ttl_seconds: 90
```

### Модели Rust

```rust
use secrecy::SecretString;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub version: u16,
    pub bind: SocketAddr,
    /// Отдельный loopback-листенер для `/metrics`; `None` — метрики не поднимаются.
    #[serde(default)]
    pub metrics_bind: Option<SocketAddr>,
    pub tls: TlsConfig,
    /// Общий бот. `None` допустим, только если у каждого профиля режим `dedicated`.
    #[serde(default)]
    pub telegram_shared_bot_token: Option<SecretString>,
    #[serde(default)]
    pub limits: LimitsConfig,
    pub clients: Vec<ClientProfile>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    #[serde(default = "default_tls_min")]
    pub min_protocol: TlsVersion, // TlsVersion::Tls12 | TlsVersion::Tls13
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientProfile {
    pub client_id: ClientId,
    #[serde(default)]
    pub description: Option<String>,
    /// PHC-строка Argon2id. Открытый токен сервер не хранит и не восстанавливает.
    pub auth_token_hash: String,
    pub vault_file_path: PathBuf,
    pub telegram: TelegramRouting,
    /// Непустой allowlist: пустой список — ошибка конфигурации, а не «разрешено всем».
    pub approver_ids: Vec<i64>,
    #[serde(default)]
    pub allowed_cidrs: Vec<ipnet::IpNet>,
    #[serde(default = "default_max_pending")]
    pub max_pending_sessions: u8,
    #[serde(default = "default_ttl")]
    pub session_ttl_seconds: u16,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

```rust
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    #[serde(default = "default_init_per_client")]
    pub init_per_minute_per_client: u32,
    #[serde(default = "default_status_per_client")]
    pub status_per_minute_per_client: u32,
    #[serde(default = "default_init_per_ip")]
    pub init_per_minute_per_ip: u32,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            init_per_minute_per_client: default_init_per_client(),
            status_per_minute_per_client: default_status_per_client(),
            init_per_minute_per_ip: default_init_per_ip(),
        }
    }
}

/// Гибридная маршрутизация из `hcl-architecture`:
/// `shared` — общий бот сервера, `dedicated` — токен профиля.
#[derive(serde::Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum TelegramRouting {
    Shared {
        chat_id: i64,
        #[serde(default)]
        message_thread_id: Option<i32>,
    },
    Dedicated {
        bot_token: SecretString,
        chat_id: i64,
        #[serde(default)]
        message_thread_id: Option<i32>,
    },
}

impl TelegramRouting {
    pub fn chat_id(&self) -> i64 {
        match self {
            Self::Shared { chat_id, .. } | Self::Dedicated { chat_id, .. } => *chat_id,
        }
    }
    pub fn thread_id(&self) -> Option<i32> { /* ... */ }
    pub fn bot_token(&self) -> Option<&SecretString> { /* None => shared */ }
}
```

Плоское поле `telegram_bot_token` из исходного брифа моделируется как `telegram.mode: dedicated` + `bot_token`: `Option` заменён на размеченное объединение, чтобы «нет токена» нельзя было случайно записать пустой строкой и молча получить общий бот.

### Поля `ClientProfile`

| Поле | Тип | Обязательное | Валидация | Смысл |
| --- | --- | --- | --- | --- |
| `client_id` | `ClientId(String)` | да | `^[a-z0-9][a-z0-9._-]{2,63}$`, уникален в файле | Ключ тенанта; входит в KDF и AAD |
| `auth_token_hash` | `String` | да | префикс `argon2id$`, параметры не ниже объявленных | Проверка `auth_token` клиента |
| `vault_file_path` | `PathBuf` | да | абсолютный, существует, читается, `0600` | Зашифрованный контейнер тенанта |
| `telegram.mode` | `shared \| dedicated` | да | `dedicated` требует непустой `bot_token` | Канал одобрения |
| `telegram.chat_id` | `i64` | да | для групп/каналов `<= -1000000000000` | Куда слать запрос |
| `telegram.message_thread_id` | `Option<i32>` | нет | только для супергрупп с топиками | Топик внутри чата |
| `approver_ids` | `Vec<i64>` | да | непустой, уникальные | Кто вправе решать |
| `allowed_cidrs` | `Vec<IpNet>` | нет | пусто = без ограничения по IP | Источник запроса |
| `max_pending_sessions` | `u8` | нет | `1..=3`, по умолчанию `1` | Параллельные запросы тенанта |
| `session_ttl_seconds` | `u16` | нет | `30..=300`, по умолчанию `120` | Время жизни сессии |
| `enabled` | `bool` | нет | — | Отзыв доступа без удаления профиля |

### Конфиг клиента

```yaml
server_url: "https://vault.example.com:8443"
client_id: "hermes-win-prod-01"
auth_token: "hcl_v1_9f3c...43символа"

tls:
  verify_platform_roots: true
  pin_sha256:
    - "Xn0Y3p2S8pQ1r4V6t8W0yA2bC4dE6fG8hI0jK2lM4n"
    - "Ab1Cd3Ef5Gh7Ij9Kl1Mn3Op5Qr7St9Uv1Wx3Yz5Ab7C"

timeout_ms: 150000
poll_interval_ms: 1000

log:
  level: "warn"
  file: null   # null => кэш-каталог ОС
```

```rust
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub server_url: url::Url,
    pub client_id: ClientId,
    pub auth_token: SecretString,
    pub tls: ClientTlsConfig,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_poll_ms")]
    pub poll_interval_ms: u64,
    #[serde(default)]
    pub log: LogConfig,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientTlsConfig {
    #[serde(default = "default_true")]
    pub verify_platform_roots: bool,
    /// Непустой список: ротация пина без простоя (старый и новый одновременно).
    pub pin_sha256: Vec<SpkiPin>,
}

/// base64url (без паддинга) от SHA-256 по DER SubjectPublicKeyInfo.
pub struct SpkiPin([u8; 32]);

#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    /// `None` — писать в кэш-каталог ОС (см. таблицу ниже).
    #[serde(default)]
    pub file: Option<PathBuf>,
}
```

`server_url` обязан иметь схему `https`; `http://` отвергается на этапе загрузки. `verify_platform_roots: false` означает «использовать только встроенный набор корней `webpki-roots`», а не «не проверять цепочку»: отключить проверку сертификата через конфиг нельзя (см. `hcl-vault-client`).

## Переменные окружения

| Переменная | Компонент | Обязательна | Смысл |
| --- | --- | --- | --- |
| `HERMES_MASTER_KEY` | сервер | да | base64 (стандартный, с паддингом) от 32 байт. Читается один раз при старте в `Zeroizing<[u8; 32]>` |
| `HERMES_CONFIG` | сервер | нет | Путь к `server.yaml` |
| `HCL_CLIENT_CONFIG` | клиент | нет | Путь к `vault.yaml` |
| `RUST_LOG` | оба | нет | Только уровень фильтра; писатель потока задаётся кодом, не переменной |

Мастер-ключ не имеет значения по умолчанию и не читается из файла: сервер завершается с кодом `2`, если переменная отсутствует, короче/длиннее 32 байт после декодирования или не декодируется. Ключ не логируется и не попадает в `Debug`-представление конфига.

## Зануление секретов конфигурации

Токены и мастер-ключ хранятся в `SecretString`/`Zeroizing` и не реализуют `Debug` с содержимым. `ServerConfig` реализует `Debug` вручную и печатает для секретных полей `<redacted>`. Это же правило распространяется на `TelegramRouting::Dedicated` и `ClientConfig`: `#[derive(Debug)]` на них запрещён.

## Логи и кэш-каталог

`vault-client` пишет логи в файл, если `log.file` не задан, — в кэш-каталог ОС (аналог Go `os.UserCacheDir()`, в Rust `ProjectDirs::cache_dir()`):

| ОС | Каталог | Полный путь по умолчанию |
| --- | --- | --- |
| Windows Server 2019 | `%LOCALAPPDATA%` | `%LOCALAPPDATA%\hermes-crypto-lock\logs\vault-client.log` |
| macOS | `~/Library/Caches` | `~/Library/Caches/hermes-crypto-lock/logs/vault-client.log` |
| Linux | `$XDG_CACHE_HOME` или `~/.cache` | `~/.cache/hermes-crypto-lock/logs/vault-client.log` |

Каталог создаётся с правами `0700`, файл — `0600`. Ротация: 1 МиБ, 3 файла, при переполнении — перезапись старейшего (`tracing-appender::rolling::never` + собственный счётчик, либо `tracing-appender` с `Rotation::NEVER` и внешний `logrotate` на Linux). При недоступности каталога логи уходят в `stderr`, выдача продолжается.

## Vault-файлы: создание, права, ротация

- Формат контейнера — `hcl-crypto-protocol`. Здесь важна только эксплуатация.
- Файл создаётся CLI `hcl-server vault create --client <id> --in <plain.json>`: читает открытый JSON, шифрует, пишет атомарно (`tmp` + `rename`), выставляет `0600`. Открытый JSON на входе — ответственность администратора; CLI не удаляет его и предупреждает об этом в `stderr`.
- Обновление: `hcl-server vault update --client <id> --in <plain.json>` увеличивает `generation` и меняет `file_salt`. Работающий сервер подхватывает новое содержимое со следующего чтения — кеша расшифрованного vault нет.
- Параллельная запись: CLI берёт эксклюзивную блокировку файла (`fs2`), сервер — разделяемую на время чтения; конфликт даёт `vault_busy` и ненулевой код CLI.
- Путь берётся только из профиля; сервер не конструирует имена файлов сам, чтобы не появилось скрытого соглашения, расходящегося с конфигом.

## Токены аутентификации

- Формат: `hcl_v1_` + base64url (без паддинга) от 32 случайных байт — 43 символа, 256 бит энтропии.
- Генерация: `hcl-server token new --client <id>`. Открытый токен печатается в `stdout` администраторской команды **один раз**; в лог не попадает.
- Хранение на сервере: только `auth_token_hash` (Argon2id PHC).
- Отзыв: удалить профиль или заменить `auth_token_hash` (например, на хеш нового токена). Файл конфигурации перечитывается вотчером (см. ниже), сервер перестаёт принимать старый токен без перезапуска.
- На хосте токен лежит в `vault.yaml` открытым текстом — это неизбежная плата за неинтерактивный старт. Смягчение: ACL `0600`, отдельный `client_id` на хост, отзыв без простоя.

## Ротация мастер-ключа

`hcl-server rekey --old-key-env <VAR> --new-key-env <VAR>` — офлайн-операция, сервис должен быть остановлен:

1. Проверяет, что `HERMES_MASTER_KEY` с новым ключом валиден, а оба ключа различаются.
2. Берёт эксклюзивную блокировку на каждый vault-файл; если файл заблокирован работающим сервером — `vault_busy` и код `1`, без частичной перешифровки.
3. Для каждого профиля расшифровывает vault старым ключом, пишет новым (атомарно, `generation += 1`).
4. Печатает отчёт: сколько файлов перешифровано, сколько пропущено, `stderr` — ошибки.
5. Завершается; сервис запускается с новым `HERMES_MASTER_KEY`.

Ротация не выполняется «на лету»: два мастер-ключа одновременно в памяти усложняют модель угроз без выигрыша для парка из десятков хостов.

## Валидация при старте

Сервер не поднимается с невалидным конфигом — отказ на старте дешевле инцидента в проде.

| Проверка | Поведение при провале |
| --- | --- |
| `version == 1` | `exit 2` с указанием поля |
| `client_id` уникален и соответствует regex | `exit 2` |
| `auth_token_hash` парсится как Argon2id PHC | `exit 2` |
| `vault_file_path` существует, читается, расшифровывается мастер-ключом | `exit 2` (проверка расшифровки на старте) |
| `approver_ids` непуст | `exit 2` |
| Каждый `shared`-профиль имеет `telegram_shared_bot_token` | `exit 2` |
| Два профиля не используют один `vault_file_path` | `exit 2` |
| TTL и `max_pending_sessions` в допустимом диапазоне | `exit 2` |

Ошибки валидации печатаются в `stderr` как список «путь в YAML → причина», без содержимого полей, помеченных секретными.

## Перезагрузка конфигурации

Сервер опрашивает `mtime` файла раз в 5 секунд. Изменение применяется атомарно: новый `Arc<ClientRegistry>` подменяет старый, активные сессии продолжают работать со своей уже созданной записью (они держат `client_id`, `sk_s` и `approval_ref`, а не ссылку на профиль).

Не перезагружаются (требуется рестарт, в лог пишется `warn`): `bind`, `tls`, `telegram_shared_bot_token`, лимиты частоты. Перезагружаются: список профилей, `auth_token_hash`, `enabled`, `approver_ids`, `allowed_cidrs`, `vault_file_path`, `session_ttl_seconds`, `max_pending_sessions`.

Удаление профиля, у которого есть `pending`-сессия, отменяет сессию: `telegram-gateway` получает команду убрать клавиатуру и отредактировать сообщение в «Отменено (профиль удалён)».
