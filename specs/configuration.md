---
id: hcl-configuration
type: module-design
title: "Схемы конфигурации: ClientProfile, клиент, мастер-ключ"
status: active
parent: hcl-architecture
depends-on: [hcl-crypto-protocol]
tags: [config, serde, operations]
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
version: 2

public_base_url: "https://vault.example.com:8443"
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
  proxy_per_minute_per_lease: 300

clients:
  - client_id: "hermes-win-prod-01"
    description: "Windows Server 2019, DC-01 (чужие админы)"
    auth_token_hash: "blake3$7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069"
    vault_file_path: "/var/lib/hermes-crypto-lock/vaults/hermes-win-prod-01.vault"
    telegram:
      mode: shared
      chat_id: -1001234567890
      message_thread_id: 42
    approver_ids: [111111111]
    allowed_cidrs: ["203.0.113.0/24"]
    max_pending_sessions: 1
    session_ttl_seconds: 120
    lease_ttl_seconds: 28800
    bind_lease_to_peer_ip: true
    proxy_routes:
      openai:
        upstream_url: "https://api.openai.com"
        secret_key: "OPENAI_API_KEY"
        inject_header: "Authorization"
        inject_format: "Bearer {secret}"
        path_prefix: "/v1/"
        allowed_methods: ["GET", "POST"]
        models_source: catalog
      anthropic:
        upstream_url: "https://api.anthropic.com"
        secret_key: "ANTHROPIC_API_KEY"
        inject_header: "x-api-key"
        inject_format: "{secret}"
        path_prefix: "/v1/"
        allowed_methods: ["POST"]
    model_catalog:
      label: "HCL"
      default_model: "gpt-6-sol"
      reject_unknown_models: true
      max_inspect_bytes: 65536
      models:
        - id: "gpt-6-sol"
          route: openai
          display_name: "GPT-6 Sol"
          api_mode: chat_completions
          context_length: 272000
          max_output_tokens: 64000
          capabilities: { vision: true, tools: true, reasoning: true }
          thinking:
            supported: ["none", "low", "medium", "high", "xhigh", "max"]
            default: "medium"
            wire: reasoning_effort
        - id: "claude-opus-4.6"
          route: anthropic
          upstream_model: "claude-opus-4-6"
          context_length: 200000
          thinking:
            supported: ["none", "low", "medium", "high", "xhigh", "max"]
            default: "medium"
            wire: extra_body.reasoning
    enabled: true

  - client_id: "hermes-mac-design"
    auth_token_hash: "blake3$3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b"
    vault_file_path: "/var/lib/hermes-crypto-lock/vaults/hermes-mac-design.vault"
    telegram:
      mode: dedicated
      bot_token: "987654321:AAF..."
      chat_id: 222222222
    approver_ids: [222222222, 333333333]
    max_pending_sessions: 1
    session_ttl_seconds: 90
    lease_ttl_seconds: 14400
```

### Версии схемы

`version` — целое `1` или `2`. Новый сервер загружает оба:

- `version: 1` — ровно прежний формат: слепой прокси, без каталога моделей. Ничего
  не меняется ни в поведении, ни в ответах.
- `version: 2` — тот же формат плюс необязательные `model_catalog` и
  `models_source`. Это маркер явного согласия: `version: 1` вместе с любым из этих
  полей — `exit 2` с путём поля, чтобы «каталог, который никто не читает» нельзя
  было получить молча.
- Любое другое значение — `exit 2` (`expected 1 or 2`).

Обратный даунгрейд: сервер 1.2.0 (`version: 1`) не знает новых ключей и отвергнет
v2-файл при разборе (`deny_unknown_fields`). Перед откатом сохраняют v1-копию
конфига; см. [operations](../docs/admin/operations.md).

### Модели Rust

```rust
use secrecy::SecretString;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub version: u16,
    /// Публичный HTTPS URL этого сервера, из которого формируются `base_url` прокси-маршрутов.
    pub public_base_url: url::Url,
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
    /// Строка `blake3$<64 hex>` от `BLAKE3("hcl/v1/auth-token\0" || auth_token)`.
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
    /// Время жизни выданного `lease_token` для Secretless Egress Proxy (по умолчанию 28800 с = 8 ч).
    #[serde(default = "default_lease_ttl")]
    pub lease_ttl_seconds: u32,
    /// Жёстко привязывать `lease_token` к IP-адресу хоста, с которого пришёл `init`.
    #[serde(default = "default_true")]
    pub bind_lease_to_peer_ip: bool,
    /// Именованные декларативные маршруты Egress Proxy (`route_name -> UpstreamRoute`).
    #[serde(default)]
    pub proxy_routes: std::collections::BTreeMap<String, UpstreamRoute>,
    /// Каталог моделей клиента: только метаданные, без секретов. Требует `version: 2`.
    #[serde(default)]
    pub model_catalog: Option<ModelCatalog>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamRoute {
    /// Базовый HTTPS URL целевого API (например, `https://api.openai.com`). Только `https://`.
    pub upstream_url: url::Url,
    /// Имя ключа из `proxy_secrets` в vault-файле этого тенанта.
    pub secret_key: String,
    /// Заголовок, который `vault-server` подставляет в запрос к внешнему API (например, `Authorization`).
    pub inject_header: String,
    /// Шаблон значения заголовка с плейсхолдером `{secret}` (например, `Bearer {secret}`).
    pub inject_format: String,
    /// Разрешённый префикс пути (например, `/v1/`); запросы вне префикса отвергаются с `403`.
    #[serde(default = "default_slash")]
    pub path_prefix: String,
    /// Разрешённые HTTP-методы (по умолчанию `["GET", "POST"]`).
    #[serde(default = "default_methods")]
    pub allowed_methods: Vec<String>,
    /// Кто отвечает на `GET <path_prefix>models`: upstream (по умолчанию),
    /// каталог клиента или их объединение. Требует `version: 2`.
    #[serde(default)]
    pub models_source: ModelsSource, // Upstream | Catalog | Merge
}

/// Ключи Hermes Agent (`VALID_REASONING_EFFORTS`) плюс явное «выключено».
pub const REASONING_EFFORT_LEVELS: [&str; 7] = [
    "minimal", "low", "medium", "high", "xhigh", "max", "ultra",
];
pub const REASONING_EFFORT_NONE: &str = "none";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCatalog {
    #[serde(default)]
    pub label: Option<String>,          // имя провайдера для человека; `HCL` по умолчанию
    #[serde(default)]
    pub default_model: Option<String>,  // обязан входить в models[].id
    #[serde(default = "default_true")]
    pub reject_unknown_models: bool,    // отклонять `model` вне каталога на пути прокси
    #[serde(default = "default_inspect_bytes")]
    pub max_inspect_bytes: u64,         // сколько байт JSON-тела читать ради `model`
    pub models: Vec<CatalogModel>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogModel {
    pub id: String,                          // ровно то, что агент кладёт в `model`
    pub route: String,                       // существующий ключ proxy_routes
    #[serde(default)]
    pub upstream_model: Option<String>,      // id для upstream, если отличается
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub api_mode: Option<ModelApiMode>,      // chat_completions | anthropic_messages | codex_responses
    pub context_length: u64,                 // > 0
    #[serde(default)]
    pub max_output_tokens: Option<u64>,      // > 0 и <= context_length
    #[serde(default)]
    pub capabilities: ModelCapabilities,
    #[serde(default)]
    pub thinking: Option<ThinkingSpec>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThinkingSpec {
    pub supported: Vec<String>,              // {"none"} ∪ REASONING_EFFORT_LEVELS, без дублей
    #[serde(default)]
    pub default: Option<String>,             // ∈ supported
    #[serde(default)]
    pub wire: ThinkingWire,                  // reasoning_effort | extra_body.reasoning | extra_body.thinking | none
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCapabilities {
    #[serde(default)]
    pub vision: bool,
    #[serde(default = "default_true")]
    pub tools: bool,
    /// `None` — выводится из `thinking`: каталог объявляет уровни для этой модели.
    #[serde(default)]
    pub reasoning: Option<bool>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    #[serde(default = "default_init_per_client")]
    pub init_per_minute_per_client: u32,
    #[serde(default = "default_status_per_client")]
    pub status_per_minute_per_client: u32,
    #[serde(default = "default_init_per_ip")]
    pub init_per_minute_per_ip: u32,
    #[serde(default = "default_proxy_per_lease")]
    pub proxy_per_minute_per_lease: u32,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            init_per_minute_per_client: default_init_per_client(),
            status_per_minute_per_client: default_status_per_client(),
            init_per_minute_per_ip: default_init_per_ip(),
            proxy_per_minute_per_lease: default_proxy_per_lease(),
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
| `auth_token_hash` | `String` | да | `^blake3\$[0-9a-f]{64}$` | Проверка `auth_token` клиента за константное время |
| `vault_file_path` | `PathBuf` | да | абсолютный, существует, читается, `0600` | Зашифрованный контейнер тенанта |
| `telegram.mode` | `shared \| dedicated` | да | `dedicated` требует непустой `bot_token` | Канал одобрения |
| `telegram.chat_id` | `i64` | да | для групп/каналов `<= -1000000000000` | Куда слать запрос |
| `telegram.message_thread_id` | `Option<i32>` | нет | только для супергрупп с топиками | Топик внутри чата |
| `approver_ids` | `Vec<i64>` | да | непустой, уникальные | Кто вправе решать |
| `allowed_cidrs` | `Vec<IpNet>` | нет | пусто = без ограничения по IP | Источник запроса |
| `max_pending_sessions` | `u8` | нет | `1..=3`, по умолчанию `1` | Параллельные запросы тенанта |
| `session_ttl_seconds` | `u16` | нет | `30..=300`, по умолчанию `120` | Время жизни сессии рукопожатия |
| `lease_ttl_seconds` | `u32` | нет | `300..=86400`, по умолчанию `28800` (8 ч) | Время жизни прокси-лиза (`lease_token`) |
| `bind_lease_to_peer_ip` | `bool` | нет | по умолчанию `true` | Отказывать в проксировании, если IP запроса к `/proxy` не совпадает с IP `init` |
| `proxy_routes` | `BTreeMap<String, UpstreamRoute>` | нет | ключ `^[a-z0-9_-]{2,32}$`, `upstream_url` только `https://`, `secret_key` присутствует в `proxy_secrets` vault-файла | Декларативные маршруты Secretless Egress Proxy |
| `model_catalog` | `Option<ModelCatalog>` | нет | только с `version: 2`; см. таблицу ниже | Каталог моделей клиента: метаданные для открытия списка, окно контекста, уровни thinking |
| `enabled` | `bool` | нет | — | Отзыв доступа и всех активных лизов без удаления профиля |

### Поля `UpstreamRoute`

| Поле | Тип | Обязательное | Валидация | Смысл |
| --- | --- | --- | --- | --- |
| `upstream_url` | `Url` | да | только `https://` | Куда проксируется запрос |
| `secret_key` | `String` | да | присутствует в `proxy_secrets` vault-файла | Какой секрет подставляется |
| `inject_header` / `inject_format` | `String` | да | непустой; `{secret}` в шаблоне | Подстановка секрета в заголовок |
| `path_prefix` | `String` | нет (`/`) | начинается с `/` | Разрешённый префикс пути |
| `allowed_methods` | `Vec<String>` | нет (`GET`, `POST`) | непустой | Разрешённые методы |
| `models_source` | `upstream \| catalog \| merge` | нет (`upstream`) | только с `version: 2`; при `catalog`/`merge` — `GET` в `allowed_methods` и хотя бы одна модель каталога с этим `route` | Кто отвечает на `GET <path_prefix>models` |

### Поля `model_catalog`

| Поле | Тип | Обязательное | Валидация | Смысл |
| --- | --- | --- | --- | --- |
| `label` | `Option<String>` | нет | `1..=32` символа без управляющих | Имя провайдера для человека; `HCL` по умолчанию |
| `default_model` | `Option<String>` | нет | входит в `models[].id` | Модель по умолчанию |
| `reject_unknown_models` | `bool` | нет (`true`) | — | Отклонять `model` вне каталога на пути прокси (`400 model_not_in_catalog`, см. `max_inspect_bytes`) |
| `max_inspect_bytes` | `u64` | нет (`65536`) | `<= 1048576`; `0` — выключить | Сколько байт JSON- тела прокси читает ради поля `model`. Тело выше лимита, не-JSON и тело без `model` проходят без проверки (fail-open) |
| `models[].id` | `String` | да | `1..=96` печатных ASCII без пробелов, уникален в профиле | Ровно то, что агент кладёт в `model` |
| `models[].route` | `String` | да | существует в `proxy_routes` | Через какой маршрут обслуживается |
| `models[].upstream_model` | `Option<String>` | нет | те же правила, что у `id` | Id для upstream, если отличается |
| `models[].display_name` | `Option<String>` | нет | `1..=120` символов без управляющих | Человеческое имя в пикере |
| `models[].api_mode` | `chat_completions \| anthropic_messages \| codex_responses` | нет | — | Провод модели; отсутствие = определяет клиент |
| `models[].context_length` | `u64` | да | `> 0` | Полное окно (вход + выход) |
| `models[].max_output_tokens` | `Option<u64>` | нет | `> 0` и `<= context_length` | Выходной потолок |
| `models[].capabilities` | объект | нет | `vision` (по умолчанию `false`), `tools` (`true`), `reasoning` (`None` = выводится из `thinking`) | Что модель умеет |
| `models[].thinking.supported` | `Vec<String>` | да (если `thinking` есть) | непустой, без дублей, ⊆ `{none} ∪ {minimal, low, medium, high, xhigh, max, ultra}` | Какие уровни принимает модель |
| `models[].thinking.default` | `Option<String>` | нет | входит в `supported` | Рекомендованный уровень |
| `models[].thinking.wire` | `reasoning_effort \| extra_body.reasoning \| extra_body.thinking \| none` | нет (`reasoning_effort`) | — | Куда уровень уходит в теле; сервер тело не переписывает |

Словарь уровней — ровно словарь Hermes Agent (`VALID_REASONING_EFFORTS` в
`hermes_constants.py`) плюс явное `none`: незнакомый уровень — ошибка конфигурации,
a не «пропустим на провод».

### Проекция каталога в конфиг Hermes Agent

`vault-client --write-hermes-config [--dry-run] [--pin-thinking]
[--hermes-config <path>]` берёт документ `GET /api/v1/models` через IPC брокера
(`GET /catalog?v=1`) и мержит его в `config.yaml` Hermes. Цель по умолчанию —
`$HERMES_HOME/config.yaml`, иначе `~/.hermes/config.yaml`.

Нормативные правила мержа:

| Правило | Детали |
| --- | --- |
| Что генератор считает своим | Только записи `providers.<key>` с меткой `x-hcl-catalog: model-catalog` (Hermes игнорирует незнакомые поля провайдера). Всё остальное — включая провайдеров с похожим `key_cmd` — чужое и не меняется |
| Имя провайдера | `<label>` в нижнем регистре, не-алфанумерика → `-`; при нескольких маршрутах — `<label>-<route>` (`hcl-openai`, `hcl-anthropic`), потому что `base_url` у записи один |
| Конфликт имён | Если такой ключ занят не нашей записью, генератор берёт `<key>-hcl` и сообщает это в сводке (`conflicts`), а не перезаписывает пользователя |
| Учётные данные | `key_cmd: "<binary> --token --route <route> --config <vault.yaml>"` — та же связка, что в `hcl-hermes-integration`; секретов в файле нет |
| Модели | `models.<id>.{context_length, max_output_tokens, reasoning, vision, reasoning_levels, reasoning_wire, name}`; `reasoning: false` скрывает шаг effort в пикере `/model` |
| Thinking | `agent.reasoning_effort` сеется из `thinking.default` **только если ключа нет**; `agent.reasoning_overrides` пишутся только с `--pin-thinking` (иначе перекрывают `/reasoning`) |
| Выбор модели | `model.provider`/`model.default` заполняются, только если модель ещё не выбрана, либо указывают на нашего же провайдера (тогда следуют за переименованием ключа). Чужой выбор не перетирается — в сводке `skipped_default` |
| Устаревшее | Записи с меткой, которых больше нет в каталоге (маршрут или модель исчезли), удаляются |
| Идемпотентность | Повторный запуск на своём же выводе не меняет файл ни на байт; переносы строк файла сохраняются (CRLF остаётся CRLF) |
| `--dry-run` | Файл не трогается, diff печатается в `stderr`, сводка (`written: false`) — в `stdout` |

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
  ca_file: null   # PEM-корни частного CA; требует verify_platform_roots: false

timeout_ms: 150000
poll_interval_ms: 1000

# Необязательно: режимы --broker, --token и --secrets (hcl-hermes-integration)
broker:
  socket: '\\.\pipe\hcl-hermes-win-prod-01'   # POSIX: /run/hermes-crypto-lock/broker.sock
  renew_before_seconds: 600
  auto_renew: false
  lease_check_seconds: 10
  rearm_on_activity: true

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
    pub broker: Option<BrokerConfig>,
    #[serde(default)]
    pub log: LogConfig,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerConfig {
    /// Named pipe `\\.\pipe\hcl-<client_id>` (Windows) или absolute path (POSIX).
    pub socket: PathBuf,
    #[serde(default = "default_renew_before")]   // 600, диапазон 60..=3600
    pub renew_before_seconds: u64,
    #[serde(default)]                              // false: продление — решение человека
    pub auto_renew: bool,
    #[serde(default = "default_lease_check")]    // 10, диапазон 5..=60
    pub lease_check_seconds: u64,
    #[serde(default = "default_true")]           // новое сообщение в чате может открыть запрос
    pub rearm_on_activity: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientTlsConfig {
    #[serde(default = "default_true")]
    pub verify_platform_roots: bool,
    /// Непустой список: ротация пина без простоя (старый и новый одновременно).
    pub pin_sha256: Vec<SpkiPin>,
    /// PEM-набор корней частного CA. Требует `verify_platform_roots: false`,
    /// иначе платформенный верификатор их не увидит. Пиннинг остаётся обязательным.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
}

/// base64url (без паддинга) от SHA-256 по DER SubjectPublicKeyInfo.
pub struct SpkiPin([u8; 32]);

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    /// `None` — писать в кэш-каталог ОС (см. таблицу ниже).
    #[serde(default)]
    pub file: Option<PathBuf>,
}

// Default: level = "warn", file = None — конфиг без секции `log` валиден.
```

`server_url` обязан иметь схему `https`; `http://` отвергается на этапе загрузки. `verify_platform_roots: false` означает «использовать только встроенный набор корней `webpki-roots`», а не «не проверять цепочку»: отключить проверку сертификата через конфиг нельзя (см. `hcl-vault-client`). `ca_file` добавляет PEM-корни частного CA к встроенному набору и допустим только вместе с `verify_platform_roots: false`; пин SPKI всё равно проверяется после валидации цепочки.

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

## Vault-файлы: создание, права, ротация без открытых файлов на диске

- Формат контейнера — `hcl-crypto-protocol` (44-байтный заголовок `HCL1` с открытыми аутентифицированными полями `direct_count`, `proxy_count`, `generation`). Здесь важна только эксплуатация.
- Чтобы секреты никогда не касались диска VPS в открытом виде, админский CLI **не принимает путь к открытому файлу** — JSON подаётся через `stdin` (`hcl-server vault create --client <id> --stdin`) либо один ключ задаётся интерактивно без эха (`hcl-server vault set --client <id> --proxy OPENAI_API_KEY` или `--direct LOCAL_DB_PASS`).
- Запись выполняется атомарно (`tmp` в том же каталоге + `fsync` + `rename`) с правами `0600`.
- Обновление: `hcl-server vault update --client <id> --stdin` (или `vault set`) увеличивает `generation`, пересчитывает `direct_count`/`proxy_count` и меняет `file_salt` и `nonce`. Работающий сервер подхватывает новое содержимое со следующего чтения — кеша расшифрованного vault нет.
- Параллельная запись: CLI берёт эксклюзивную блокировку файла (`fs2`), сервер — разделяемую на время чтения; конфликт даёт `vault_busy` и ненулевой код CLI.
- Путь берётся только из профиля; сервер не конструирует имена файлов сам, чтобы не появилось скрытого соглашения, расходящегося с конфигом.

## Токены аутентификации и прокси-лизы

- Формат `auth_token`: `hcl_v1_` + base64url (без паддинга) от 32 случайных байт — 43 символа, 256 бит энтропии.
- Формат `lease_token`: `hcl_lease_` + base64url (без паддинга) от 32 случайных байт — выдаётся сервером при одобрении сессии и живёт только в RAM (`LeaseStore`).
- Генерация `auth_token`: `hcl-server token new --client <id>`. Открытый токен печатается в `stdout` администраторской команды **один раз**, а в `stderr` — готовая строка `blake3$<hex>` для вставки в `server.yaml`.
- Хранение на сервере: только `auth_token_hash` (`blake3$<hex>` от `BLAKE3("hcl/v1/auth-token\0" || token)`).
- Отзыв: удалить профиль, выставить `enabled: false` или заменить `auth_token_hash`. При перезагрузке конфига сервер перестаёт принимать старый `auth_token` **и немедленно удаляет все активные `lease_token` этого профиля из `LeaseStore`**, а для точечного отзыва одной сессии без смены конфига используется кнопка «🛑 Закрыть доступ» в Telegram.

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
| `version` ∈ `1..=2` | `exit 2` с указанием поля |
| `model_catalog` и `models_source` только при `version: 2` | `exit 2` с путём поля и `requires version 2` |
| `model_catalog`: уникальные `id`, известный `route`, `context_length > 0`, `max_output_tokens <= context_length`, `default_model` ∈ `models[].id`, `thinking.supported` ⊆ `{none} ∪ уровни` без дублей, `thinking.default` ∈ `supported` | `exit 2` с путём `clients[i].model_catalog.models[j].<поле>` |
| `models_source: catalog\|merge` требует `GET` в `allowed_methods` и хотя бы одну модель каталога с этим `route` | `exit 2` с путём `clients[i].proxy_routes.<name>.models_source` |
| `client_id` уникален и соответствует regex | `exit 2` |
| `auth_token_hash` парсится как `blake3$<64 hex>` | `exit 2` |
| `vault_file_path` существует, читается, расшифровывается мастер-ключом, а все `proxy_routes.*.secret_key` присутствуют в `proxy_secrets` | `exit 2` (проверка расшифровки и целостности маршрутов на старте) |
| `public_base_url` и все `proxy_routes.*.upstream_url` используют схему `https://` | `exit 2` |
| `approver_ids` непуст | `exit 2` |
| Каждый `shared`-профиль имеет `telegram_shared_bot_token` | `exit 2` |
| Два профиля не используют один `vault_file_path` | `exit 2` |
| TTL и `max_pending_sessions` в допустимом диапазоне | `exit 2` |

Ошибки валидации печатаются в `stderr` как список «путь в YAML → причина», без содержимого полей, помеченных секретными.

Клиент валидирует `vault.yaml` самостоятельно (код `2`): `https://` и непустые `pin_sha256`; `poll_interval_ms` в `250..=5000`; `timeout_ms > 0`; при наличии секции `broker` — платформенный вид `socket` (named pipe `\\.\pipe\...` на Windows, абсолютный путь на POSIX), `renew_before_seconds` в `60..=3600`, `lease_check_seconds` в `5..=60`.

## Перезагрузка конфигурации

Сервер опрашивает `mtime` файла раз в 5 секунд. Изменение применяется атомарно: новый `Arc<ClientRegistry>` подменяет старый, активные сессии продолжают работать со своей уже созданной записью (они держат `client_id`, `sk_s` и `approval_ref`, а не ссылку на профиль).

Не перезагружаются (требуется рестарт, в лог пишется `warn`): `bind`, `tls`, `telegram_shared_bot_token`, лимиты частоты. Перезагружаются: список профилей, `auth_token_hash`, `enabled`, `approver_ids`, `allowed_cidrs`, `vault_file_path`, `session_ttl_seconds`, `max_pending_sessions`, `model_catalog`.

Каталог моделей — чистые метаданные: его правка (новый `id`, окно, уровни
thinking) видна следующему же запросу `GET /api/v1/models` или
`GET <path_prefix>models` и **не отзывает лизы**, потому что `proxy_routes` при
этом не меняются. Смена `models_source` меняет `proxy_routes` и лизы этого
клиента отзывает (как любое другое изменение маршрутов).

Удаление профиля, у которого есть `pending`-сессия, отменяет сессию и освобождает слот. Сообщение в Telegram **не редактируется**: кнопки остаются, а нажатие по ним получает `session_not_found`. Это известное ограничение текущей реализации, а не обещание «сообщение исчезнет».
