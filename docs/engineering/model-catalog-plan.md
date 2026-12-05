# Каталог моделей и переключение thinking — план переделки серверной части

Документ планировочный: продакшн-код не меняется. Он фиксирует, как Hermes Agent
настраивает модели, провайдеров и thinking сегодня, какие варианты архитектуры есть
у Hermes Crypto Lock (HCL), и какой из них рекомендуется, в каком порядке и с какими
критериями готовности.

Термины и инварианты системы — в [`architecture.md`](architecture.md) и
[`threat-model.md`](threat-model.md); нормативный конфиг — в
[`specs/configuration.md`](../../specs/configuration.md), wire-контракт — в
[`specs/openapi.yaml`](../../specs/openapi.yaml).

**Статус:** вариант B выполнен полностью: фаза 1 — `7ce02ab`/`7217870`, фаза 2 —
`0c85314`, фаза 3 — `7c8dd0b`. Реализованное поведение описано в
[`specs/configuration.md`](../../specs/configuration.md) и
[`specs/openapi.yaml`](../../specs/openapi.yaml) 1.2.0.

## 1. Что требуется

| # | Требование | Что это значит на практике |
| --- | --- | --- |
| R1 | Полноценный список моделей: много моделей, любая выбираема | Администратор объявляет N моделей на клиента; пользователь видит их в штатном выборе модели Hermes и может выбрать любую |
| R2 | Переключение уровня thinking | Уровни берутся из общего словаря Hermes (`none…ultra`), доступность уровня на модель известна, переключение не требует правки нескольких файлов |
| R3 | Человек в Hermes Agent не теряет функциональность | Смена модели, смена thinking, контекст (окно, автодетект/`context_length`), fallback/auxiliary-модели, `--model` и `/model`, `key_cmd`, пиннинг TLS, лимиты — работают как при обычной настройке Hermes |
| R4 | Серверная настройка моделей похожа на обычную настройку в Hermes | Ключи серверного YAML семантически совпадают с ключами Hermes (`id`, `context_length`, `reasoning`/`reasoning_overrides`, `api_mode`, `base_url`, display name), а не вводят второй словарь понятий |

## 2. Как устроен Hermes Agent сегодня (факты из `~/.hermes/hermes-agent`)

Всё ниже проверено по исходникам Hermes Agent в `/home/wendyh/.hermes/hermes-agent`.

### 2.1 Модель и провайдер: блок `model:`

`cli-config.yaml.example:78–121`:

```yaml
model:
  default: "anthropic/claude-opus-4.6"   # "default" и "model" — синонимы
  provider: "auto"                      # auto|openrouter|anthropic|openai-codex|custom|...
  base_url: "https://openrouter.ai/api/v1"
  # api_key: "..."                      # вместо .env
```

Ключевые свойства (все — из того же файла и кода):

- `provider: "custom"` (алиасы `ollama`, `vllm`, `llamacpp`) означает «любой
  OpenAI-совместимый эндпоинт по `base_url`» (`cli-config.yaml.example:110–113`).
- `model` — это `provider + default`; `parse_model_input()` принимает запись
  `provider:model` и сохраняет `anthropic/claude-3.5-sonnet:beta` как модель,
  потому что левая часть — не имя провайдера (`hermes_cli/models.py:840`).
- `context_length` — полное окно (вход+выход), управляет компрессией истории;
  оставлять незаданным, Hermes автодетектит (`cli-config.yaml.example:140–146`).
- `default_headers` / `extra_headers` — единственный поддерживаемый способ
  подставить заголовки перед шлюзом (`cli-config.yaml.example:156–178`).

### 2.2 Именованные провайдеры: блок `providers:` — это и есть «каталог моделей»

Это самое важное для R4: у Hermes уже есть формат «много эндпоинтов, у каждого
свои модели». `cli-config.yaml.example:180–320`:

```yaml
providers:
  my-proxy:
    base_url: "https://llm.internal.example.com/v1"
    key_env: "MY_PROXY_API_KEY"
    extra_headers: { CF-Access-Client-Id: "xxxx.access" }
    session_affinity_header: x-litellm-session-id
  my-gateway:
    base_url: "https://gateway.example.com/v1"
    api_key: ${MY_GATEWAY_KEY}
    extra_body: { service_tier: priority }
  dbx:                                  # шлюз, маршрутизирующий по семействам моделей:
    base_url: "https://<workspace>.cloud.databricks.com/ai-gateway/mlflow/v1"
    api_mode: chat_completions
    model: databricks-claude-sonnet-4-6 # «модель по умолчанию» этой записи
    key_cmd: "databricks auth token -p MY-PROFILE"
```

Нормализация записи (`hermes_cli/config_providers.py:194–300`) принимает поля
`api`, `api_key`, `key_env`, `key_cmd`, `model`/`default_model`, `api_mode`/`transport`,
`models`, `models_discovered`, `context_length`, `rate_limit_delay`,
`discover_models`, `extra_body`, `extra_headers`, `session_affinity_header`,
`ssl_ca_cert`, `ssl_verify`, `capabilities`, `catalog_provider`, `enabled`.

`models` — это словарь «id модели → её метаданные»; список строк тоже принимается и
конвертируется (`_normalize_provider_models`, `hermes_cli/config_providers.py:160–191`).
Метаданные читаются по маршруту (`base_url`): `_route_model_cfgs`
(`hermes_cli/config_providers.py:428`) отдаёт `models.<model>`, из него берут
`context_length` (`:555–580`) и булевы `capabilities` вроде `reasoning`
(`:596–606`).

`key_cmd` — механизм «короткоживущий токен на каждый запрос»:
контракт — печатать только токен (или JSON с `access_token`), Hermes кэширует до
истечения (`cli-config.yaml.example:251–259`). Именно так HCL отдаёт лиз.

### 2.3 Открытие каталога моделей (discovery)

Три пути, все — `GET {base_url}/models` с `Authorization: Bearer <key>`:

1. `providers.<id>` с `base_url` → `provider_model_ids()` видит «relay»
   (`model.base_url` ≠ канонический хост провайдера) и опрашивает именно relay:
   `_configured_relay_base_url()` → `_relay_model_catalog()`
   (`hermes_cli/models.py:1627`, `:1666`, `:1721–1752`). Комментарий в коде прямо
   фиксирует правило: «a configured `model.base_url` relay is TERMINAL for live
   catalog egress».
2. `provider: "custom"` → `_custom_catalog()` → `fetch_api_models(api_key, base_url)`
   (`hermes_cli/models.py:1460`, `:2516`).
3. Профиль провайдера: `ProviderProfile.fetch_models()` по умолчанию
   `GET {base_url}/models` с Bearer, переопределяется `models_url`
   (`providers/base.py:198`, `:594–639`).

Опрос `/models` умеет печатать токен из `key_cmd`:
`custom_catalog_probe_api_key(..., minted=True)` материализует command-токен
(`hermes_cli/auth_declared_providers.py:95–134`). То есть **пикер `/model` может
сходить через HCL с лизом** — это ключевой факт для варианта B.

Формат ответа — OpenAI-совместимый `{"data":[{"id": ...}]}`
(`probe_api_models`, `hermes_cli/models.py:2298`).

### 2.4 Контекстное окно: автодетект и его граница

Автодетект окна идёт отдельным пробником и читает из `/v1/models` ключи
`context_length` / `max_input_tokens` / `n_ctx`, в конце — `max_tokens`
(`agent/model_metadata.py:823–832`, `:1565–1583`).

**Граница, важная для R3:** метаданные-пробник **не** печатает токен `key_cmd` —
это зафиксировано в контракте (`agent/model_metadata_auth.py:1–10`: «a `key_cmd`
token is never minted for a probe») и в
`agent/model_metadata.py:1632–1636` («a `key_cmd` callable token source, which the
metadata probe never mints (#114967)»). Значит, если ключ берётся только из
`key_cmd` (сегодняшняя схема HCL), запрос `/v1/models` уходит **без**
`Authorization`, получает `401` от HCL, и окно остаётся неизвестным.

Вывод: каталог, отдаваемый через HCL, окно само по себе не починит; **окно должно
приезжать в конфиг клиента** (`model.context_length` или
`providers.<id>.models.<model>.context_length`) — тогда автодетект не нужен.
Либо администратор оставляет `model.api_key` пустым, а `context_length` прописывает
сгенерированный конфиг. Это ограничение — не дефект HCL, а поведение Hermes, и
план обязан его учитывать (см. §6, R3).

### 2.5 Thinking: словарь, конфиг, провод

- Словарь: `VALID_REASONING_EFFORTS = ("minimal","low","medium","high","xhigh","max","ultra")`
  плюс отдельное «выключено» (`hermes_constants.py:1206`); полная лестница
  `EFFORT_LADDER = ("none","minimal","low","medium","high","xhigh","max","ultra")`
  (`agent/reasoning_effort.py:22`).
- Разбор значения: `parse_reasoning_effort()` (`hermes_constants.py:1209–1233`):
  `none/false/disabled` → `{"enabled": False}`; строка из словаря → уровень; словарная
  форма `{enabled: true, effort: "<любая строка>"}` пропускает уровень **дословно**
  (для релеев с собственными тирами вроде `fast`/`thinking`); опечатка в голой строке
  не проходит.
- Конфиг: `agent.reasoning_effort: "medium"` (по умолчанию `medium`) и
  `agent.reasoning_overrides: {"<model>": "<level>"}` — пословные переопределения,
  ключ сопоставляется терпимо (точки↔дефисы, префикс провайдера опционален)
  (`cli-config.yaml.example:1374–1391`).
- Переключение человеком: `/model` содержит отдельный шаг выбора effort — строки
  строятся из `VALID_REASONING_EFFORTS` плюс `none` и «оставить как есть»
  (`hermes_cli/cli_model_switch_mixin.py:292–300`); шаг скрывается только если
  capability модели говорит `reasoning: false` (`:303–309`). `--reasoning <level>`
  применяется после смены модели и переживает пере-резолв конфига (`:311–350`).
- Провод: уровень уходит либо верхнеуровневым `reasoning_effort`, либо в
  `extra_body` (`reasoning`, `thinking: {type: enabled|disabled}`,
  `thinking_config` для Gemini) в зависимости от провайдера/профиля
  (`agent/transports/chat_completions.py:525–560`); перед отправкой уровень
  зажимается на ближайший **более слабый** поддерживаемый
  (`clamp_effort`, `agent/reasoning_effort.py:164–190`).
- У вспомогательных задач свой уровень (`auxiliary.*.reasoning_effort`,
  `cli-config.yaml.example:953–954`).

Следствие для HCL: **thinking — клиентская величина**. Сервер может объявить, какие
уровни модель принимает и в каком виде они уходят, но не должен переписывать тело
запроса (это ломает потоковую передачу и SSE).

### 2.6 Как HCL подключён сегодня

- Сервер — слепой reverse-proxy: один `UpstreamRoute` на маршрут
  (`crates/hcl-config/src/lib.rs:217–236`), секрет подставляется в заголовок
  (`crates/vault-server/src/proxy.rs:119–145`), маршрут выбирается **путём**
  (`/proxy/{route}/{*path}`, `crates/vault-server/src/proxy.rs:45–107`).
- Клиент получает на маршрут `{base_url, lease_token}`
  (`crates/vault-server/src/envelope.rs:143–160`), отсюда документированный
  `.../proxy/openai/v1`.
- Hermes подключается как `providers.<name>` с `base_url` на прокси и
  `key_cmd: vault-client --token --route openai`
  (`specs/hermes-integration.md:88–99`, `docs/admin/install.md:360–370`).
- Второй клиент — OpenCode через loopback-relay
  (`integrations/opencode/hcl-lease-plugin/README.md`), там модели объявлены
  вручную в `providers.hcl.models`.
- Слово `model` в крейтах отсутствует (кроме тестового `tests/proxy_flow.rs`):
  сервер не знает ни каталога, ни допустимых значений `model`, ни thinking.

## 3. Разрыв, который надо закрыть

| # | Сегодня | Последствие |
| --- | --- | --- |
| G1 | Один `upstream_url` на маршрут | Модель другого провайдера = новый маршрут вручную + правка `base_url` в конфиге Hermes |
| G2 | Каталога нет | Нет per-client открытия списка моделей, нет валидации `model`, нет уровней thinking; смысл маршрута — только подстановка секрета |
| G3 | Клиент (плагин/брокер) отдаёт только секреты | Список моделей и thinking живут в конфиге Hermes и не синхронизированы с сервером; клиент «слеп» до первого 4xx от upstream |
| G4 | `key_cmd`-токен не печатается метаданными-пробником | Окно контекста не определяется автоматически; сейчас лечится ручным `context_length` |

## 4. Общая рамка вариантов

Общие для всех вариантов ограничения (нарушать нельзя):

- секреты остаются в vault, в открытом виде — только в RAM `vault-server`;
- одобрение — только человеком в Telegram; лиз и его TTL/IP-привязка не меняются;
- rate limit — те же лимитеры (`limits.*`), плюс, при необходимости, новый ключ с
  дефолтом;
- `/proxy/{route}/{path}` остаётся слепым на уровне тела: никакой перезаписи тела и
  никакой буферизации ответа;
- клиенты `vault-client`, `integrations/hermes`, `integrations/opencode` не ломаются
  ни в одном варианте; миграция — аддитивная и обратимая.

## 5. Варианты

### Вариант A. Слепой прокси + «каталог как декларация маршрута»

Сервер по-прежнему не смотрит в тело. Каталог — это дополнительное, но **пассивное**
описание: у маршрута появляется список моделей, который сервер отдаёт по запросу и
никогда не проверяет.

`deploy/server.example.yaml` (эскиз):

```yaml
version: 2
clients:
  - client_id: "hermes-win-prod-01"
    proxy_routes:
      anthropic:
        upstream_url: "https://api.anthropic.com"
        secret_key: "ANTHROPIC_API_KEY"
        inject_header: "x-api-key"
        inject_format: "{secret}"
        path_prefix: "/v1/"
        allowed_methods: ["GET", "POST"]
        models:                                   # пассивный список, только для чтения
          - id: "claude-opus-4.6"
            display_name: "Claude Opus 4.6"
            context_length: 200000
          - id: "claude-sonnet-4.6"
            context_length: 200000
```

- `specs/openapi.yaml`: + `GET /api/v1/models` (leaseBearer) → плоский список
  маршрутов и их моделей; `info.version` 1.1.0. Прокси-эндпоинт не меняется.
- Выбор модели: как сегодня — `base_url` на маршрут, модель приходит из пикера
  Hermes (источник — либо upstream `/models` через прокси, либо сгенерированный
  конфиг).
- Thinking: сервер только перечисляет `supported` уровни в `GET /api/v1/models`;
  применение — целиком клиентское.
- Approval/lease/rate-limit: без изменений.
- Миграция: чисто аддитивная (новый ключ + новый эндпоинт), `version: 1` живёт.
- Трудоёмкость: ~3–5 человеко-дней.
- Риски: R1 выполняется только если upstream сам отдаёт `/models` (иначе список
  ни на что не влияет); R3/R4 закрываются лишь в той части, где клиент сам читает
  каталог; G1 не решается (модели разных провайдеров остаются разными маршрутами).

### Вариант B. Серверный каталог per-client + discovery клиентом

Сервер получает полноценный каталог моделей клиента и раздаёт его; клиент
проецирует его в штатную настройку Hermes. Прокси остаётся потоковым, но получает
**ограниченную** инспекцию тела: только чтобы понять `model` (и, опционально, чтобы
сверить `reasoning_effort`), без перезаписи.

`deploy/server.example.yaml` (эскиз):

```yaml
version: 2

clients:
  - client_id: "hermes-win-prod-01"
    # ... telegram, approvers, ttl — без изменений ...
    proxy_routes:
      anthropic: { upstream_url: "https://api.anthropic.com", secret_key: "ANTHROPIC_API_KEY",
                   inject_header: "x-api-key", inject_format: "{secret}", path_prefix: "/v1/",
                   allowed_methods: ["GET", "POST"] }
      openai:    { upstream_url: "https://api.openai.com",    secret_key: "OPENAI_API_KEY",
                   inject_header: "Authorization", inject_format: "Bearer {secret}",
                   path_prefix: "/v1/", allowed_methods: ["GET", "POST"] }

    model_catalog:
      label: "HCL"                     # имя провайдера, которое увидит человек (по умолчанию)
      default_model: "claude-opus-4.6"
      reject_unknown_models: true      # false = прежнее слепое поведение для этого клиента
      models:
        - id: "claude-opus-4.6"        # ровно то, что агент кладёт в "model"
          route: anthropic
          upstream_model: "claude-opus-4-6"        # опциональная подмена id для upstream
          display_name: "Claude Opus 4.6"
          api_mode: chat_completions               # chat_completions|anthropic_messages|codex_responses
          context_length: 200000
          max_output_tokens: 32000
          capabilities: { vision: true, tools: true, reasoning: true }
          thinking:
            supported: ["none", "low", "medium", "high", "xhigh", "max"]
            default: "medium"
            wire: "reasoning_effort"               # reasoning_effort|extra_body.reasoning|extra_body.thinking|none
        - id: "gpt-6-sol"
          route: openai
          context_length: 272000
          capabilities: { vision: true, tools: true, reasoning: true }
          thinking: { supported: ["none","low","medium","high","xhigh","max"], wire: "reasoning_effort" }
```

Что меняется:

- `specs/openapi.yaml`: + `GET /api/v1/models` (leaseBearer; отдаёт каталог с
  `context_length`, `capabilities`, `thinking.wire`, `api_mode`, `default_model`);
  + коды ошибок `model_not_in_catalog`, `catalog_unavailable`; в описании
  `/proxy/{route}/{path}` — правило «`model` из тела, если у маршрута есть каталог».
- Опционально (и это главный трюк): `GET /proxy/{route}/<path_prefix>models`
  перехватывается **локально**, если у маршрута есть каталог. Тогда штатный пикер
  Hermes (`_relay_model_catalog` / `_custom_catalog`, §2.3) видит серверный каталог
  без единой строки клиентского кода. `Capabilities`/окно в этом ответе Hermes
  игнорирует (пробник метаданных не печатает `key_cmd`), поэтому окно и уровни всё
  равно приезжают через конфиг — см. ниже.
- Выбор модели: `base_url` указывает на `/proxy/<route>/<path_prefix>` — это
  остаётся «один provider на upstream», ровно как в Hermes-примере с Databricks
  (`cli-config.yaml.example:261–281`), но список моделей и их метаданные приходят от
  сервера, а сервер отвечает `400 model_not_in_catalog` вместо непрозрачного 4xx
  upstream.
- Thinking: сервер объявляет словарь и провод; клиентский bootstrap пишет
  `agent.reasoning_overrides` (per-model) и `providers.<id>.models.<model>.reasoning`.
  Тело не переписывается.
- Approval/lease/rate-limit: без изменений. Тело читается только до
  `max_inspect_bytes` (по умолчанию 64 КиБ) и только для методов с телом; прочитанный
  префикс отдаётся upstream вместе с остатком потока, поэтому SSE-запросы и большие
  мультимодальные тела продолжают работать. Если тело больше лимита — валидация
  пропускается, пишется одна метрика/лог-событие `catalog_validation_skipped`
  (fail-open: HCL не становится узким местом).
- Миграция: `version: 1` и клиенты без `model_catalog` ведут себя как сегодня.
  Новый сервер принимает `version: 1` и `version: 2`; `version: 1` вместе с полями
  каталога — `exit 2` с явным «required for version 1». Обратный даунгрейд на 1.2.0
  с v2-файлом не запустится (`deny_unknown_fields`, `crates/hcl-config/src/lib.rs:95`)
  — это документированное ограничение, а не сюрприз.
- Трудоёмкость: ~10–14 человеко-дней (сервер 6–8: схема+валидация, эндпоинт,
  перехват `/models`, инспекция тела и метрики; клиент 3–4: IPC, генератор конфига,
  документация; тесты/AC 2).
- Риски: инспекция тела — единственное реальное усложнение (нужен аккуратный
  потоковый враппер и тест на SSE); перехват `/models` может удивить, если upstream
  сам отдаёт другой список (решается флагом `models: upstream|catalog|merge`,
  по умолчанию `catalog` только при явном каталоге); каталог — новый объект в
  конфиге, значит нужна строгая валидация (уникальные `id`, существующий `route`,
  `context_length > 0`, `supported ⊆ VALID_REASONING_EFFORTS ∪ {"none"}`).

### Вариант C. Только клиентская сторона

Сервер не меняется вообще. На хосте появляется генератор/мост: администратор
присылает список моделей и маршрутов, скрипт пишет блок `providers:` в конфиг
Hermes, а thinking настраивается там же.

- `specs/openapi.yaml` и `deploy/server.example.yaml`: **без изменений** (маршруты
  по-прежнему один upstream на маршрут).
- Выбор модели: генератор создаёт `providers.hcl-<route>` с `base_url` на прокси,
  `key_cmd` и `models` с `context_length`; thinking — `agent.reasoning_overrides`.
- Approval/lease/rate-limit: без изменений.
- Миграция: нулевая для сервера, но конфиг клиента становится производным от
  файла, который живёт вне сервера, — расходится при любом изменении маршрутов.
- Трудоёмкость: ~3–4 человеко-дня.
- Риски: R4 не выполняется (настройка на сервере ни при чём, второй источник
  правды), G3 сохраняется целиком, R1 ограничен тем, что список моделей никем не
  проверяется.

### Вариант D. Полный шлюз: один эндпоинт, маршрутизация по `model`, переписывание тела

Сервер превращается в OpenAI-совместимый агрегатор: `/v1/chat/completions`,
`/v1/messages`, `/v1/models`; маршрут выбирается по `model` из тела,
`upstream_model` подменяет id, thinking нормализуется на сервере (в т.ч. перевод
уровней Hermes в `extra_body` конкретного вендора).

- `specs/openapi.yaml`: новый набор эндпоинтов `/v1/*` + `GET /api/v1/models`;
  старый `/proxy/{route}/{path}` остаётся для совместимости.
- `deploy/server.example.yaml`: `model_catalog` + `upstreams` (по одному на
  провайдера) вместо per-route секретов; `thinking.map` на модель.
- Approval/lease/rate-limit: сохраняются, но лиз теперь означает «доступ к
  каталогу», а не «доступ к маршруту» — меняется смысл RBAC и текст approval-сообщения.
- Миграция: сложная (двойная поверхность, два пути в одном процессе).
- Трудоёмкость: ~25–35 человеко-дней.
- Риски: переписывание тела ломает потоковую передачу и большие тела; появляется
  второй wire-контракт, который надо поддерживать в актуальном состоянии; thinking-
  трансляция требует таблиц на каждый вендор и быстро устаревает; смысл лиза
  размывается, а вместе с ним — модель безопасности (SSRF-поверхность растёт:
  маршрут теперь определяется содержимым тела).

## 6. Сравнение по требованиям

| Критерий | A (декларация) | B (каталог + discovery) | C (только клиент) | D (шлюз) |
| --- | --- | --- | --- | --- |
| R1 много моделей, любая выбираема | частично: список есть, но источник — upstream | **да**: серверный список, любая модель из него, валидация | частично: список у клиента, сервер не знает | да |
| R2 thinking | частично: сервер только перечисляет | **да**: словарь + провод + per-model уровни; переключение клиентское | да, но только в конфиге клиента | да, включая серверную трансляцию |
| R3 человек ничего не теряет | нет (окно/thinking вручную) | **да** (см. таблицу ниже) | нет (окно вручную, рассинхрон) | да, но ценой обхода/риска на пути запроса |
| R4 серверная настройка ≈ Hermes | частично (только `id`/`context_length`) | **да**: ключи 1:1 с Hermes | нет (настройка не на сервере) | да |
| Совместимость v1 / два клиента | аддитивно | аддитивно, v1 живёт | аддитивно | ломает смысл лизов |
| Риск для модели безопасности | нет | низкий (тело читается, не переписывается) | нет | средний/высокий (маршрут из тела) |
| Трудоёмкость, ч/д | 3–5 | 10–14 | 3–4 | 25–35 |

### Отдельная проверка: «человек в Hermes Agent не теряет функциональность»

| Что делает человек | Как это работает сегодня | Что должно остаться в B |
| --- | --- | --- |
| Смена модели `/model`, `--model`, `hermes model` | пикер опрашивает `{base_url}/models`; список — из провайдера или статический | каталог отдаёт HCL по `GET /proxy/<route>/<prefix>models` (и по `GET /api/v1/models` для сгенерированного конфига); выбор любой модели из каталога проходит прокси |
| Смена thinking `/model --reasoning`, `/reasoning` | `agent.reasoning_effort` + `reasoning_overrides`, шаг пикера из `VALID_REASONING_EFFORTS` | `reasoning_overrides` и `models.<model>.reasoning/default` пишет генератор из `thinking.supported`; шаг пикера не скрывается (`reasoning: true`) |
| Контекст (окно, компрессия) | автодетект по `/v1/models`, иначе `context_length` | `context_length` приходит из каталога **в конфиг** (`providers.<id>.models.<id>.context_length`), потому что метаданные-пробник не печатает `key_cmd` (G4) |
| Auxiliary/fallback модели | отдельные `provider`+`model` пары | генератор пишет `auxiliary.*` только если администратор попросил; иначе поведение по умолчанию |
| Живучесть лиза (8 ч, продление) | `key_cmd` + брокер, ре-attach на 401 | без изменений |
| Отзыв доступа | кнопка в Telegram, стрим рвётся | без изменений |
| Пиннинг TLS / приватный CA | `ssl_ca_cert`/`ssl_verify` в `providers.<id>` | генератор переносит из `vault.yaml` (`tls.ca_file`/`pin_sha256`) как есть |

## 7. Рекомендация

**Вариант B** как основной, с вариантом A в роли нулевого (миграционного) состояния и
без серверной трансляции thinking (это остаётся у Hermes). Вариант D — не сейчас:
он покупает «один эндпоинт» ценой маршрутизации по содержимому тела и второго
wire-контракта, то есть ослабляет главный инвариант HCL (декларативность маршрутов,
`architecture.md`, инвариант 7 и угроза 4).

Почему B: он единственный закрывает G2 и G4 одновременно, при этом формат каталога
**повторяет** формат Hermes (`providers.<id>` + `models.<model>` + `reasoning_overrides`),
а не вводит новый словарь — это прямое выполнение R4. Discovery через штатный
`/models` означает, что клиентский код остаётся тонким: генератор конфига плюс
существующий `key_cmd`-путь.

Ключевые проектные решения (приняты без вопросов, в пользу общности):

1. Каталог живёт **внутри `ClientProfile`**, а не в отдельном файле: hot reload,
   валидация и изоляция по `client_id` уже есть.
2. Каталог ссылается на существующие `proxy_routes`; новых секретов и новых
   vault-структур не появляется.
3. Тело запроса читается ограниченно и не переписывается; при превышении лимита
   валидация пропускается (fail-open) — латентность важнее строгости.
4. Thinking-cловарь — ровно `VALID_REASONING_EFFORTS` плюс `none`; незнакомый уровень
   в конфиге сервера — ошибка конфигурации, а не «пропустим на провод».
5. `id` модели — стабильный пользовательский идентификатор; отличие от upstream
   выражается `upstream_model`, как в OpenCode-примере (`modelID`).
6. `version: 2` вводится как явный маркер, `version: 1` продолжает загружаться.

## 8. План по фазам

### Фаза 1. Каталог как данные (сервер, без инспекции тела) — выполнена

**Сделано:** `7ce02ab` (схема `model_catalog` и `models_source` в `hcl-config`
со строгой валидацией и версионным гейтом) и `7217870` (`GET /api/v1/models`,
локальный ответ на `GET <prefix>models`, метрика `hcl_model_catalog_served_total`).
Статус в спеках и документации — в том же изменении.

- Схема `model_catalog` в `hcl-config` (+валидация: уникальные `id`, существующий
  `route`, `context_length > 0`, `max_output_tokens <= context_length`,
  `default_model ∈ models[].id`, `supported ⊆ {"none"} ∪ VALID_REASONING_EFFORTS`,
  `thinking.default ∈ supported`, `reject_unknown_models` по умолчанию `true`;
  `version: 1` + каталог → `exit 2`).
- `GET /api/v1/models` (leaseBearer) + перехват `GET <prefix>models` по флагу
  `models_source: catalog|upstream|merge` (по умолчанию `upstream` — прежнее
  поведение; `catalog`/`merge` требуют `GET` в `allowed_methods` и модель
  каталога с этим `route`).
- `specs/openapi.yaml` → 1.1.0 (аддитивно), `deploy/server.example.v2.yaml`
  рядом с v1, `specs/configuration.md`, `specs/acceptance.md` (AC-54…AC-64),
  `docs/admin/{install,operations}.md`.
- Отступления от эскиза §5, принятые при реализации (в пользу совместимости):
  `models_source` по умолчанию `upstream`, а не `catalog` — иначе v1-конфиг с
  каталогом молча поменял бы ответ `/models`; пример называется
  `server.example.v2.yaml`, чтобы существующий `server.example.yaml` остался
  байт-в-байт v1 и установщик ничего не менял; `label`/`display_name` допускают
  не-ASCII (только без управляющих символов).
- **Готово, когда:** v1-конфиг грузится без изменений; v2-конфиг с каталогом
  проходит `exit 0`, а с дублем `id` или несуществующим `route` — `exit 2` с
  указанием поля; `GET /api/v1/models` с лизом отдаёт каталог, без лиза — `401`;
  `GET /proxy/<route>/v1/models` возвращает `data[].id` из каталога; тесты
  `valid_server_config_passes` (v1), `catalog_config_passes_on_version_two`,
  `catalog_rejects_duplicate_id`, `catalog_requires_known_route`,
  `catalog_rejects_unknown_effort` и `catalog_models_endpoint_requires_lease`
  зелёные. Всё перечисленное проверено в `7ce02ab` и `7217870`.

### Фаза 2. Проекция в Hermes и переключение thinking — выполнена

**Сделано:** `0c85314` — `vault-client --catalog` и `--write-hermes-config`
(`--dry-run`, `--pin-thinking`, `--hermes-config`), IPC `GET /catalog?v=1`,
генератор `crates/vault-client/src/hermes_config.rs`, stdlib-тесты плагина
(`integrations/hermes/tests/test_broker.py`).

- `vault-client`: `--catalog` печатает документ, `--write-hermes-config` пишет
  `providers.<label>[-<route>]` с `key_cmd`
  (`vault-client --token --route <route> --config <vault.yaml>`), `models.<id>` с
  `context_length`/`max_output_tokens`/`reasoning`/`vision`/`reasoning_levels`, и
  сеет `agent.reasoning_effort` только если в файле его нет.
- IPC: `GET /catalog?v=1` — аддитивно к IPC v1 (версия не меняется), ответ
  собирается broker'ом по его лизу; лимит строки поднят до 256 КиБ, потому что
  каталог крупного клиента не влезает в прежние 64 КиБ.
- Плагин Hermes не меняется: он остаётся источником `direct`-секретов, а
  `broker.py` получил только функцию `catalog()`.
- Отступления от эскиза плана (в пользу совместимости, записано в отчёте):
  провайдер на **маршрут**, а не один `providers.<label>` (`base_url` один на
  запись); `agent.reasoning_overrides` пишутся только по флагу
  `--pin-thinking`, иначе перекрывают `/reasoning` и человек теряет переключение;
  `model` заполняется только в файле без выбранной модели; `wire` — пассивная
  метка `reasoning_wire`, а не `extra_body` (в Hermes `extra_body` один на
  провайдера, а уровни разные у моделей).
- **Готово, когда:** `/model` показывает все модели каталога и выбор любой из них
  проходит прокси; уровни thinking соответствуют `thinking.supported` и
  незнакомый уровень не попадает в файл; окно контекста известно без ручного
  ввода; повторный запуск генератора не меняет файл; `--dry-run` печатает diff и
  ничего не пишет. Проверено тестами `generator_preserves_unknown_keys`,
  `generator_is_idempotent`, `generator_dry_run_does_not_write`,
  `generator_prunes_stale_entries`, `generator_maps_thinking_levels`,
  `generator_writes_the_documented_key_cmd`,
  `the_broker_answers_get_catalog_with_the_servers_document`,
  `the_generator_projects_the_catalog_through_the_broker` и семью
  `integrations/hermes/tests/test_broker.py`.

### Фаза 3. Валидация на пути запроса (диспетчеризация по `model`)

- Ограниченная инспекция тела (`max_inspect_bytes`, только JSON-методы), сверка
  `model` с каталогом → `400 model_not_in_catalog`; `upstream_model` подменяет id
  в теле (перезапись только при явном `upstream_model`, тело пересылается потоком).
- Метрики `catalog_validation_skipped`, `model_not_in_catalog_total`; лог без тел.
- Acceptance-критерии в `specs/acceptance.md` (AC на каталог, discovery, миграцию v1→v2).
- **Готово, когда:** запрос с моделью вне каталога получает `400 model_not_in_catalog`
  (а не 4xx upstream) в пределах 1 запроса; запрос с `upstream_model` уходит с
  подменённым id (проверка на тестовом upstream в `tests/proxy_flow.rs`); SSE-поток
  и тело > `max_inspect_bytes` проходят без изменений и без задержки сверх `p99`;
  отзыв лиза по-прежнему рвёт поток; `git status --short` пуст.
- **Выполнено (`7c8dd0b`):** интеграционные тесты `model_in_catalog_passes`,
  `model_not_in_catalog_rejects`, `oversized_body_fails_open`,
  `upstream_model_rewrite`, `blind_route_unchanged`, `sse_stream_passes_through`,
  `metrics_are_exposed_on_the_metrics_endpoint`,
  `a_non_json_body_is_forwarded_uninspected`,
  `a_body_without_a_model_field_is_forwarded` в `tests/model_inspection.rs` и
  юнит-тесты `inspect.rs`; критерии — AC-72…AC-76 в `specs/acceptance.md`.

## 9. Что сознательно не делается

- Сервер **не** переписывает `reasoning_effort`/`extra_body` и не транслирует уровни
  между вендорами: это клиентская величина Hermes (§2.5) и источник хрупких таблиц.
- Сервер **не** хранит секреты иначе, чем сейчас; каталог не содержит значений.
- Approval-сообщение в Telegram не меняется (счётчики читаются из открытого
  заголовка `HCL1`; добавление «сколько моделей» потребовало бы менять wire-заголовок
  и ломать старых клиентов — отложено).
- Ключ `version: 2` не делает старый `vault-server` совместимым с новым файлом:
  даунгрейд требует сохранить v1-копию конфига (документируется в
  `docs/admin/operations.md`).

## 10. Записанные допущения

Вопросы не задавались; неясности решены в пользу общности:

1. «Полноценный список моделей» = каталог per-client с метаданными, а не глобальный
   реестр: изоляция по `client_id` — существующая единица изоляции.
2. «Переключение thinking» = доступность уровней и их объявление, а не серверный
   перевод: перевод уже есть в Hermes и привязан к профилю провайдера.
3. Окно контекста считается частью каталога (администратор знает его точнее
   автодетекта), потому что метаданные-пробник Hermes не печатает `key_cmd`.
4. OpenCode получает каталог тем же `--catalog`/`--write-...` путём: реле не меняется,
   меняется генератор конфига; это дешевле, чем учить реле читать каталог.
5. `version: 2` предпочтён «молчаливому расширению» `version: 1`: явная ошибка при
   смешении лучше, чем неизвестные поля.
