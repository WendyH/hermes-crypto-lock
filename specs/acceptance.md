---
id: hcl-acceptance
type: acceptance-criteria
title: Критерии приёмки Hermes Crypto Lock
status: active
parent: hcl-goal
depends-on: [hcl-goal, hcl-architecture, hcl-crypto-protocol, hcl-api-contract]
tags: [acceptance, traceability, tests]
---

# Критерии приёмки

Каждый критерий — проверяемое утверждение с идентификатором. Колонка «Проверка» называет
существующий тест либо `план: <имя>` для ещё не написанного. `частично` означает, что покрыта
только часть утверждения.

Правило: изменение поведения обновляет соответствующий AC и его тест в том же изменении.
Релиз невозможен, пока есть AC со статусом `нет` в блоке P0.

## Изоляция тенантов и конфигурация

| ID | Критерий | Проверка | Статус |
| --- | --- | --- | --- |
| AC-01 | Сервер не стартует с невалидным конфигом: дубли `client_id`, несуществующий vault, отсутствующий proxy-секрет, пустой `approver_ids` | `valid_server_config_passes`, `missing_proxy_secret_fails`, `duplicate_client_id_fails` | покрыт |
| AC-02 | `shared`-профиль без общего bot token отвергается; `dedicated` без своего токена — тоже | `shared_routing_requires_shared_bot` (только `shared`; `dedicated` проверяется валидацией конфига, отдельного теста нет) | частично |
| AC-03 | Клиентский конфиг требует `https://` и непустой список пинов | `client_config_requires_https_and_pins` | покрыт |
| AC-04 | Vault одного `client_id` не открывается ключом другого | `a_different_client_id_cannot_open_the_vault` | покрыт |
| AC-05 | Подмена счётчиков или `generation` в заголовке `HCL1` ломает аутентификацию | `tampered_header_count_fails_authentication` | покрыт |
| AC-06 | Hot reload отключает профиль и немедленно инвалидирует его активные лизы | `reload_disables_profile_and_revokes_leases` | покрыт |

## Handshake и сессии

| ID | Критерий | Проверка | Статус |
| --- | --- | --- | --- |
| AC-07 | `init` возвращает `202` с `session_id`, `server_public_key`, `kdf.salt`, `expires_at`, `poll_interval_ms` | `full_flow_issues_and_consumes_the_envelope` | покрыт |
| AC-08 | Неизвестный `client_id` и неверный токен неотличимы: одинаковый `401 invalid_credentials` | `unknown_token_is_indistinguishable_from_unknown_client` | покрыт |
| AC-09 | Низкопорядковый `pk_c` отвергается `422 invalid_public_key` | `low_order_public_key_is_rejected` | покрыт |
| AC-10 | Пока сессия `pending`, vault не расшифровывается; в Telegram уходят только счётчики из заголовка | `pending_session_does_not_touch_the_vault` (vault удалён — сессия всё ещё `pending`), `denial_is_visible_and_leaks_nothing`, `the_request_text_carries_counts_but_no_secret_material` | покрыт |
| AC-11 | Отказ approver'а не создаёт payload и не выпускает лиз | `denial_is_visible_and_leaks_nothing` | покрыт |
| AC-11a | Callback из чужого чата или чужого треда не доходит до `DecisionSink`; кнопку может нажать только профильный approver | `rejects_a_callback_from_another_chat`, `rejects_a_callback_from_another_topic_in_the_same_chat`, `accepts_a_callback_from_the_expected_chat_and_thread`, `a_threadless_profile_ignores_the_topic` | покрыт |
| AC-11b | Недоступность канала одобрения деградирует в `503` с `Retry-After` и возвращает зарезервированный слот `pending` | `a_failing_approval_channel_degrades_to_503_and_releases_the_slot` | покрыт |
| AC-12 | `DELETE` идемпотентен и переводит `pending` в `cancelled` | `client_cancel_is_idempotent`, `cancel_where_returns_refs_and_releases_slots` | покрыт |
| AC-13 | Просроченная сессия переходит в `expired`, `sk_s` и payload зануляются | `sweeper_expires_and_releases_pending` | покрыт |
| AC-14 | Повторный `status` до `ack` возвращает тот же зашифрованный конверт | `repeat_status_returns_the_same_envelope_before_ack` | покрыт |
| AC-15 | Два параллельных `status` до `ack` получают один и тот же конверт; после `ack` — `410` | `parallel_status_is_idempotent` | покрыт |
| AC-16 | После `ack` конверт удалён, сессия `consumed`, ответ `410 session_closed` | `full_flow_issues_and_consumes_the_envelope`, `approved_session_keeps_envelope_until_consumed` | покрыт |
| AC-17 | Число одновременных `pending` не превышает `max_pending_sessions` (`409`) | `pending_slots_are_cas_reserved` | покрыт |

## Выдача и криптография

| ID | Критерий | Проверка | Статус |
| --- | --- | --- | --- |
| AC-18 | `direct`-секреты расшифровываются клиентом и попадают в `stdout`; `proxy`-секреты в конверт не попадают | `delivers_a_secret_after_telegram_approval`, `full_flow_issues_and_consumes_the_envelope` | покрыт |
| AC-19 | AAD связывает `client_id`, `session_id`, `pk_c`, `pk_s`, `kdf_salt`; подмена ломает тег | `aad_binds_client_session_and_keys`, `rejects_an_envelope_with_a_foreign_aad` | покрыт |
| AC-20 | KAT X25519 (RFC 7748), HKDF (RFC 5869), AES-GCM (NIST) проходят; тест-вектор общий для клиента и сервера | `x25519_rfc7748_vector_one/two`, `hkdf_rfc5869_test_case_one`, `aes_256_gcm_nist_vector`, `shared_fixture_round_trips` | покрыт |
| AC-21 | Лиз привязан к `client_id`, маршрутам и IP; чужая сессия не опрашивается | `active_lease_checks_ip_and_state`, `unbound_lease_ignores_ip` | покрыт |
| AC-22 | Кнопка «Отозвать» инвалидирует лиз по `approval_ref`; клиент видит `401` | `revoke_by_approval_ref_flips_the_flag`, `revoke_client_only_touches_its_leases` | покрыт |

## Egress Proxy

| ID | Критерий | Проверка | Статус |
| --- | --- | --- | --- |
| AC-23 | Реальный секрет подставляется в `inject_header`; путь и query сохраняются; `lease_token` удаляется | `injects_the_secret_and_preserves_path_and_query` | покрыт |
| AC-24 | Чужой IP, истёкший лиз и путь вне `path_prefix` отвергаются | `rejects_wrong_ip_expired_lease_and_bad_paths` | покрыт |
| AC-25 | Неизвестный маршрут отвергается `403 route_not_allowed` | `unknown_route_is_rejected` | покрыт |
| AC-26 | Отзыв во время SSE-стрима закрывает поток | `revoked_lease_resets_an_open_stream` | покрыт |
| AC-27 | Лимит `proxy_per_minute_per_lease` соблюдается, `429` содержит `Retry-After` | `allows_up_to_the_limit_then_reports_retry` | покрыт |

## Каталог моделей

| ID | Критерий | Проверка | Статус |
| --- | --- | --- | --- |
| AC-54 | `version: 1` продолжает грузиться без изменений; `version: 2` с валидным каталогом проходит; каталог или `models_source` в `version: 1` — `exit 2` с путём поля | `valid_server_config_passes`, `catalog_config_passes_on_version_two`, `catalog_requires_version_two`, `models_source_requires_get_and_version_two` | покрыт |
| AC-55 | Каталог валидируется строго: дубль `id`, несуществующий `route`, `context_length = 0`, `max_output_tokens > context_length`, `default_model` вне каталога | `catalog_rejects_duplicate_id`, `catalog_requires_known_route`, `catalog_rejects_zero_context_length`, `catalog_rejects_oversized_output_window`, `catalog_default_model_must_exist` | покрыт |
| AC-56 | Словарь thinking — словарь Hermes: незнакомый уровень и `thinking.default` вне `supported` — ошибка конфигурации | `catalog_rejects_unknown_effort`, `catalog_thinking_default_must_be_supported` | покрыт |
| AC-57 | Документированная в §5 формы YAML (все ключи каталога и `models_source`) разбирается и валидируется | `catalog_yaml_matches_the_documented_shape` | покрыт |
| AC-58 | `models_source: catalog\|merge` требует `GET` в `allowed_methods` и модель каталога с этим маршрутом | `models_source_catalog_requires_a_catalog_entry_for_the_route`, `models_source_requires_get_and_version_two` | покрыт |
| AC-59 | `GET /api/v1/models` требует действующий лиз: без токена и с чужим/отозванным лизом — `401`, с чужого IP — `403` | `catalog_models_endpoint_requires_lease` | покрыт |
| AC-60 | Ответ каталога содержит модели клиента (id, `context_length`, capabilities, thinking, `base_url` маршрутов) и не содержит ни секрета vault, ни `lease_token`; то же верно для строк лога | `catalog_models_endpoint_returns_the_client_catalog`, `catalog_answers_and_logs_carry_no_secret_material` | покрыт |
| AC-61 | Каталог изолирован по `client_id`: лиз одного тенанта не показывает модели другого | `catalog_models_endpoint_isolates_tenants` | покрыт |
| AC-62 | `GET <path_prefix>models` при `models_source: catalog` отвечает каталогом локально (только модели этого маршрута) | `catalog_models_path_is_served_locally` | покрыт |
| AC-63 | При `models_source: upstream` (по умолчанию и для v1-конфигов) открытие списка и обычные вызовы проксируются как раньше | `upstream_models_source_still_proxies`, `proxied_calls_are_unchanged_next_to_the_catalog` | покрыт |
| AC-64 | `models_source: merge` отдаёт модели каталога и дополнительные модели upstream; при недоступном upstream деградирует в каталог, не в ошибку | `merge_models_source_combines_catalog_and_upstream`, `merge_degrades_to_the_catalog_when_the_upstream_fails` | покрыт |
| AC-65 | Клиент без каталога получает `200` с пустым `models`, `reject_unknown_models: false` и списком маршрутов — «каталога ещё нет», а не ошибку | `catalog_models_endpoint_without_a_catalog_is_empty_but_valid` | покрыт |
| AC-66 | `GET /catalog` по IPC возвращает документ каталога через живой лиз брокера; ни `lease_token`, ни секрет vault в ответе не появляются, а прежние запросы (`token`/`secrets`/`health`/`activity`) не изменились | `test_catalog_returns_the_document`, `test_the_four_existing_requests_are_unchanged`, `the_broker_answers_get_catalog_with_the_servers_document` | покрыт |
| AC-67 | Неизвестная команда IPC и сломанный ответ остаются явной ошибкой (`BrokerRejected`/`ProtocolError`), а версия протокола по-прежнему сверяется | `test_an_unknown_command_stays_an_explicit_rejection`, `test_catalog_rejects_a_malformed_answer`, `test_a_version_mismatch_is_a_protocol_error` | покрыт |
| AC-68 | `--write-hermes-config` сохраняет незнакомые ключи и чужие блоки Hermes-конфига, не переписывает выбор модели человека и пишет `key_cmd` в задокументированном виде (`--token --route <route> --config <vault.yaml>`), не записывая секретов | `generator_preserves_unknown_keys`, `generator_writes_the_documented_key_cmd`, `the_generator_projects_the_catalog_through_the_broker` | покрыт |
| AC-69 | Повторный запуск генератора не меняет файл ни на байт (в том числе с CRLF); `--dry-run` не пишет и печатает diff | `generator_is_idempotent`, `generator_dry_run_does_not_write`, `generator_keeps_the_files_line_endings` | покрыт |
| AC-70 | Устаревшие записи, созданные генератором (провайдер исчезнувшего маршрута, модель, выбывшая из каталога), вычищаются без мусора; выбор модели следует за переименованием ключа | `generator_prunes_stale_entries` | покрыт |
| AC-71 | Уровни thinking берутся из `thinking.supported` сервера и фильтруются словарём Hermes: неизвестный уровень не попадает в файл; без `--pin-thinking` per-model overrides не пишутся, чтобы `/reasoning` продолжал работать | `generator_maps_thinking_levels` | покрыт |

| AC-72 | Запрос с моделью из каталога уходит на upstream с телом без изменений; при явном `upstream_model` подменяются только байты поля `model` | `model_in_catalog_passes`, `upstream_model_rewrite`, `finds_the_top_level_model_value`, `a_rewrite_touches_only_the_model_bytes` | покрыт |
| AC-73 | Запрос с моделью вне каталога получает `400 model_not_in_catalog` за один ход и не достигает upstream; счётчик отклонений доступен на `/metrics` | `model_not_in_catalog_rejects`, `metrics_are_exposed_on_the_metrics_endpoint` | покрыт |
| AC-74 | Fail-open: тело больше `max_inspect_bytes`, не-JSON и тело без поля `model` проходят без проверки, с меткой причины в `hcl_catalog_validation_skipped_total` | `oversized_body_fails_open`, `a_non_json_body_is_forwarded_uninspected`, `a_body_without_a_model_field_is_forwarded` | покрыт |
| AC-75 | Слепой маршрут (без каталога или `reject_unknown_models: false`) не изменился; SSE-поток проходит целиком, лиз по-прежнему обязателен | `blind_route_unchanged`, `sse_stream_passes_through` | покрыт |
| AC-76 | Проверке подлежат только методы с телом и только JSON `Content-Type`; `0` в `max_inspect_bytes` отключает инспекцию | `only_methods_with_a_body_are_inspected`, `content_type_detection_is_strict` | покрыт |

## Контракт клиента

| ID | Критерий | Проверка | Статус |
| --- | --- | --- | --- |
| AC-28 | При успехе `stdout` — ровно один компактный JSON с завершающим `\n` | `renders_one_compact_line_with_a_single_newline` | покрыт |
| AC-29 | При любой ошибке `stdout` пуст, причина в `stderr` | `a_missing_config_exits_three_with_empty_stdout`, `invalid_yaml_exits_two_with_empty_stdout`, `a_config_without_pins_exits_two`, `network_failure_keeps_stdout_empty`, `the_token_mode_exits_four_without_a_broker` | покрыт |
| AC-30 | Коды завершения соответствуют таблице `hcl-vault-client` для всех веток | `every_error_maps_to_the_documented_exit_code` + подпроцессные тесты кодов `3/4/5` | покрыт |
| AC-31 | `ack` отправляется после `flush` и зануления буфера; ошибка `ack` не меняет код | `ack_failure_does_not_change_the_exit_code_and_logs_stay_clean` (сервер отвечает 500 на `ack`, клиент печатает конверт и выходит `0`) | покрыт |
| AC-32 | Буфер вывода и расшифрованный payload зануляются | `wipes_the_serialized_buffer_on_demand`, `wipes_the_decrypted_payload_on_demand`, `zeroizes_payload_secrets_and_lease_tokens`, `pre_sized_buffer_is_wiped_on_demand` | покрыт |

## TLS и платформа

| ID | Критерий | Проверка | Статус |
| --- | --- | --- | --- |
| AC-33 | Пин SPKI совпадает — соединение разрешено; несовпадение — отказ | `accepts_a_matching_pin`, `rejects_a_mismatched_pin` | покрыт |
| AC-34 | Верный пин при недоверенной цепочке отвергается (пин не заменяет PKI) | `rejects_an_untrusted_chain_even_with_a_matching_pin` | покрыт |
| AC-35 | Ротация: второй пин в списке принимается | `accepts_the_second_pin_during_rotation` | покрыт |
| AC-36 | Клиент собирается и работает на Windows без OpenSSL | CI `windows-latest`: сборка MSVC, `cargo tree` без `openssl`, `dumpbin /dependents` без `libssl`/`libcrypto`. Статический CRT и версия subsystem **не проверяются** | частично |

## Админский CLI и эксплуатация

| ID | Критерий | Проверка | Статус |
| --- | --- | --- | --- |
| AC-37 | `vault create` не перезаписывает существующий файл и увеличивает `generation` при update | `create_never_overwrites_an_existing_vault`, `create_then_update_bumps_generation_and_keeps_secrets` | покрыт |
| AC-38 | Параллельная запись даёт `vault_busy`, файл не повреждается | `a_locked_vault_is_reported_as_busy` | покрыт |
| AC-39 | `vault create --stdin` не оставляет открытый JSON на диске | `vault_create_from_stdin_leaves_no_plaintext` | покрыт |
| AC-40 | `check` возвращает `0` на валидном конфиге и `2` на битом vault | `check_exits_zero_on_a_valid_config_and_two_on_a_broken_vault`; вручную: `check` на копии `deploy/server.example.yaml` → `0` с валидными vault, `2` для отсутствующего, обрезанного и зашифрованного чужим ключом контейнера | покрыт |
| AC-40a | Vault-файл после создания и перезаписи читаем только владельцем (`0600`, POSIX) | `the_rewritten_vault_is_readable_only_by_its_owner` | покрыт |

## Интеграция с Hermes Agent

| ID | Критерий | Проверка | Статус |
| --- | --- | --- | --- |
| AC-44 | `--token` при живом broker'е печатает ровно `{"access_token","expires_in"}` | `the_token_mode_prints_only_the_key_cmd_object` | покрыт |
| AC-45 | `direct`-секреты выдаются ровно один раз, не попадают в ответы token/health и после выдачи зануляются | `secrets_are_handed_out_exactly_once`, `health_reports_routes_and_expiry_but_no_values` | покрыт |
| AC-46 | Отзыв лиза останавливает выдачу токена и `direct`-секретов: `401`/`expired_or_revoked` на прокси сразу, broker — в пределах `lease_check_seconds` | `a_revoked_lease_stops_issuing_tokens`, `a_revoked_broker_stops_handing_out_direct_secrets`, `the_token_mode_exits_five_when_the_lease_is_gone`, `a_revoked_lease_reports_expired_or_revoked` | покрыт |
| AC-47 | Отсутствие broker'а — код `4` с пустым `stdout`; несовпадение версии IPC — явная ошибка, а не тихое усечение | `the_token_mode_exits_four_without_a_broker`, `a_version_mismatch_is_an_explicit_error` | покрыт |
| AC-48 | `renew` подменяет лиз без рестарта Hermes; конкурентные `key_cmd` получают один и тот же лиз | `renew_swaps_the_lease_without_restarting_clients`, `concurrent_key_cmds_share_one_lease` | покрыт |
| AC-49 | Статус лиза не раскрывает секреты/тенанта, а использование лиза с чужого IP отвергается `403` | `an_active_lease_reports_its_expiry`, `a_lease_used_from_another_address_is_rejected` | покрыт |
| AC-50 | Hermes secret-source плагин читает `direct`-секреты через тот же IPC | `the_hermes_plugin_reads_direct_secrets_over_the_same_ipc` | покрыт |
| AC-51 | Неответ за окно одобрения считается отказом: новый запрос по таймеру не отправляется | `an_unanswered_request_never_retries_on_its_own` | покрыт |
| AC-52 | После истечения лиз открывает ровно одну новую сессию по `POST /activity`; пока она ждёт ответа, повторные сигналы вторую не создают | `an_expired_lease_asks_again_only_after_a_new_chat_message`, `activity_while_an_approval_is_pending_does_not_open_a_second_session` | покрыт |
| AC-53 | Отзыв до `expires_at` — «липкий» отказ; снимается только ручным `renew` | `an_early_revoke_is_sticky_even_on_chat_activity` | покрыт |

## Нефункциональные

| ID | Критерий | Проверка | Статус |
| --- | --- | --- | --- |
| AC-41 | Ни один лог не содержит значений секретов, токенов и ключей | `logs_never_contain_secret_values`, `ack_failure_does_not_change_the_exit_code_and_logs_stay_clean` | покрыт |
| AC-42 | Отзыв лиза закрывает открытый поток; точное время не измеряется | `revoked_lease_resets_an_open_stream` | покрыт |
| AC-43 | От нажатия «Одобрить» до записи в `stdout` — без ошибок и с кодом 0; точное время не измеряется | `ack_failure_does_not_change_the_exit_code_and_logs_stay_clean` | частично |

## Definition of Done для релиза v1

1. Ни один AC блока P0 (AC-01…AC-40a) не имеет статуса `нет`; пункты со статусом `частично` перечислены в `docs/internal/acceptance.md` и не выдаются за проверенные.
2. `cargo test --workspace`, `cargo clippy -D warnings`, `cargo fmt --check` — зелёные на Windows и Linux.
3. `scripts/validate_specs.py` — зелёный.
4. `cargo audit` не находит уязвимостей в зависимостях.
5. `hcl-server check` проходит на эталонном конфиге; протестирован полный цикл с реальным Telegram-ботом.

   `check` проверен на копии `deploy/server.example.yaml` во всех четырёх ветках (валидные vault, отсутствующий, обрезанный, чужой мастер-ключ). Полный цикл с реальным Telegram-ботом выполнен на рабочем стенде автора (Hermes Agent работает на этом решении); воспроизводимого лога в репозитории нет, поэтому CI его не проверяет.
