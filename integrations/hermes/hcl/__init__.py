"""Hermes secret-source plugin backed by the HCL lease broker.

Hermes configures it as::

    plugins:
      enabled: [hcl]
    secrets:
      hcl:
        enabled: true
        socket: '\\\\.\\pipe\\hcl-hermes'   # POSIX: /run/hermes-crypto-lock/broker.sock

The source is ``bulk``: the broker hands over the tenant's ``direct`` secrets
exactly once. It never writes ``os.environ`` itself — the orchestrator owns
precedence, provenance and application.

The plugin also registers a ``post_gateway_admission`` hook: every admitted
chat message is reported to the broker. After a request goes unanswered, that
signal is what allows exactly one new approval, so an empty approval window
never turns into a Telegram retry loop.
"""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from agent.secret_sources.base import (
    ErrorKind,
    FetchResult,
    SecretSource,
)

from . import commands
from .broker import (
    DEFAULT_SOCKET,
    BrokerRejected,
    BrokerUnavailable,
    ProtocolError,
    activity as broker_activity,
    discovery,
    fetch as broker_fetch,
    hcl_dir,
    last_error,
    platform_secret as broker_platform_secret,
)

LOGGER = logging.getLogger("hermes.secrets.hcl")

# Replies are sent instead of the agent turn when the broker has no usable
# lease. Hermes consumes the user's message in this path, so the text says so
# explicitly instead of pretending the turn will resume by itself.
_ACTIVITY_REPLIES = {
    "requested": (
        "🔐 Доступ к ключам истёк. Запрос на продление отправлен в Telegram — "
        "подтвердите его.\n"
        "Ваше сообщение в модель не ушло: после подтверждения отправьте его ещё раз."
    ),
    "pending": (
        "⏳ Ждём подтверждения доступа в Telegram. Это сообщение в модель не ушло; "
        "после подтверждения отправьте его ещё раз."
    ),
    "denied": (
        "⛔ Доступ к ключам не выдан. На хосте выполните `hcl renew` "
        "(или перезапустите брокер)."
    ),
    "unanswered": (
        "⌛ Окно подтверждения закрылось без ответа. На хосте выполните `hcl renew` — "
        "или пришлите новое сообщение: это откроет один новый запрос."
    ),
}


def _socket_from_config() -> Optional[str]:
    """The socket from Hermes' ``secrets.hcl`` block, if the config is readable."""
    try:
        from hermes_cli.config import load_config_readonly

        config = load_config_readonly() or {}
        value = ((config.get("secrets") or {}).get("hcl") or {}).get("socket")
        if isinstance(value, str) and value.strip():
            return value
    except Exception:  # noqa: BLE001 - a plugin must never break config loading
        return None
    return None


def _resolve_socket(ctx: Any) -> str:
    try:
        value = ctx.get_config("socket")
        if isinstance(value, str) and value.strip():
            return value
    except Exception:  # noqa: BLE001 - best effort; the source config may be enough
        pass
    discovered = discovery().get("pipe")
    return (
        (discovered if isinstance(discovered, str) and discovered else None)
        or _socket_from_config()
        or os.environ.get("HCL_BROKER_SOCKET")
        or DEFAULT_SOCKET
    )


def _report_activity(socket_path: str) -> str:
    return broker_activity(socket_path=socket_path, timeout=2.0)


def _configured_socket(cfg: dict) -> str | None:
    """``secrets.hcl.socket`` when set: an explicit setting must beat the
    discovery record, which may describe another broker on the same host."""
    raw = (cfg or {}).get("socket") if isinstance(cfg, dict) else None
    value = str(raw).strip() if raw is not None else ""
    return value or None


def _platform_names(cfg: dict) -> List[str]:
    """``platform`` from ``secrets.hcl``: a list, or a comma-separated string."""
    raw = (cfg or {}).get("platform") if isinstance(cfg, dict) else None
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = [part.strip() for part in raw.split(",")]
    if not isinstance(raw, (list, tuple)):
        return []
    return [str(name).strip() for name in raw if str(name).strip()]


class HclSecretSource(SecretSource):
    name = "hcl"
    label = "HCL Broker"
    shape = "bulk"
    override_existing_default = True
    remediation_hints = {
        ErrorKind.NETWORK: (
            "The HCL broker is not reachable. On the host run `hcl token --ensure` "
            "(starts it) or `hcl doctor --fix`, then check `hcl status --json`."
        ),
        ErrorKind.INTERNAL: (
            "Update hcl and the Hermes hcl plugin together; IPC versions must match."
        ),
        ErrorKind.AUTH_EXPIRED: (
            "Approve the pending request in Telegram, or run `hcl renew` on the host."
        ),
    }

    def fetch(self, cfg: dict, home_path: Path) -> FetchResult:
        result = FetchResult()
        config = cfg if isinstance(cfg, dict) else {}
        try:
            secrets = broker_fetch(config=config, socket_path=_configured_socket(config))
        except BrokerUnavailable as exc:
            return result.fail(f"HCL broker is unreachable: {exc}", ErrorKind.NETWORK)
        except ProtocolError as exc:
            return result.fail(f"HCL broker IPC error: {exc}", ErrorKind.INTERNAL)
        except BrokerRejected as exc:
            return result.fail(
                f"HCL broker refused the request: {exc}", ErrorKind.AUTH_EXPIRED
            )
        except Exception as exc:  # contract: fetch() must never raise
            return result.fail(f"HCL plugin failed: {exc}", ErrorKind.INTERNAL)

        values: Dict[str, str] = {str(k): str(v) for k, v in secrets.items()}
        # An empty mapping is normal after the one-shot delivery, not an error.
        # Startup credentials are read separately: the broker keeps them for the
        # whole lease, so a gateway restart does not need a new approval.
        for name in _platform_names(config):
            try:
                values[name] = broker_platform_secret(
                    name, config=config, socket_path=_configured_socket(config)
                )
            except BrokerRejected as exc:
                # Not listed in client.toml, or the lease did not deliver it.
                result.warnings.append(f"{name}: {exc}")
            except (BrokerUnavailable, ProtocolError, OSError) as exc:
                # The broker answered moments ago; a mid-fetch failure means it
                # is gone. Keep the direct secrets and say what is missing.
                result.warnings.append(f"{name}: {exc}")
        result.secrets = values
        return result

    def fetch_timeout_seconds(self, cfg: dict) -> float:
        config = cfg if isinstance(cfg, dict) else {}
        raw = config.get("timeout_seconds", 10)
        try:
            value = float(raw)
        except (TypeError, ValueError):
            return 10.0
        return value if value > 0 else 10.0

    def config_schema(self) -> dict:
        return {
            "enabled": {"description": "Enable the HCL broker secret source", "default": False},
            "socket": {
                "description": "Broker named pipe (Windows) or Unix socket path",
                "default": None,
            },
            "override_existing": {
                "description": "Let broker values replace vars already in the environment",
                "default": True,
            },
            "timeout_seconds": {
                "description": "Wall-clock budget for one broker fetch",
                "default": 10,
            },
            "platform": {
                "description": (
                    "Direct-secret names the broker keeps readable for the whole "
                    "lease (startup credentials such as TELEGRAM_BOT_TOKEN)"
                ),
                "default": [],
            },
        }


def register(ctx: Any) -> None:
    ctx.register_secret_source(HclSecretSource())
    try:
        ctx.register_hook("post_gateway_admission", _activity_hook(ctx))
    except Exception as exc:  # noqa: BLE001 - older Hermes without this hook
        LOGGER.warning("HCL chat activity hook is unavailable: %s", exc)
    try:
        ctx.register_command(
            "hcl",
            _command,
            description="HCL: состояние лиза, диагностика и продление",
            args_hint="status|doctor|renew|logs",
        )
    except Exception as exc:  # noqa: BLE001 - older Hermes without plugin commands
        LOGGER.warning("HCL chat commands are unavailable: %s", exc)


async def _command(raw_args: str) -> str:
    """`/hcl status|doctor|renew|logs` from the chat.

    The handler shells out to the installed `hcl`, so it runs in a worker
    thread: `doctor` alone may take a few seconds, and the gateway loop must
    keep serving other chats meanwhile.
    """
    return await asyncio.to_thread(commands.handle, raw_args, binary=_hcl_binary())


def _activity_hook(ctx: Any):
    """Build the ``post_gateway_admission`` callback.

    Runs the blocking IPC call off the event loop. The broker is a local
    process; when it is dead the hook runs `hcl token --ensure` once, which
    starts it, and only then reports the real state. Anything that still fails
    becomes an actionable message — never a silent fail-open into a provider
    call that has no key.
    """

    async def hook(**_kwargs: Any) -> Optional[dict[str, str]]:
        socket_path = _resolve_socket(ctx)
        state = await _activity(socket_path)
        detail = ""
        if state is None:
            LOGGER.warning("HCL broker did not answer; trying `hcl token --ensure`")
            started, detail = await asyncio.to_thread(_ensure_broker)
            if started:
                # The broker writes broker.json on start; re-resolve so a host
                # with no explicit `secrets.hcl.socket` finds the new pipe.
                socket_path = _resolve_socket(ctx)
                state = await _activity(socket_path)
            if state is None:
                return {"action": "handled", "reply": _broker_failure_reply(detail)}
            LOGGER.info("HCL broker was started by the preflight")

        reply = _ACTIVITY_REPLIES.get(state)
        if reply is None:
            return None
        return {"action": "handled", "reply": reply}

    return hook


async def _activity(socket_path: str) -> Optional[str]:
    """One activity report, with a hard 2 s budget. ``None`` on any failure."""
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_report_activity, socket_path), timeout=2.0
        )
    except asyncio.TimeoutError:
        LOGGER.warning("HCL broker did not answer the activity signal in time")
        return None
    except (BrokerUnavailable, BrokerRejected, ProtocolError, OSError) as err:
        LOGGER.warning("HCL activity signal failed: %s", err)
        return None
    except Exception as err:  # noqa: BLE001 - never break the chat turn
        LOGGER.warning("HCL activity signal failed: %s", err)
        return None


def _hcl_binary() -> Optional[str]:
    """Locate `hcl` for the preflight: env, discovery record, PATH, install dir."""
    candidates = []
    explicit = os.environ.get("HCL_BIN")
    if explicit:
        candidates.append(explicit)
    record = discovery()
    binary = record.get("binary")
    if isinstance(binary, str) and binary:
        candidates.append(binary)
    found = shutil.which("hcl") or shutil.which("hcl.exe")
    if found:
        candidates.append(found)
    directory = hcl_dir()
    if directory is not None:
        candidates.append(
            str(directory / "bin" / ("hcl.exe" if os.name == "nt" else "hcl"))
        )
    candidates.append(str(Path.home() / ".local" / "bin" / "hcl"))
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    return None


def _ensure_broker() -> tuple[bool, str]:
    """Start a dead broker, then verify. Never prints or logs the token.

    Uses the CLI rather than re-implementing the start logic: `hcl token
    --ensure` owns the budget, the exit code and `last_error.json`.
    """
    binary = _hcl_binary()
    if binary is None:
        return (
            False,
            "hcl не найден: файл удалён или закарантинен (проверьте Defender "
            "и `hcl doctor`).",
        )
    args = [binary, "token", "--ensure", "--wait", "5"]
    record = discovery()
    config = record.get("config")
    if isinstance(config, str) and config:
        args += ["--config", config]
    options: dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "timeout": 8,
    }
    if os.name == "nt":
        options["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    try:
        result = subprocess.run(args, **options)  # noqa: S603 - fixed argv
    except subprocess.TimeoutExpired:
        return False, "`hcl token --ensure` не уложился в 8 секунд."
    except OSError as err:
        return False, f"не удалось запустить hcl: {err}"
    if result.returncode == 0:
        # stdout is the access token; it stays in the child process.
        return True, ""
    lines = [line for line in (result.stderr or "").splitlines() if line.strip()]
    return False, lines[-1] if lines else f"hcl завершился с кодом {result.returncode}."


def _broker_failure_reply(detail: str) -> str:
    error = last_error()
    message = error.get("message")
    if not isinstance(message, str) or not message:
        message = detail
    code = error.get("exit_code")
    suffix = f" (код {code})" if isinstance(code, int) else ""
    lines = [f"🔒 HCL: брокер ключей недоступен{suffix}."]
    if message:
        lines.append(message)
    lines.append("Проверка и починка на хосте: `hcl doctor --fix`.")
    return "\n".join(lines)
