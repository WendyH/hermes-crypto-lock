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
from pathlib import Path
from typing import Any, Dict, Optional

from agent.secret_sources.base import (
    ErrorKind,
    FetchResult,
    SecretSource,
)

from .broker import (
    DEFAULT_SOCKET,
    BrokerRejected,
    BrokerUnavailable,
    ProtocolError,
    activity as broker_activity,
    fetch as broker_fetch,
)

LOGGER = logging.getLogger("hermes.secrets.hcl")

# Replies are sent instead of the agent turn when the broker has no usable
# lease. The user must answer in Telegram, then send the message again.
_ACTIVITY_REPLIES = {
    "requested": (
        "🔐 Срок доступа к ключам истёк. Запрос на новый доступ отправлен "
        "в Telegram — подтвердите его и пришлите сообщение ещё раз."
    ),
    "pending": (
        "⏳ Запрос на доступ уже ждёт подтверждения в Telegram. "
        "Подтвердите его и пришлите сообщение ещё раз."
    ),
    "denied": (
        "⛔ Доступ к ключам не выдан. Новый запрос можно запустить командой "
        "`vault-client --renew` или перезапуском брокера."
    ),
    "unanswered": (
        "⌛ Запрос на доступ остался без ответа, автоматические повторы отключены. "
        "Запустите `vault-client --renew` на хосте, чтобы спросить снова."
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
    return (
        _socket_from_config()
        or os.environ.get("HCL_BROKER_SOCKET")
        or DEFAULT_SOCKET
    )


def _report_activity(socket_path: str) -> str:
    return broker_activity(socket_path=socket_path, timeout=2.0)


class HclSecretSource(SecretSource):
    name = "hcl"
    label = "HCL Broker"
    shape = "bulk"
    override_existing_default = True
    remediation_hints = {
        ErrorKind.NETWORK: (
            "Start `vault-client --broker` under the same account as Hermes and "
            "check secrets.hcl.socket / HCL_BROKER_SOCKET."
        ),
        ErrorKind.INTERNAL: (
            "Update vault-client and the hcl plugin together; IPC versions must match."
        ),
        ErrorKind.AUTH_EXPIRED: (
            "Approve a new lease in Telegram (or restart the broker to renew)."
        ),
    }

    def fetch(self, cfg: dict, home_path: Path) -> FetchResult:
        result = FetchResult()
        config = cfg if isinstance(cfg, dict) else {}
        try:
            secrets = broker_fetch(config=config)
        except BrokerUnavailable as exc:
            return result.fail(f"HCL broker is unreachable: {exc}", ErrorKind.NETWORK)
        except ProtocolError as exc:
            return result.fail(f"HCL broker IPC error: {exc}", ErrorKind.INTERNAL)
        except Exception as exc:  # contract: fetch() must never raise
            return result.fail(f"HCL plugin failed: {exc}", ErrorKind.INTERNAL)

        values: Dict[str, str] = {str(k): str(v) for k, v in secrets.items()}
        # An empty mapping is normal after the one-shot delivery, not an error.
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
        }


def register(ctx: Any) -> None:
    ctx.register_secret_source(HclSecretSource())
    try:
        ctx.register_hook("post_gateway_admission", _activity_hook(ctx))
    except Exception as exc:  # noqa: BLE001 - older Hermes without this hook
        LOGGER.warning("HCL chat activity hook is unavailable: %s", exc)


def _activity_hook(ctx: Any):
    """Build the ``post_gateway_admission`` callback.

    Runs the blocking IPC call off the event loop. Any failure is fail-open:
    the agent turn proceeds exactly as it did before this hook existed.
    """

    async def hook(**_kwargs: Any) -> Optional[dict[str, str]]:
        socket_path = _resolve_socket(ctx)
        try:
            state = await asyncio.wait_for(
                asyncio.to_thread(_report_activity, socket_path), timeout=3.0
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

        reply = _ACTIVITY_REPLIES.get(state)
        if reply is None:
            return None
        return {"action": "handled", "reply": reply}

    return hook
