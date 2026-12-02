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
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

from agent.secret_sources.base import (
    ErrorKind,
    FetchResult,
    SecretSource,
)

from .broker import BrokerUnavailable, ProtocolError, fetch as broker_fetch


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
