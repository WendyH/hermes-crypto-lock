"""IPC client for the HCL lease broker (shared by the Hermes plugin and CLI)."""

from __future__ import annotations

import json
import logging
import os
import sys
from typing import Any, Mapping, Optional

IPC_VERSION = 1
MAX_LINE = 64 * 1024

LOGGER = logging.getLogger("hermes.secrets.hcl")

DEFAULT_SOCKET = (
    r"\\.\pipe\hcl-hermes"
    if os.name == "nt"
    else "/run/hermes-crypto-lock/broker.sock"
)


class BrokerUnavailable(RuntimeError):
    """The broker is not reachable or answered with an error."""


class ProtocolError(RuntimeError):
    """The broker speaks a different IPC version or a malformed response."""


def _read_line(reader: Any) -> bytes:
    line = reader.readline(MAX_LINE)
    if not line:
        raise BrokerUnavailable("broker closed the connection")
    return line


def _request_pipe(path: str, request: str) -> str:
    try:
        handle = open(path, "r+b", buffering=0)  # noqa: SIM115 - closed below
    except OSError as err:
        raise BrokerUnavailable(f"cannot open `{path}`: {err}") from err
    try:
        handle.write(request.encode("utf-8") + b"\n")
        return _read_line(handle).decode("utf-8")
    except OSError as err:
        raise BrokerUnavailable(f"named pipe I/O failed: {err}") from err
    finally:
        handle.close()


def _request_socket(path: str, request: str, timeout: float) -> str:
    import socket

    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.settimeout(timeout)
    try:
        connection.connect(path)
        connection.sendall(request.encode("utf-8") + b"\n")
        buffer = bytearray()
        while b"\n" not in buffer:
            chunk = connection.recv(4096)
            if not chunk:
                break
            buffer.extend(chunk)
            if len(buffer) > MAX_LINE:
                raise ProtocolError("broker response is too long")
        if not buffer:
            raise BrokerUnavailable("broker closed the connection")
        return bytes(buffer).split(b"\n", 1)[0].decode("utf-8")
    except OSError as err:
        raise BrokerUnavailable(f"unix socket I/O failed: {err}") from err
    finally:
        connection.close()


def request(socket_path: str, line: str, timeout: float = 5.0) -> dict:
    """Sends one IPC request and returns the parsed JSON response."""
    raw = (
        _request_pipe(socket_path, line)
        if os.name == "nt"
        else _request_socket(socket_path, line, timeout)
    )
    try:
        response = json.loads(raw)
    except ValueError as err:
        raise ProtocolError(f"broker answered with invalid JSON: {err}") from err
    if not isinstance(response, dict):
        raise ProtocolError("broker answered with a non-object JSON")
    if response.get("v") != IPC_VERSION:
        raise ProtocolError(
            f"broker speaks IPC v{response.get('v')!r}, plugin expects v{IPC_VERSION}"
        )
    return response


def fetch(
    config: Optional[Mapping[str, Any]] = None,
    socket_path: Optional[str] = None,
) -> dict[str, str]:
    """Returns the tenant's ``direct`` secrets (possibly empty)."""
    path = (
        socket_path
        or (config or {}).get("socket")
        or os.environ.get("HCL_BROKER_SOCKET")
        or DEFAULT_SOCKET
    )
    try:
        response = request(str(path), f"GET /secrets?v={IPC_VERSION}")
    except (BrokerUnavailable, ProtocolError) as err:
        LOGGER.warning("HCL broker is unavailable: %s", err)
        return {}
    if "error" in response:
        error = response["error"] if isinstance(response["error"], dict) else {}
        LOGGER.warning(
            "HCL broker refused the request: %s", error.get("code", "unknown")
        )
        return {}
    secrets = response.get("secrets") or {}
    if not isinstance(secrets, dict):
        LOGGER.warning("HCL broker returned a malformed secrets object")
        return {}
    return {str(key): str(value) for key, value in secrets.items()}


def main(argv: Optional[list[str]] = None) -> int:
    import argparse

    argv = list(sys.argv if argv is None else argv)
    parser = argparse.ArgumentParser(
        description="Read direct secrets from a running HCL broker"
    )
    parser.add_argument("--socket", help="broker socket or named pipe path")
    parser.add_argument("--health", action="store_true", help="print broker health instead")
    args = parser.parse_args(argv[1:])

    path = args.socket or os.environ.get("HCL_BROKER_SOCKET") or DEFAULT_SOCKET
    try:
        if args.health:
            response = request(path, f"GET /health?v={IPC_VERSION}")
        else:
            response = request(path, f"GET /secrets?v={IPC_VERSION}")
    except (BrokerUnavailable, ProtocolError) as err:
        print(f"hcl broker: {err}", file=sys.stderr)
        return 4
    print(json.dumps(response, sort_keys=True))
    return 0
