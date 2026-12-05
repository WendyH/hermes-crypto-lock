"""Debug/CLI entry point for the HCL lease broker IPC.

The Hermes secret-source plugin itself lives in ``hcl/`` (copy that directory
into ``<HERMES_HOME>/plugins/hcl``). This script keeps the old one-file command
line interface used by the integration tests and by manual diagnostics.

Run ``python secrets_hcl.py --socket <path> --health`` to inspect the broker
without reading secret values.
"""

from __future__ import annotations

import importlib.util
import logging
import sys
from pathlib import Path

# Load broker.py directly so this standalone CLI does not import the Hermes
# package (`hcl/__init__.py` requires Hermes' `agent` modules).
_broker_path = Path(__file__).resolve().parent / "hcl" / "broker.py"
_spec = importlib.util.spec_from_file_location("hcl_broker", _broker_path)
_broker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_broker)

DEFAULT_SOCKET = _broker.DEFAULT_SOCKET
IPC_VERSION = _broker.IPC_VERSION
BrokerUnavailable = _broker.BrokerUnavailable
ProtocolError = _broker.ProtocolError
catalog = _broker.catalog
fetch = _broker.fetch
main = _broker.main
request = _broker.request

__all__ = [
    "DEFAULT_SOCKET",
    "IPC_VERSION",
    "BrokerUnavailable",
    "ProtocolError",
    "catalog",
    "fetch",
    "request",
]

if __name__ == "__main__":
    logging.basicConfig(level=logging.WARNING)
    raise SystemExit(main(sys.argv))
