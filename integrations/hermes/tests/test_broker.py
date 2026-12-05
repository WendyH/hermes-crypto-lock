"""IPC contract of the lease broker, exercised against a fake socket server.

Stdlib only, like the plugin itself: `python3 -m unittest discover -s
integrations/hermes/tests -v`. The transport is a Unix socket, so the suite skips
itself on Windows (the plugin there uses a named pipe).
"""

from __future__ import annotations

import importlib.util
import json
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path

BROKER_PATH = Path(__file__).resolve().parent.parent / "hcl" / "broker.py"
_spec = importlib.util.spec_from_file_location("hcl_broker_under_test", BROKER_PATH)
broker = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(broker)


class FakeBroker:
    """Accepts one request per connection and answers with a fixed line."""

    def __init__(self, reply: str) -> None:
        self.reply = reply
        self.requests: list[str] = []
        self._dir = tempfile.mkdtemp()
        self.path = os.path.join(self._dir, "broker.sock")
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(self.path)
        self._sock.listen(16)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while True:
            try:
                connection, _ = self._sock.accept()
            except OSError:
                return
            with connection:
                data = b""
                while b"\n" not in data:
                    chunk = connection.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                self.requests.append(data.decode("utf-8").rstrip("\n"))
                try:
                    connection.sendall(self.reply.encode("utf-8") + b"\n")
                except OSError:
                    return

    def close(self) -> None:
        self._sock.close()
        if os.path.exists(self.path):
            os.unlink(self.path)


CATALOG = {
    "version": 1,
    "label": "HCL",
    "default_model": "gpt-6-sol",
    "reject_unknown_models": True,
    "routes": [
        {
            "name": "openai",
            "base_url": "https://vault.example.com:8443/proxy/openai/v1",
            "path_prefix": "/v1/",
            "models_source": "catalog",
        }
    ],
    "models": [
        {
            "id": "gpt-6-sol",
            "route": "openai",
            "context_length": 272000,
            "capabilities": {"vision": True, "tools": True, "reasoning": True},
            "thinking": {
                "supported": ["none", "low", "medium"],
                "default": "medium",
                "wire": "reasoning_effort",
            },
        }
    ],
}


@unittest.skipUnless(os.name == "posix", "the fake broker needs a Unix socket")
class BrokerIpcTest(unittest.TestCase):
    def start(self, reply) -> FakeBroker:
        body = reply if isinstance(reply, str) else json.dumps(reply)
        server = FakeBroker(body)
        self.addCleanup(server.close)
        return server

    def test_catalog_returns_the_document(self) -> None:
        server = self.start({"v": 1, "catalog": CATALOG})
        document = broker.catalog(socket_path=server.path)
        self.assertEqual(document["models"][0]["id"], "gpt-6-sol")
        self.assertEqual(document["routes"][0]["models_source"], "catalog")
        self.assertEqual(server.requests, ["GET /catalog?v=1"])

    def test_the_four_existing_requests_are_unchanged(self) -> None:
        # One canned answer per request kind, in the order the test sends them.
        replies = iter(
            [
                {"v": 1, "secrets": {"LOCAL_DB_PASS": "pw"}},
                {"v": 1, "ok": True, "state": "active"},
                {"v": 1, "access_token": "hcl_lease_test", "expires_in": 600},
                {"v": 1, "ok": True, "state": "active", "routes": ["openai"], "revoked": False},
            ]
        )

        class Sequenced(FakeBroker):
            def _serve(self) -> None:  # noqa: D401 - test double
                while True:
                    try:
                        connection, _ = self._sock.accept()
                    except OSError:
                        return
                    with connection:
                        data = b""
                        while b"\n" not in data:
                            chunk = connection.recv(4096)
                            if not chunk:
                                break
                            data += chunk
                        self.requests.append(data.decode("utf-8").rstrip("\n"))
                        connection.sendall(
                            json.dumps(next(replies)).encode("utf-8") + b"\n"
                        )

        server = Sequenced("unused")
        self.addCleanup(server.close)
        self.assertEqual(
            broker.fetch(socket_path=server.path)["LOCAL_DB_PASS"], "pw"
        )
        self.assertEqual(broker.activity(socket_path=server.path), "active")
        self.assertEqual(
            broker.request(server.path, "GET /token?route=openai&v=1")["access_token"],
            "hcl_lease_test",
        )
        broker.request(server.path, "GET /health?v=1")
        self.assertEqual(
            server.requests,
            [
                "GET /secrets?v=1",
                "POST /activity?v=1",
                "GET /token?route=openai&v=1",
                "GET /health?v=1",
            ],
        )

    def test_an_unknown_command_stays_an_explicit_rejection(self) -> None:
        server = self.start(
            {
                "v": 1,
                "ok": False,
                "error": {"code": "internal", "message": "malformed request line"},
            }
        )
        with self.assertRaises(broker.BrokerRejected):
            broker.catalog(socket_path=server.path)
        with self.assertRaises(broker.BrokerRejected):
            broker.activity(socket_path=server.path)
        # The plugin's bulk fetch degrades to "no secrets", as before.
        self.assertEqual(broker.fetch(socket_path=server.path), {})

    def test_catalog_rejects_a_malformed_answer(self) -> None:
        server = self.start({"v": 1, "catalog": "not-an-object"})
        with self.assertRaises(broker.ProtocolError):
            broker.catalog(socket_path=server.path)

    def test_a_version_mismatch_is_a_protocol_error(self) -> None:
        server = self.start({"v": 2, "catalog": CATALOG})
        with self.assertRaises(broker.ProtocolError):
            broker.catalog(socket_path=server.path)

    def test_a_missing_broker_is_broker_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            missing = os.path.join(directory, "absent.sock")
            with self.assertRaises(broker.BrokerUnavailable):
                broker.catalog(socket_path=missing)

    def test_a_large_catalog_fits_the_raised_limit(self) -> None:
        # 100 models is a realistic "many models" deployment and does not fit
        # into the old 64 KiB line budget.
        models = [
            {
                "id": f"vendor-{index:03d}-chat-preview-2026",
                "route": "openai",
                "display_name": f"Vendor model {index:03d} (preview, long context)",
                "upstream_model": f"vendor/{index:03d}/chat-preview-2026",
                "context_length": 128000,
                "max_output_tokens": 32000,
                "capabilities": {"vision": True, "tools": True, "reasoning": True},
                "thinking": {
                    "supported": ["none", "low", "medium", "high", "xhigh", "max"],
                    "default": "medium",
                    "wire": "reasoning_effort",
                },
            }
            for index in range(250)
        ]
        big = dict(CATALOG, models=models)
        self.assertGreater(len(json.dumps({"v": 1, "catalog": big})), 64 * 1024)
        server = self.start({"v": 1, "catalog": big})
        document = broker.catalog(socket_path=server.path)
        self.assertEqual(len(document["models"]), 250)


if __name__ == "__main__":
    unittest.main()
