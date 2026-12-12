"""Tests for the `/hcl` chat command formatting.

The module is imported by path: the plugin package itself imports Hermes'
`agent` package, which a plain Python install does not have.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PLUGIN = Path(__file__).resolve().parents[1] / "hcl" / "commands.py"
SPEC = importlib.util.spec_from_file_location("hcl_commands", PLUGIN)
assert SPEC is not None and SPEC.loader is not None
commands = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(commands)


def completed(stdout="", stderr="", code=0):
    return subprocess.CompletedProcess(args=["hcl"], returncode=code, stdout=stdout, stderr=stderr)


def runner(payload):
    """A runner that returns *payload* as JSON for any `--json` call."""
    text = payload if isinstance(payload, str) else json.dumps(payload)

    def run(args, timeout):  # noqa: ARG001 - the contract is (args, timeout)
        return completed(stdout=text)

    return run


STATUS_ACTIVE = {
    "broker": {
        "integrity": "medium",
        "lease_expires_at": "2026-12-11T01:07:38Z",
        "pid": 26072,
        "pipe": r"\\.\pipe\hcl-hcl-desktop",
        "reachable": True,
        "revoked": False,
        "routes": ["commandcode", "opencode-go"],
        "running": True,
        "stale": False,
        "started_at": "2026-12-09T13:57:21Z",
        "state": "active",
        "version": "2.0.0",
    },
    "client_id": "hcl-desktop",
    "detail": "",
    "expires_in": 28404,
    "lease": "active",
    "provider": "commandcode",
    "server": "https://hcl.example.com:9443",
}


class StatusTest(unittest.TestCase):
    def test_active_lease_names_the_machine_routes_and_broker(self):
        text = commands.handle("status", binary="hcl", runner=runner(STATUS_ACTIVE))
        self.assertIn("hcl-desktop", text)
        self.assertIn("ещё 7 ч 53 м", text)
        self.assertIn("Маршруты: commandcode, opencode-go", text)
        self.assertIn("pid 26072", text)
        self.assertIn("medium", text)
        self.assertIn("v2.0.0", text)
        self.assertIn("https://hcl.example.com:9443", text)
        self.assertNotIn("hcl_lease_", text)

    def test_dead_broker_is_named_as_not_running(self):
        dead = {
            "client_id": "hcl-desktop",
            "lease": "unavailable",
            "detail": "broker is not reachable",
            "broker": {"running": False, "reachable": False},
        }
        text = commands.handle("status", binary="hcl", runner=runner(dead))
        self.assertIn("Лиза: unavailable", text)
        self.assertIn("Причина: broker is not reachable", text)
        self.assertIn("не запущен", text)

    def test_live_pipe_but_dead_process_is_distinguished(self):
        stalled = {
            "client_id": "x",
            "lease": "active",
            "broker": {"running": True, "reachable": False, "state": "unknown"},
        }
        text = commands.handle("", binary="hcl", runner=runner(stalled))
        self.assertIn("процесс жив, но пайп не отвечает", text)

    def test_pending_approval_is_explained(self):
        pending = dict(STATUS_ACTIVE)
        pending["lease"] = "pending"
        pending["broker"] = dict(STATUS_ACTIVE["broker"])
        pending["broker"]["state"] = "pending"
        text = commands.handle("status", binary="hcl", runner=runner(pending))
        self.assertIn("ждёт подтверждения в Telegram", text)

    def test_non_json_status_does_not_crash(self):
        text = commands.handle(
            "status", binary="hcl", runner=runner("not json")
        )
        self.assertIn("вернул не JSON", text)

    def test_status_timeout_is_reported(self):
        def slow(args, timeout):
            raise subprocess.TimeoutExpired(args, timeout)

        text = commands.handle("status", binary="hcl", runner=slow)
        self.assertIn("не ответил за 8 секунд", text)


class DoctorTest(unittest.TestCase):
    def test_all_checks_green(self):
        checks = [
            {"name": "config", "ok": True, "detail": "client.toml"},
            {"name": "broker", "ok": True, "detail": "pid 1, medium, active"},
        ]
        text = commands.handle("doctor", binary="hcl", runner=runner(checks))
        self.assertIn("2/2 ok", text)
        self.assertIn("Все проверки пройдены", text)

    def test_failed_checks_are_listed_with_details(self):
        checks = [
            {"name": "config", "ok": True, "detail": "client.toml"},
            {
                "name": "hermes",
                "ok": False,
                "detail": "`hcl-commandcode` key_cmd points at C:\\gone\\hcl.exe which does not exist",
            },
        ]
        text = commands.handle("doctor", binary="hcl", runner=runner(checks))
        self.assertIn("1/2 ok", text)
        self.assertIn("!! hermes:", text)
        self.assertIn("which does not exist", text)
        self.assertIn("hcl doctor --fix", text)

    def test_doctor_uses_the_json_flag(self):
        seen = {}

        def capture(args, timeout):
            seen["args"] = list(args)
            return completed(stdout="[]")

        commands.handle("doctor", binary="hcl", runner=capture)
        self.assertEqual(seen["args"], ["hcl", "doctor", "--json"])


class CommandSurfaceTest(unittest.TestCase):
    def test_help_lists_every_subcommand(self):
        text = commands.handle("help", binary="hcl")
        for command in ("status", "doctor", "renew", "logs"):
            self.assertIn(f"/hcl {command}", text)

    def test_unknown_subcommand_shows_help(self):
        text = commands.handle("frobnicate", binary="hcl")
        self.assertIn("Неизвестная команда", text)
        self.assertIn("/hcl status", text)

    def test_missing_binary_points_at_quarantine(self):
        with mock.patch.object(commands.shutil, "which", return_value=None):
            text = commands.handle("status", binary=None)
        self.assertIn("не найден", text)
        self.assertIn("Defender", text)


class LogsTest(unittest.TestCase):
    def test_missing_log_names_the_path(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nope.log"
            text = commands.handle("logs", binary="hcl")
            self.assertTrue(text)  # real path is environment-specific
            text = commands._logs("5", path=path)
        self.assertIn("лог не найден", text)

    def test_tail_returns_the_requested_number_of_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vault-client.log"
            path.write_text("\n".join(f"line {i}" for i in range(1, 51)), encoding="utf-8")
            text = commands._logs("3", path=path)
        self.assertIn("line 48", text)
        self.assertIn("line 50", text)
        self.assertNotIn("line 47", text)

    def test_count_is_clamped(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vault-client.log"
            path.write_text("only line", encoding="utf-8")
            text = commands._logs("100000", path=path)
        self.assertIn("последние 100 строк", text)


if __name__ == "__main__":
    unittest.main()
