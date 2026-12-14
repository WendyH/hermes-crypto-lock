"""Tests for the HCL secret source's startup-credential path.

Hermes' ``agent.secret_sources.base`` is stubbed: the plugin imports the real
class only to subclass it, and these tests exercise the merge/error logic
without a Hermes installation.
"""

from __future__ import annotations

import sys
import types
import unittest
from pathlib import Path
from unittest import mock

# --- stub the Hermes contract the plugin subclasses -------------------------
base = types.ModuleType("agent.secret_sources.base")


class ErrorKind:
    NETWORK = "network"
    INTERNAL = "internal"
    AUTH_EXPIRED = "auth_expired"


class FetchResult:
    def __init__(self):
        self.secrets = {}
        self.warnings = []
        self.error = None
        self.error_kind = None

    def fail(self, error, kind):
        self.error, self.error_kind = error, kind
        return self


class SecretSource:
    name = ""
    label = ""
    shape = "bulk"
    override_existing_default = False


base.ErrorKind = ErrorKind
base.FetchResult = FetchResult
base.SecretSource = SecretSource
sys.modules.setdefault("agent", types.ModuleType("agent"))
sys.modules.setdefault("agent.secret_sources", types.ModuleType("agent.secret_sources"))
sys.modules["agent.secret_sources.base"] = base

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import hcl as plugin  # noqa: E402


class SecretSourceTest(unittest.TestCase):
    def source(self):
        return plugin.HclSecretSource()

    def test_platform_names_accept_a_list_or_csv(self):
        self.assertEqual(plugin._platform_names({"platform": ["A", "B"]}), ["A", "B"])
        self.assertEqual(plugin._platform_names({"platform": "A, B ,,"}), ["A", "B"])
        self.assertEqual(plugin._platform_names({}), [])
        self.assertEqual(plugin._platform_names({"platform": 5}), [])

    def test_a_platform_secret_is_merged_with_the_one_shot_set(self):
        with mock.patch.object(
            plugin, "broker_fetch", return_value={"LOCAL_DB_PASS": "db"}
        ), mock.patch.object(
            plugin, "broker_platform_secret", return_value="123:bot"
        ) as platform:
            result = self.source().fetch(
                {"platform": ["TELEGRAM_BOT_TOKEN"]}, Path(".")
            )

        self.assertEqual(
            result.secrets,
            {"LOCAL_DB_PASS": "db", "TELEGRAM_BOT_TOKEN": "123:bot"},
        )
        self.assertEqual(result.warnings, [])
        platform.assert_called_once()
        self.assertEqual(platform.call_args.args[0], "TELEGRAM_BOT_TOKEN")

    def test_an_unavailable_platform_secret_is_a_warning_not_a_failed_fetch(self):
        with mock.patch.object(
            plugin, "broker_fetch", return_value={"LOCAL_DB_PASS": "db"}
        ), mock.patch.object(
            plugin,
            "broker_platform_secret",
            side_effect=plugin.BrokerRejected("platform_secret_not_allowed"),
        ):
            result = self.source().fetch(
                {"platform": ["TELEGRAM_BOT_TOKEN"]}, Path(".")
            )

        self.assertIsNone(result.error)
        self.assertEqual(result.secrets, {"LOCAL_DB_PASS": "db"})
        self.assertEqual(len(result.warnings), 1)
        self.assertIn("TELEGRAM_BOT_TOKEN", result.warnings[0])

    def test_without_the_platform_list_the_source_is_unchanged(self):
        with mock.patch.object(
            plugin, "broker_fetch", return_value={"LOCAL_DB_PASS": "db"}
        ), mock.patch.object(plugin, "broker_platform_secret") as platform:
            result = self.source().fetch({}, Path("."))

        self.assertEqual(result.secrets, {"LOCAL_DB_PASS": "db"})
        platform.assert_not_called()

    def test_a_dead_broker_still_fails_the_fetch(self):
        with mock.patch.object(
            plugin,
            "broker_fetch",
            side_effect=plugin.BrokerUnavailable("no pipe"),
        ):
            result = self.source().fetch({}, Path("."))

        self.assertIsNotNone(result.error)
        self.assertEqual(result.error_kind, ErrorKind.NETWORK)


if __name__ == "__main__":
    unittest.main()
