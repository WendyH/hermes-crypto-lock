"""In-session ``/hcl`` commands: status, doctor, renew and logs.

The plugin's hooks keep a chat turn from failing silently; these commands let
the operator look at the same facts without opening a console on the host. All
of them go through the installed ``hcl`` binary — the CLI owns the IPC contract,
the exit codes and the wording, and this module only formats the answer for
Telegram.

Nothing here may ever print a token: ``hcl status``/``doctor``/``logs`` never
carry one, and ``renew`` is started detached so its stdout is not read at all.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional, Sequence

# Keep the reply well under Telegram's 4096-character limit even when a doctor
# run reports several failures.
MAX_REPLY = 3000
# `hcl status` is one IPC round-trip; `doctor` runs a handful of local checks.
STATUS_TIMEOUT = 8
DOCTOR_TIMEOUT = 25
CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008

HELP = (
    "🔐 HCL — доступ к ключам\n"
    "`/hcl status` — лиза, маршруты, брокер\n"
    "`/hcl doctor` — все проверки и что именно сломано\n"
    "`/hcl renew` — запросить новое подтверждение в Telegram\n"
    "`/hcl logs [N]` — последние строки лога (по умолчанию 20)"
)

_STATE_TEXT = {
    "active": "активна",
    "pending": "ждёт подтверждения в Telegram",
    "requested": "запрос отправлен",
    "unanswered": "окно подтверждения закрылось без ответа",
    "denied": "отклонена",
    "revoked": "отозвана сервером",
}

Runner = Callable[[Sequence[str], int], subprocess.CompletedProcess]



def _run_cli(args: Sequence[str], timeout: int) -> subprocess.CompletedProcess:
    options: dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": timeout,
    }
    if os.name == "nt":
        options["creationflags"] = CREATE_NO_WINDOW
    return subprocess.run(list(args), **options)  # noqa: S603 - fixed argv


def _last_line(text: Optional[str]) -> str:
    for line in reversed((text or "").splitlines()):
        if line.strip():
            return line.strip()
    return ""


def _duration(seconds: Any) -> str:
    try:
        total = int(seconds)
    except (TypeError, ValueError):
        return "неизвестно"
    if total < 0:
        total = 0
    days, rest = divmod(total, 86_400)
    hours, rest = divmod(rest, 3_600)
    minutes, _ = divmod(rest, 60)
    if days:
        return f"{days} д {hours} ч"
    if hours:
        return f"{hours} ч {minutes} м"
    return f"{minutes} м"


def _local_time(raw: Any) -> str:
    if not isinstance(raw, str) or not raw:
        return "?"
    try:
        value = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return raw
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    local = value.astimezone()
    return local.strftime("%d.%m %H:%M")


def _status(binary: str, runner: Runner) -> str:
    try:
        result = runner([binary, "status", "--json"], STATUS_TIMEOUT)
    except subprocess.TimeoutExpired:
        return "🔒 HCL: `hcl status` не ответил за 8 секунд — брокер завис.\n" + (
            "На хосте: `hcl doctor --fix`."
        )
    except OSError as err:
        return f"🔒 HCL: не удалось запустить hcl ({err})."

    payload = (result.stdout or "").strip()
    if not payload:
        detail = _last_line(result.stderr) or f"код {result.returncode}"
        return f"🔒 HCL: статус недоступен — {detail}."

    try:
        data = json.loads(payload)
    except ValueError:
        return "🔒 HCL: `hcl status --json` вернул не JSON."

    broker = data.get("broker") if isinstance(data.get("broker"), dict) else {}
    client_id = data.get("client_id") or "?"
    lease = str(data.get("lease") or "unknown")
    detail = str(data.get("detail") or "")
    routes = data.get("routes") or broker.get("routes") or []
    if isinstance(routes, str):
        routes = [routes]

    lines = [f"🔐 HCL · {client_id}"]

    state = _STATE_TEXT.get(lease, lease)
    expires_in = data.get("expires_in")
    if lease == "active":
        line = f"Лиза: активна, ещё {_duration(expires_in)}"
        expires_at = broker.get("lease_expires_at")
        if expires_at:
            line += f" (до {_local_time(expires_at)})"
        lines.append(line)
    else:
        lines.append(f"Лиза: {state}")
        if detail:
            lines.append(f"Причина: {detail}")

    if routes:
        lines.append("Маршруты: " + ", ".join(str(route) for route in routes))

    reachable = bool(broker.get("reachable"))
    running = bool(broker.get("running"))
    if reachable:
        parts = ["жив"]
        pid = broker.get("pid")
        if pid:
            parts.append(f"pid {pid}")
        integrity = broker.get("integrity")
        if integrity:
            parts.append(str(integrity))
        version = broker.get("version")
        if version:
            parts.append(f"v{version}")
        broker_state = broker.get("state")
        lines.append("Брокер: " + ", ".join(parts))
        if broker_state and broker_state != "active":
            lines.append(
                "Подтверждение: "
                + _STATE_TEXT.get(str(broker_state), str(broker_state))
            )
    elif running:
        lines.append(
            "Брокер: процесс жив, но пайп не отвечает — `hcl doctor --fix`."
        )
    else:
        lines.append("Брокер: не запущен — `hcl doctor --fix` или `hcl token --ensure`.")

    server = data.get("server")
    if server:
        lines.append(f"Сервер: {server}")
    return "\n".join(lines)


def _doctor(binary: str, runner: Runner) -> str:
    try:
        result = runner([binary, "doctor", "--json"], DOCTOR_TIMEOUT)
    except subprocess.TimeoutExpired:
        return "🩺 HCL doctor не уложился в 25 секунд — проверьте хост вручную."
    except OSError as err:
        return f"🩺 HCL: не удалось запустить hcl ({err})."

    payload = (result.stdout or "").strip()
    try:
        checks = json.loads(payload)
    except ValueError:
        detail = _last_line(result.stderr) or f"код {result.returncode}"
        return f"🩺 HCL doctor: результат недоступен — {detail}."
    if not isinstance(checks, list):
        return "🩺 HCL doctor: неожиданный формат ответа."

    failed = [check for check in checks if isinstance(check, dict) and not check.get("ok")]
    total = len(checks)
    lines = [f"🩺 HCL doctor: {total - len(failed)}/{total} ok"]
    if not failed:
        lines.append("Все проверки пройдены.")
    else:
        for check in failed:
            name = check.get("name") or "?"
            detail = check.get("detail") or "нет подробностей"
            lines.append(f"!! {name}: {detail}")
        lines.append("Починка: `hcl doctor --fix` (безопасные действия).")
    return "\n".join(lines)


def _spawn_renew(binary: str) -> None:
    options: dict[str, Any] = {
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "stdin": subprocess.DEVNULL,
        "close_fds": True,
    }
    if os.name == "nt":
        options["creationflags"] = CREATE_NO_WINDOW | DETACHED_PROCESS
    else:
        options["start_new_session"] = True
    subprocess.Popen([binary, "renew"], **options)  # noqa: S603 - fixed argv


def _renew(binary: str) -> str:
    # A detached `hcl renew` waits for the approval; report the request, not its
    # result, and never hold the chat turn open for the whole window.
    try:
        _spawn_renew(binary)
    except OSError as err:
        return f"🔐 HCL: не удалось запустить `hcl renew` ({err})."
    return (
        "🔐 Запрос на продление отправлен.\n"
        "Подтвердите его в Telegram — после этого лиза обновится, и следующее "
        "сообщение в модель уйдёт без ошибки."
    )


def log_path() -> Optional[Path]:
    """Where the client writes its log (``LogConfig.file = None`` default)."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        return Path(base) / "hermes-crypto-lock" / "vault-client.log" if base else None
    cache = os.environ.get("XDG_CACHE_HOME")
    root = Path(cache) if cache else Path.home() / ".cache"
    return root / "hermes-crypto-lock" / "vault-client.log"


def _tail(path: Path, lines: int) -> Optional[str]:
    """Last *lines* lines, reading at most the final 64 KiB of a grown log."""
    try:
        with path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - 65_536))
            data = handle.read()
    except OSError:
        return None
    text = data.decode("utf-8", errors="replace")
    return "\n".join(text.splitlines()[-lines:])


def _logs(argument: str, path: Optional[Path] = None) -> str:
    try:
        count = int(argument) if argument else 20
    except ValueError:
        count = 20
    count = max(1, min(count, 100))

    resolved = path or log_path()
    if resolved is None:
        return "📜 HCL: не удалось определить путь к логу."
    if not resolved.is_file():
        return f"📜 HCL: лог не найден — {resolved}"
    body = _tail(resolved, count)
    if body is None:
        return f"📜 HCL: лог не читается — {resolved}"
    if not body.strip():
        return f"📜 HCL: лог пуст — {resolved}"
    reply = f"📜 HCL, последние {count} строк ({resolved}):\n{body}"
    if len(reply) > MAX_REPLY:
        reply = reply[-MAX_REPLY:]
    return reply


def handle(
    raw_args: str,
    *,
    binary: Optional[str] = None,
    runner: Optional[Callable[[Sequence[str], int], subprocess.CompletedProcess]] = None,
) -> str:
    """Entry point for the ``/hcl`` chat command.

    *binary* and *runner* are injectable so the formatting can be tested
    without a host that has HCL installed.
    """
    parts = (raw_args or "").split(maxsplit=1)
    command = parts[0].lower() if parts else "status"
    argument = parts[1].strip() if len(parts) > 1 else ""

    if command in {"help", "?", "-h", "--help"}:
        return HELP

    resolved = binary or shutil.which("hcl") or shutil.which("hcl.exe")
    if not resolved:
        return (
            "🔒 HCL: бинарь `hcl` не найден — удалён или закарантинен.\n"
            "Восстановите его (`hcl install --install-self` или архив релиза) "
            "и проверьте исключение Defender."
        )

    execute = runner or _run_cli
    if command in {"status", "s", ""}:
        return _status(resolved, execute)
    if command in {"doctor", "d", "check"}:
        return _doctor(resolved, execute)
    if command in {"renew", "r"}:
        return _renew(resolved)
    if command in {"logs", "log"}:
        return _logs(argument)
    return f"Неизвестная команда `{command}`.\n\n{HELP}"
