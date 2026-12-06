"""Общие фикстуры и фейки для тестов tgmon.

Тесты полностью офлайн: никаких реальных SSH/Telegram соединений,
время управляется monkeypatch, SQLite — только во временных каталогах.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, time
from pathlib import Path
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config import Settings  # noqa: E402
from monitor.runner import CommandResult  # noqa: E402
from storage import Storage  # noqa: E402

TZ = ZoneInfo("Europe/Moscow")

# Полный набор полей Settings с валидными значениями (ТЗ §7).
BASE_SETTINGS: dict[str, object] = {
    "telegram_bot_token": "123456789:AAFakeTokenForTestsOnly_0123456789",
    "telegram_allowed_ids": frozenset({111}),
    "mon_host": "10.0.0.10",
    "mon_ssh_port": 22,
    "mon_ssh_user": "tgmon",
    "mon_ssh_key": "/etc/server-bot/id_ed25519",
    "mon_ssh_known_hosts": "/etc/server-bot/known_hosts",
    "mon_ssh_unit": "auto",
    "ssh_ignore_users": frozenset({"tgmon"}),
    "poll_interval": 20,
    "disk_warn": 80,
    "disk_crit": 90,
    "mem_crit": 90,
    "daily_report_at": time(9, 0),
    "tz": TZ,
    "db_path": "/var/lib/server-bot/state.db",
    "resource_interval": 300,
    "fail_window_min": 10,
    "fail_threshold": 5,
    "ssh_fail_cycles": 3,
    "log_silence_min": 15,
    "load_multiplier": 2.0,
    "load_sustain_min": 10,
    "retention_days": 90,
    "command_timeout": 4.0,
    "connect_timeout": 5.0,
    "audit_timeout": 30.0,
    "audit_keys": ("admin_keys", "sudoers", "sshd_config"),
}


@pytest.fixture
def make_settings():
    def _make(**overrides: object) -> Settings:
        data = dict(BASE_SETTINGS)
        data.update(overrides)
        return Settings(**data)  # type: ignore[arg-type]

    return _make


@pytest.fixture
def settings(make_settings) -> Settings:
    return make_settings()


@pytest.fixture
def storage(tmp_path):
    st = Storage(str(tmp_path / "state.db"))
    try:
        yield st
    finally:
        st.close()


class FakeRunner:
    """Подмена SSHRunner.

    `set(name, *results)` — очередь ответов для команды (по одному на вызов),
    `always(name, result)` — ответ по умолчанию.  Элемент очереди может быть
    CommandResult, исключением или функцией (name, params) -> CommandResult.
    Все вызовы сохраняются в `calls` для проверки argv-параметров.
    """

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, object]]] = []
        self.timeouts: list[tuple[str, float | None]] = []
        self._queue: dict[str, list[object]] = {}
        self._default: dict[str, object] = {}

    def set(self, name: str, *results: object) -> "FakeRunner":
        self._queue.setdefault(name, []).extend(results)
        return self

    def always(self, name: str, result: object) -> "FakeRunner":
        self._default[name] = result
        return self

    async def run(
        self, name: str, *, timeout: float | None = None, **params: object
    ) -> CommandResult:
        self.calls.append((name, dict(params)))
        self.timeouts.append((name, timeout))
        queue = self._queue.get(name)
        if queue:
            item = queue.pop(0)
        else:
            item = self._default.get(name, CommandResult(0, "", ""))
        if isinstance(item, BaseException):
            raise item
        if callable(item):
            item = item(name, params)
            if isinstance(item, BaseException):
                raise item
        assert isinstance(item, CommandResult)
        return item

    @property
    def names(self) -> list[str]:
        return [name for name, _ in self.calls]

    def params_for(self, name: str) -> list[dict[str, object]]:
        return [params for called, params in self.calls if called == name]


class FakeNotifier:
    """Подмена Notifier: собирает всё, что бот отправил."""

    def __init__(self) -> None:
        self.alerts: list[tuple[str, str, float | None]] = []
        self.outputs: list[tuple[str | None, str]] = []
        self.rich: list[str] = []

    async def send_alert(self, kind: str, text: str, ts: float | None = None) -> bool:
        self.alerts.append((kind, text, ts))
        return True

    async def send_output(self, text: str, header: str | None = None) -> bool:
        self.outputs.append((header, text))
        return True

    async def send_rich(self, html_text: str, *, escape: bool = False) -> bool:
        self.rich.append(html_text)
        return True

    def now_str(self, ts: float | None = None) -> str:
        return "2026-12-06 12:00:00"

    @property
    def kinds(self) -> list[str]:
        return [kind for kind, _, _ in self.alerts]


class FakeBot:
    """Минимальный Bot: записывает send_message и умеет имитировать ошибки."""

    def __init__(self) -> None:
        self.messages: list[dict[str, object]] = []
        self.behaviour: list[BaseException | None] = []
        self.timestamps: list[float] = []

    async def send_message(self, chat_id: int, text: str, parse_mode: str | None = None, **_: object) -> bool:
        import time as _time

        self.messages.append(
            {"chat_id": chat_id, "text": text, "parse_mode": parse_mode}
        )
        self.timestamps.append(_time.monotonic())
        if self.behaviour:
            exc = self.behaviour.pop(0)
            if exc is not None:
                raise exc
        return True


@pytest.fixture
def runner() -> FakeRunner:
    return FakeRunner()


@pytest.fixture
def notifier() -> FakeNotifier:
    return FakeNotifier()


def make_message(
    user_id: int | None = 111,
    chat_type: str = "private",
    chat_id: int | None = None,
    username: str = "owner",
):
    """Синтетическое сообщение aiogram (только то, что читают хендлеры)."""
    from_user = (
        None
        if user_id is None
        else SimpleNamespace(id=user_id, username=username, is_bot=False)
    )
    chat = SimpleNamespace(id=chat_id if chat_id is not None else user_id, type=chat_type)
    return SimpleNamespace(from_user=from_user, chat=chat, text="", message_id=1)


def journal_json(ts: float, message: str, unit: str = "ssh.service") -> str:
    """Строка `journalctl -o json` с реалистичным __REALTIME_TIMESTAMP (µs)."""
    return json.dumps(
        {
            "__REALTIME_TIMESTAMP": str(int(round(ts * 1_000_000))),
            "MESSAGE": message,
            "_SYSTEMD_UNIT": unit,
            "PRIORITY": "6",
            "SYSLOG_IDENTIFIER": "sshd",
        }
    )


def local(*parts: int) -> datetime:
    return datetime(*parts, tzinfo=TZ)  # type: ignore[arg-type]
