"""Тесты sudo-мониторинга: формат `sudoreplay -l`, root-shell, дедуп, первый запуск."""

from __future__ import annotations

import time
from datetime import datetime

import pytest

from monitor.runner import CommandResult
from monitor.sudoio import (
    SudoMonitor,
    format_session,
    parse_line,
    parse_listing,
)

from conftest import TZ

REAL_LINE = (
    "Dec  6 12:00:01 : vasyan : HOST=web1 ; TTY=pts/0 ; CWD=/home/vasyan ; "
    "USER=root ; TSID=000001 ; COMMAND=/usr/bin/apt-get update"
)
SHELL_LINE = (
    "Dec  6 12:05:00 : vasyan : HOST=web1 ; TTY=pts/0 ; CWD=/home/vasyan ; "
    "USER=root ; TSID=000002 ; COMMAND=/bin/bash"
)
NO_TSID_LINE = (
    "Dec  6 12:10:00 : vasyan : HOST=web1 ; TTY=pts/1 ; CWD=/home/vasyan ; "
    "USER=root ; COMMAND=/bin/ls -la /root"
)

NOW = datetime(2026, 12, 6, 13, 0, 0, tzinfo=TZ)


# --- парсинг -----------------------------------------------------------------


def test_parse_real_sudoreplay_line():
    session = parse_line(REAL_LINE, now=NOW, tz=TZ)
    assert session is not None
    assert session.user == "vasyan"
    assert session.run_as == "root"
    assert session.tty == "pts/0"
    assert session.ident == "000001"
    assert session.seq is None
    assert session.command == "/usr/bin/apt-get update"
    assert session.interactive_root_shell is False
    assert session.replay_hint == "sudoreplay 000001"
    assert session.ts == datetime(2026, 12, 6, 12, 0, 1, tzinfo=TZ).timestamp()


def test_parse_shell_command_is_interactive_root_shell():
    session = parse_line(SHELL_LINE, now=NOW, tz=TZ)
    assert session is not None
    assert session.interactive_root_shell is True
    assert session.replay_hint == "sudoreplay 000002"


@pytest.mark.parametrize("command", ["/bin/sh", "/usr/bin/su", "/usr/bin/bash"])
def test_all_shell_commands_detected(command):
    line = SHELL_LINE.replace("/bin/bash", command)
    session = parse_line(line, now=NOW, tz=TZ)
    assert session is not None and session.interactive_root_shell is True


def test_parse_command_with_spaces_and_quotes():
    line = SHELL_LINE.replace(
        "COMMAND=/bin/bash", 'COMMAND=/usr/bin/rsync -av "/srv/a b/" /backup/'
    )
    session = parse_line(line, now=NOW, tz=TZ)
    assert session is not None
    assert session.command == '/usr/bin/rsync -av "/srv/a b/" /backup/'


def test_parse_line_without_tsid():
    session = parse_line(NO_TSID_LINE, now=NOW, tz=TZ)
    assert session is not None
    assert session.ident is None
    assert "sudoreplay -l user vasyan" in session.replay_hint


def test_parse_line_with_year():
    line = REAL_LINE.replace("Dec  6 12:00:01", "Dec  6 12:00:01 2025")
    session = parse_line(line, now=NOW, tz=TZ)
    assert session is not None
    assert session.ts == datetime(2025, 12, 6, 12, 0, 1, tzinfo=TZ).timestamp()


def test_parse_line_with_ident_prefix():
    line = "000009 : " + NO_TSID_LINE
    session = parse_line(line, now=NOW, tz=TZ)
    assert session is not None
    assert session.ident == "000009"


@pytest.mark.parametrize(
    "line", ["", "не строка sudoreplay", "sudo: session opened for user root"]
)
def test_parse_irrelevant_lines(line):
    assert parse_line(line, now=NOW, tz=TZ) is None


def test_parse_listing_multiple():
    output = "\n".join([REAL_LINE, SHELL_LINE, NO_TSID_LINE, "garbage"])
    sessions = parse_listing(output, now=NOW, tz=TZ)
    assert [session.ident for session in sessions] == ["000001", "000002", None]


def test_format_session_contains_hint():
    session = parse_line(REAL_LINE, now=NOW, tz=TZ)
    text = format_session(session, TZ)
    assert "sudo-сессия: vasyan" in text
    assert "ID: 000001" in text
    assert "sudoreplay 000001" in text
    assert "команда: /usr/bin/apt-get update" in text


def test_format_session_marks_root_shell():
    text = format_session(parse_line(SHELL_LINE, now=NOW, tz=TZ), TZ)
    assert "ИНТЕРАКТИВНЫЙ ROOT-SHELL" in text


# --- поллер ------------------------------------------------------------------


def make_monitor(runner, storage, notifier, settings) -> SudoMonitor:
    return SudoMonitor(runner, storage, notifier, settings)


def test_first_run_marks_history_without_alerts(settings, storage, runner, notifier):
    runner.set("sudoreplay_list", CommandResult(0, REAL_LINE + "\n" + SHELL_LINE, ""))
    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    asyncio.run(monitor.poll())
    assert notifier.alerts == [], "первый запуск не должен заливать историю"
    assert storage.get_checkpoint("sudoio") is not None


def test_new_session_alert_and_dedupe(settings, storage, runner, notifier):
    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    runner.set("sudoreplay_list", CommandResult(0, REAL_LINE, ""))
    asyncio.run(monitor.poll())  # первый запуск
    assert notifier.alerts == []

    # новая сессия
    runner.set("sudoreplay_list", CommandResult(0, REAL_LINE + "\n" + SHELL_LINE, ""))
    asyncio.run(monitor.poll())
    assert len(notifier.alerts) == 1
    kind, text, _ = notifier.alerts[0]
    assert kind == "SUDO ROOT-SHELL"
    assert "sudoreplay 000002" in text
    assert "ИНТЕРАКТИВНЫЙ ROOT-SHELL" in text

    # та же сессия повторно — без дубля
    asyncio.run(monitor.poll())
    assert len(notifier.alerts) == 1


def test_sudoreplay_failure_returns_empty(settings, storage, runner, notifier):
    runner.set("sudoreplay_list", CommandResult(1, "", "sudo: a password is required"))
    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    asyncio.run(monitor.poll())
    assert notifier.alerts == []
