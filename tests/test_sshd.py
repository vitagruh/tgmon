"""Тесты мониторинга SSH-входов: парсинг journald/auth.log, агрегация провалов, дедуп."""

from __future__ import annotations

import re
import time
from datetime import datetime

import pytest

from config import Settings
from monitor.runner import CommandResult, SSHUnavailable
from monitor.sshd import (
    SshdMonitor,
    parse_authlog_line,
    parse_journal_line,
    parse_message,
)
from monitor.sshd import format_ts
from storage import Storage

from conftest import TZ, journal_json

ACCEPTED_KEY = (
    "Accepted publickey for vasyan from 203.0.113.45 port 51234 ssh2: "
    "ED25519 SHA256:abc123"
)
FAILED_ADMIN = "Failed password for invalid user admin from 198.51.100.7 port 40122 ssh2"
FAILED_ROOT = "Failed password for root from 198.51.100.9 port 2222 ssh2"
INVALID_ADMIN = "Invalid user admin from 198.51.100.7 port 40122"

MONTHS_EN = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
]


def authlog_line(message: str, moment: datetime | None = None) -> str:
    moment = moment or datetime.now(TZ)
    stamp = f"{MONTHS_EN[moment.month - 1]} {moment.day:2d} {moment:%H:%M:%S}"
    return f"{stamp} web1 sshd[2231]: {message}"


def make_monitor(runner, storage, notifier, settings) -> SshdMonitor:
    return SshdMonitor(runner, storage, notifier, settings)


# --- чистое парсирование -----------------------------------------------------


def test_parse_accepted_publickey():
    event = parse_message(ACCEPTED_KEY, 100.0)
    assert event is not None
    assert (event.kind, event.user, event.ip, event.method) == (
        "accepted", "vasyan", "203.0.113.45", "publickey"
    )
    assert event.port == "51234"
    assert event.keytype == "ED25519"
    assert event.fingerprint == "SHA256:abc123"
    assert event.ts == 100.0


def test_parse_accepted_password_without_fingerprint():
    event = parse_message(
        "Accepted password for root from 198.51.100.9 port 2222 ssh2", 1.0
    )
    assert event is not None
    assert event.method == "password"
    assert event.fingerprint is None
    assert event.user == "root"


def test_parse_failed_invalid_user():
    event = parse_message(FAILED_ADMIN, 2.0)
    assert event is not None
    assert event.kind == "failed"
    assert event.user == "admin"
    assert event.ip == "198.51.100.7"
    assert event.method == "password"
    assert event.port == "40122"


def test_parse_failed_publickey_no_port():
    event = parse_message("Failed publickey for git from 203.0.113.9", 3.0)
    assert event is not None
    assert event.method == "publickey"
    assert event.port is None


def test_parse_invalid_user_line():
    event = parse_message(INVALID_ADMIN, 4.0)
    assert event is not None
    assert event.kind == "failed"
    assert event.method == "invalid"
    assert event.user == "admin"
    assert event.ip == "198.51.100.7"
    assert event.port == "40122"


def test_parse_invalid_user_with_preauth_suffix():
    event = parse_message(INVALID_ADMIN + " [preauth]", 4.0)
    assert event is not None
    assert event.port == "40122"


@pytest.mark.parametrize(
    "line",
    [
        "Connection closed by 203.0.113.9 port 5555 [preauth]",
        "Connection closed by invalid user admin 203.0.113.9 port 5555 [preauth]",
        "pam_unix(sshd:session): session opened for user vasyan",
        "",
    ],
)
def test_parse_irrelevant_message_returns_none(line):
    assert parse_message(line, 1.0) is None


def test_parse_journal_line_with_realtime_timestamp():
    parsed = parse_journal_line(journal_json(1796540000.123456, ACCEPTED_KEY))
    assert parsed is not None
    ts, message = parsed
    assert abs(ts - 1796540000.123456) < 0.001
    assert message == ACCEPTED_KEY


@pytest.mark.parametrize(
    "line",
    [
        "not a json",
        '{"MESSAGE": "x"}',
        '{"__REALTIME_TIMESTAMP": "abc", "MESSAGE": "x"}',
        '{"__REALTIME_TIMESTAMP": "1", "MESSAGE": 5}',
        "",
    ],
)
def test_parse_journal_line_bad_input(line):
    assert parse_journal_line(line) is None


def test_parse_authlog_classic_format():
    now = datetime(2026, 12, 6, 10, 0, 0, tzinfo=TZ)
    line = "Dec  6 09:53:20 web1 sshd[2231]: " + ACCEPTED_KEY
    parsed = parse_authlog_line(line, now)
    assert parsed is not None
    ts, message = parsed
    assert message == ACCEPTED_KEY
    assert format_ts(ts, TZ) == "2026-12-06 09:53:20"


def test_parse_authlog_year_rollover():
    now = datetime(2026, 1, 2, 0, 30, 0, tzinfo=TZ)
    line = "Dec 31 23:59:00 web1 sshd[1]: Accepted password for root from 1.2.3.4 port 22 ssh2"
    parsed = parse_authlog_line(line, now)
    assert parsed is not None
    assert format_ts(parsed[0], TZ) == "2025-12-31 23:59:00"


def test_parse_authlog_rfc3339_prefix():
    now = datetime(2026, 12, 6, 10, 0, 0, tzinfo=TZ)
    line = "2026-12-06T09:53:20+03:00 web1 sshd[1]: " + ACCEPTED_KEY
    parsed = parse_authlog_line(line, now)
    assert parsed is not None
    assert format_ts(parsed[0], TZ) == "2026-12-06 09:53:20"
    assert parsed[1] == ACCEPTED_KEY


# --- поллер ------------------------------------------------------------------


def test_first_run_does_not_flood(settings, storage, runner, notifier):
    monitor = make_monitor(runner, storage, notifier, settings)
    runner.set("journal_unit", CommandResult(0, journal_json(time.time(), ACCEPTED_KEY), ""))
    import asyncio

    asyncio.run(monitor.poll())
    assert notifier.alerts == []
    assert runner.calls == []  # история даже не запрашивалась
    assert storage.get_checkpoint("sshd") is not None


def test_accepted_login_alert(settings, storage, runner, notifier, monkeypatch):
    now = time.time()
    entry_ts = now - 30
    storage.set_checkpoint("sshd", str(now - 60))
    runner.set(
        "journal_unit",
        CommandResult(0, journal_json(entry_ts, ACCEPTED_KEY), ""),
    )
    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    asyncio.run(monitor.poll())

    assert len(notifier.alerts) == 1
    kind, text, ts = notifier.alerts[0]
    assert kind == "SSH-ВХОД"
    assert ts == pytest.approx(entry_ts)
    for fragment in ("vasyan", "203.0.113.45", "SHA256:abc123", "ключ", "51234"):
        assert fragment in text, f"нет {fragment!r} в {text!r}"


def test_accepted_login_from_ignored_user_is_silent(
    settings, storage, runner, notifier
):
    """Вход служебного аккаунта бота (tgmon) — шум, алерта и записи быть не должно."""
    now = time.time()
    entry_ts = now - 30
    storage.set_checkpoint("sshd", str(now - 60))
    message = "Accepted publickey for tgmon from 89.125.113.52 port 40022 ssh2"
    runner.set("journal_unit", CommandResult(0, journal_json(entry_ts, message), ""))
    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    asyncio.run(monitor.poll())

    assert notifier.alerts == []
    assert storage.count_events("sshd:accepted", 0) == 0


def test_failed_login_for_ignored_user_still_aggregated(
    settings, storage, runner, notifier
):
    """SSH_IGNORE_USERS скрывает только успешные входы; провалы алертятся всегда."""
    now = time.time()
    base = (int(now) // 600) * 600 - 600
    storage.set_checkpoint("sshd", str(base))
    message = "Failed publickey for tgmon from 203.0.113.9 port 2222 ssh2"
    payload = "\n".join(journal_json(base + 100 + i, message) for i in range(6))
    runner.set("journal_unit", CommandResult(0, payload, ""))
    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    asyncio.run(monitor.poll())

    assert notifier.kinds == ["SSH-ПРОВАЛЫ"]


def test_accepted_dedupe_on_repeat(settings, storage, runner, notifier):
    now = time.time()
    storage.set_checkpoint("sshd", str(now - 60))
    payload = journal_json(now - 30, ACCEPTED_KEY)
    runner.set("journal_unit", CommandResult(0, payload, ""), CommandResult(0, payload, ""))
    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    asyncio.run(monitor.poll())
    asyncio.run(monitor.poll())
    assert len(notifier.alerts) == 1


def test_no_duplicates_after_restart(tmp_path, settings, notifier):
    db = str(tmp_path / "state.db")
    now = time.time()
    payload = journal_json(now - 30, ACCEPTED_KEY)

    from conftest import FakeRunner

    first_runner = FakeRunner().set(
        "journal_unit", CommandResult(0, payload, "")
    )
    st1 = Storage(db)
    st1.set_checkpoint("sshd", str(now - 60))
    import asyncio

    asyncio.run(make_monitor(first_runner, st1, notifier, settings).poll())
    assert len(notifier.alerts) == 1
    st1.close()

    second_notifier = type(notifier)()
    second_runner = FakeRunner().set(
        "journal_unit", CommandResult(0, payload, "")
    )
    st2 = Storage(db)
    try:
        asyncio.run(make_monitor(second_runner, st2, second_notifier, settings).poll())
        assert second_notifier.alerts == [], "после рестарта пришёл дубль"
    finally:
        st2.close()


def test_six_failures_in_one_window_one_alert(settings, storage, runner, notifier):
    now = time.time()
    base = (int(now) // 600) * 600 - 600
    storage.set_checkpoint("sshd", str(base))
    times = [base + 100 + i for i in range(6)]
    payload = "\n".join(journal_json(ts, FAILED_ROOT) for ts in times)
    runner.set("journal_unit", CommandResult(0, payload, ""), CommandResult(0, payload, ""))

    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    asyncio.run(monitor.poll())
    assert len(notifier.alerts) == 1, f"алертов: {notifier.alerts}"
    kind, text, _ = notifier.alerts[0]
    assert kind == "SSH-ПРОВАЛЫ"
    count = int(re.search(r"(\d+) попыток", text).group(1))
    assert count >= 5  # алерт отправляется при достижении порога

    asyncio.run(monitor.poll())  # повторный опрос тех же записей
    assert len(notifier.alerts) == 1


def test_invalid_user_and_failed_line_counted_once(
    settings, storage, runner, notifier
):
    now = time.time()
    base = (int(now) // 600) * 600 - 600
    storage.set_checkpoint("sshd", str(base))
    payload = "\n".join(
        [
            journal_json(base + 100, "Invalid user probe from 198.51.100.7 port 40122"),
            journal_json(
                base + 101,
                "Failed password for invalid user probe"
                " from 198.51.100.7 port 40122 ssh2",
            ),
        ]
    )
    runner.set("journal_unit", CommandResult(0, payload, ""))
    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    asyncio.run(monitor.poll())
    state = storage.get_state("sshd_failagg") or {}
    counted = sum(len(entry["events"]) for entry in state.values())
    assert counted == 1, f"учтено провалов: {counted}"


def test_invalid_user_lines_trigger_ssh_failures_alert(
    settings, storage, runner, notifier
):
    """publickey-only sshd не пишет `Failed ...`, только `Invalid user`."""
    now = time.time()
    base = (int(now) // 600) * 600 - 600
    storage.set_checkpoint("sshd", str(base))
    payload = "\n".join(
        journal_json(
            base + 100 + i,
            f"Invalid user probe from 198.51.100.7 port {40100 + i}",
        )
        for i in range(6)
    )
    runner.set("journal_unit", CommandResult(0, payload, ""))
    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    asyncio.run(monitor.poll())
    assert notifier.kinds == ["SSH-ПРОВАЛЫ"], f"алерты: {notifier.kinds}"
    count = int(re.search(r"(\d+) попыток", notifier.alerts[0][1]).group(1))
    assert count == 6


def test_authlog_invalid_user_is_counted(settings, storage, runner, notifier):
    now = time.time()
    storage.set_checkpoint("sshd", str(now - 3600))
    runner.set(
        "journal_unit",
        CommandResult(1, "", "Unit ssh.service could not be found."),
        CommandResult(1, "", "Unit sshd.service could not be found."),
    )
    runner.set(
        "authlog",
        CommandResult(0, authlog_line(INVALID_ADMIN), ""),
    )
    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    asyncio.run(monitor.poll())
    state = storage.get_state("sshd_failagg") or {}
    counted = sum(len(entry["events"]) for entry in state.values())
    assert counted == 1


def test_failures_below_threshold_no_alert(settings, storage, runner, notifier):
    now = time.time()
    base = (int(now) // 600) * 600 - 600
    storage.set_checkpoint("sshd", str(base))
    payload = "\n".join(journal_json(base + 100 + i, FAILED_ROOT) for i in range(4))
    runner.set("journal_unit", CommandResult(0, payload, ""))
    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    asyncio.run(monitor.poll())
    assert notifier.alerts == []


def test_failures_across_window_boundary_one_alert(settings, storage, runner, notifier):
    """≥5 провалов за скользящие 10 минут от одного IP — ОДИН алерт.

    4 провала в конце окна (t=590..593) и 2 сразу после границы (t=600..601):
    это одна серия из 6 попыток за 11 секунд, пользователь должен увидеть
    один агрегированный алерт с count >= 6.
    """
    now = time.time()
    base = (int(now) // 600) * 600 - 1200  # два окна назад, чтобы всё было в прошлом
    storage.set_checkpoint("sshd", str(base))
    times = [base + 590, base + 591, base + 592, base + 593, base + 600, base + 601]
    payload = "\n".join(journal_json(ts, FAILED_ROOT) for ts in times)
    runner.set("journal_unit", CommandResult(0, payload, ""))

    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    asyncio.run(monitor.poll())

    assert len(notifier.alerts) == 1, (
        f"ожидался 1 агрегированный алерт на 6 провалов через границу окна, "
        f"получено {notifier.kinds}"
    )
    count = int(re.search(r"(\d+) попыток", notifier.alerts[0][1]).group(1))
    assert count >= 6


def test_journal_fallback_to_authlog(settings, storage, runner, notifier):
    now = time.time()
    storage.set_checkpoint("sshd", str(now - 3600))
    runner.set(
        "journal_unit",
        CommandResult(1, "", "Unit ssh.service could not be found."),
        CommandResult(1, "", "Unit sshd.service could not be found."),
    )
    runner.set("authlog", CommandResult(0, authlog_line(ACCEPTED_KEY), ""))
    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    asyncio.run(monitor.poll())
    assert "authlog" in runner.names
    assert len(notifier.alerts) == 1
    assert notifier.alerts[0][0] == "SSH-ВХОД"


def test_unit_autodetection(settings, storage, runner, notifier):
    now = time.time()
    storage.set_checkpoint("sshd", str(now - 60))
    runner.set(
        "journal_unit",
        CommandResult(0, "", ""),
        CommandResult(0, journal_json(now - 30, ACCEPTED_KEY, "sshd.service"), ""),
    )
    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    asyncio.run(monitor.poll())
    assert storage.get_checkpoint("sshd_unit") == "sshd"
    assert len(notifier.alerts) == 1


def test_checkpoint_older_than_24h_is_clipped(settings, storage, runner, notifier):
    now = time.time()
    storage.set_checkpoint("sshd", str(now - 2 * 86400))
    runner.set("journal_unit", CommandResult(0, "", ""))
    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    asyncio.run(monitor.poll())
    since = runner.params_for("journal_unit")[0]["since"]
    assert isinstance(since, str) and since.startswith("@")
    assert abs(int(since[1:]) - (now - 86400)) <= 5


def test_ssh_unavailable_does_not_crash(settings, storage, runner, notifier):
    now = time.time()
    storage.set_checkpoint("sshd", str(now - 60))
    runner.set("journal_unit", SSHUnavailable("down"), SSHUnavailable("down"))
    runner.set("authlog", CommandResult(1, "", "no file"))
    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    # Monitor.poll не глотает SSHUnavailable — это задача _periodic в bot.py.
    try:
        asyncio.run(monitor.poll())
    except SSHUnavailable:
        pass
    assert notifier.alerts == []
