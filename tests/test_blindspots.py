"""Тесты «слепых зон»: недоступность SSH/auditd, тишина journald, рестарт auditd."""

from __future__ import annotations

import pytest

import monitor.blindspots as blindspots
from monitor.blindspots import BlindspotMonitor, KIND_CRITICAL, KIND_RECOVERED
from monitor.runner import CommandResult, SSHUnavailable

from conftest import journal_json


class Clock:
    def __init__(self, value: float = 1_000_000.0) -> None:
        self.value = value

    def time(self) -> float:
        return self.value


def make_monitor(runner, storage, notifier, settings) -> BlindspotMonitor:
    return BlindspotMonitor(runner, storage, notifier, settings)


def healthy(runner, clock_value: float = 1_000_000.0) -> None:
    """Ответы «всё хорошо» по умолчанию."""
    runner.always("hostname", CommandResult(0, "web1\n", ""))
    runner.always("auditd_active", CommandResult(0, "active\n", ""))
    runner.always("ausearch_config", CommandResult(1, "", ""))
    runner.always("journal_last", CommandResult(0, "", ""))
    runner.always("auditd_started", CommandResult(0, "", ""))


def test_ssh_failures_alert_once_then_recovery(settings, storage, runner, notifier, monkeypatch):
    import asyncio

    monkeypatch.setattr(blindspots, "time", Clock())
    healthy(runner)
    runner.set(
        "hostname",
        SSHUnavailable("down"),
        SSHUnavailable("down"),
        SSHUnavailable("down"),
        CommandResult(0, "web1\n", ""),
    )
    monitor = make_monitor(runner, storage, notifier, settings)

    asyncio.run(monitor.poll())
    asyncio.run(monitor.poll())
    assert notifier.alerts == [], "алерт раньше 3 циклов"

    asyncio.run(monitor.poll())
    assert notifier.kinds == [KIND_CRITICAL]
    assert "SSH недоступен 3 циклов" in notifier.alerts[0][1]

    asyncio.run(monitor.poll())  # восстановление
    assert notifier.kinds == [KIND_CRITICAL, KIND_RECOVERED]
    assert "восстановлена" in notifier.alerts[1][1]


def test_ssh_down_skips_other_probes(settings, storage, runner, notifier, monkeypatch):
    import asyncio

    monkeypatch.setattr(blindspots, "time", Clock())
    healthy(runner)
    runner.set("hostname", SSHUnavailable("down"))
    monitor = make_monitor(runner, storage, notifier, settings)
    asyncio.run(monitor.poll())
    assert "auditd_active" not in runner.names


def test_auditd_inactive_single_critical(settings, storage, runner, notifier, monkeypatch):
    import asyncio

    monkeypatch.setattr(blindspots, "time", Clock())
    healthy(runner)
    runner.set(
        "auditd_active",
        CommandResult(3, "inactive\n", ""),
        CommandResult(3, "inactive\n", ""),
        CommandResult(0, "active\n", ""),
    )
    monitor = make_monitor(runner, storage, notifier, settings)

    asyncio.run(monitor.poll())
    assert notifier.kinds == [KIND_CRITICAL]
    assert "auditd не активен" in notifier.alerts[0][1]

    asyncio.run(monitor.poll())
    assert notifier.kinds == [KIND_CRITICAL], "повторный алерт по тому же сбою"

    asyncio.run(monitor.poll())
    assert notifier.kinds == [KIND_CRITICAL, KIND_RECOVERED]


def test_audit_probe_skipped_when_inactive(settings, storage, runner, notifier, monkeypatch):
    import asyncio

    monkeypatch.setattr(blindspots, "time", Clock())
    healthy(runner)
    runner.set("auditd_active", CommandResult(3, "inactive\n", ""))
    monitor = make_monitor(runner, storage, notifier, settings)
    asyncio.run(monitor.poll())
    assert "ausearch_config" not in runner.names


def test_ausearch_rc1_is_not_an_error(settings, storage, runner, notifier, monkeypatch):
    """rc=1 у ausearch — «нет событий»; это не должно давать critical."""
    import asyncio

    monkeypatch.setattr(blindspots, "time", Clock())
    healthy(runner)
    runner.set("ausearch_config", CommandResult(1, "", ""))
    monitor = make_monitor(runner, storage, notifier, settings)
    asyncio.run(monitor.poll())
    assert notifier.alerts == []


def test_ausearch_real_error(settings, storage, runner, notifier, monkeypatch):
    import asyncio

    monkeypatch.setattr(blindspots, "time", Clock())
    healthy(runner)
    runner.set(
        "ausearch_config",
        CommandResult(1, "", "Error opening config file (/etc/audit/auditd.conf)"),
    )
    monitor = make_monitor(runner, storage, notifier, settings)
    asyncio.run(monitor.poll())
    assert notifier.kinds == [KIND_CRITICAL]
    assert "ausearch" in notifier.alerts[0][1]


def test_is_active_is_primary_liveness_probe(settings, storage, runner, notifier, monkeypatch):
    import asyncio

    monkeypatch.setattr(blindspots, "time", Clock())
    healthy(runner)
    monitor = make_monitor(runner, storage, notifier, settings)
    asyncio.run(monitor.poll())
    names = runner.names
    assert names.index("auditd_active") < names.index("ausearch_config")


def test_journal_silence_alert_and_recovery(settings, storage, runner, notifier, monkeypatch):
    import asyncio

    clock = Clock(1_000_000.0)
    monkeypatch.setattr(blindspots, "time", clock)
    healthy(runner)
    old = journal_json(clock.value - 16 * 60, "old record")
    fresh = journal_json(clock.value, "fresh record")
    runner.set(
        "journal_last",
        CommandResult(0, old, ""),
        CommandResult(0, old, ""),
        CommandResult(0, fresh, ""),
    )
    monitor = make_monitor(runner, storage, notifier, settings)

    asyncio.run(monitor.poll())
    assert notifier.kinds == [KIND_CRITICAL]
    assert "нет новых записей journald" in notifier.alerts[0][1]

    asyncio.run(monitor.poll())
    assert notifier.kinds == [KIND_CRITICAL]

    asyncio.run(monitor.poll())
    assert notifier.kinds == [KIND_CRITICAL, KIND_RECOVERED]


def test_journal_recent_entries_no_alert(settings, storage, runner, notifier, monkeypatch):
    import asyncio

    clock = Clock(1_000_000.0)
    monkeypatch.setattr(blindspots, "time", clock)
    healthy(runner)
    runner.set("journal_last", CommandResult(0, journal_json(clock.value - 10, "x"), ""))
    monitor = make_monitor(runner, storage, notifier, settings)
    asyncio.run(monitor.poll())
    assert notifier.alerts == []


def test_auditd_restart_detected(settings, storage, runner, notifier, monkeypatch):
    import asyncio

    monkeypatch.setattr(blindspots, "time", Clock())
    healthy(runner)
    runner.set(
        "auditd_started",
        CommandResult(0, "Sat 2026-12-06 10:00:00 MSK\n", ""),
        CommandResult(0, "Sat 2026-12-06 10:00:00 MSK\n", ""),
        CommandResult(0, "Sat 2026-12-06 11:30:00 MSK\n", ""),
    )
    monitor = make_monitor(runner, storage, notifier, settings)

    asyncio.run(monitor.poll())
    asyncio.run(monitor.poll())
    assert notifier.alerts == []

    asyncio.run(monitor.poll())
    assert notifier.kinds == [KIND_CRITICAL]
    assert "auditd перезапускался" in notifier.alerts[0][1]
