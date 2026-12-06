"""Тесты auditd: парсинг `ausearch -i`, CONFIG_CHANGE, дедуп по serial, алерты."""

from __future__ import annotations

import logging
import time
from datetime import datetime

import pytest

import monitor.audit as audit
from monitor.audit import AuditMonitor, format_record, parse_ausearch

from conftest import TZ

# Реалистичный вывод `ausearch -i` (время в локальной TZ сервера, uid — имена).
I_SYSCALL = (
    "type=SYSCALL msg=audit(12/06/26 09:55:23.456:4101) : arch=x86_64 "
    "syscall=openat success=yes exit=3 a0=7ffd a1=1 a2=0 a3=0 items=1 "
    "ppid=1234 pid=4321 auid=gva uid=root gid=root euid=root suid=root "
    "fsuid=root egid=root sgid=root fsgid=root tty=pts0 ses=1 comm=vim "
    "exe=/usr/bin/vim.basic subj=unconfined key=admin_keys"
)
I_PROCTITLE = (
    "type=PROCTITLE msg=audit(12/06/26 09:55:23.456:4101) : "
    "proctitle=vim /root/.ssh/authorized_keys"
)
I_PATH = (
    "type=PATH msg=audit(12/06/26 09:55:23.456:4101) : item=0 "
    "name=/root/.ssh/authorized_keys inode=131074 dev=fd:00 mode=0100600 "
    "ouid=root ogid=root rdev=00:00 nametype=NORMAL"
)
I_BLOCK = "\n".join([I_SYSCALL, I_PROCTITLE, I_PATH])

# Сырой (не -i) формат: epoch-время и числовые uid.
RAW_BLOCK = "\n".join(
    [
        "type=SYSCALL msg=audit(1796540123.456:4200) : arch=x86_64 "
        "syscall=openat success=yes auid=1000 uid=0 euid=0 "
        "exe=/usr/bin/vim.basic comm=vim key=admin_keys",
        "type=PROCTITLE msg=audit(1796540123.456:4200) : "
        "proctitle=vim /root/.ssh/authorized_keys",
        "type=PATH msg=audit(1796540123.456:4200) : item=0 "
        "name=/root/.ssh/authorized_keys inode=131074 nametype=NORMAL",
    ]
)

RAW_CONFIG_CHANGE = (
    "type=CONFIG_CHANGE msg=audit(1796540000.000:4100) : auid=1000 ses=1 "
    "op=add_rule key=sshd_config res=1"
)
I_CONFIG_CHANGE = (
    "type=CONFIG_CHANGE msg=audit(12/06/26 09:55:24.000:4102) : auid=gva ses=1 "
    "op=add_rule key=sshd_config res=1"
)


# --- парсинг -----------------------------------------------------------------


def test_parse_i_format_returns_record():
    records = parse_ausearch(I_BLOCK, "admin_keys")
    assert len(records) == 1, (
        "вывод `ausearch -i` не распознан: msg=audit(MM/DD/YY HH:MM:SS.mmm:serial) "
        "не разобран, событие потеряно"
    )


def test_parse_i_format_fields():
    """`ausearch -i` печатает локальное время сервера: tz передаём явно.

    Без явного tz результат зависел бы от TZ машины (падал при TZ=UTC).
    """
    records = parse_ausearch(I_BLOCK, "admin_keys", tz=TZ)
    if not records:
        pytest.fail("запись ausearch -i не распознана (см. test_parse_i_format_returns_record)")
    record = records[0]
    assert record.serial == 4101
    assert record.key == "admin_keys"
    assert record.uid == "root"
    assert record.euid == "root"
    assert record.auid == "gva"
    assert record.exe == "/usr/bin/vim.basic"
    assert record.proctitle == "vim /root/.ssh/authorized_keys"
    assert record.authorized_keys_hit is True
    assert format_record(record, TZ).startswith("ключ auditd: admin_keys")
    expected = datetime(2026, 12, 6, 9, 55, 23, 456000, tzinfo=TZ).timestamp()
    assert abs(record.ts - expected) < 0.01, format_record(record, TZ)


def test_parse_raw_epoch_format_fields():
    records = parse_ausearch(RAW_BLOCK, "admin_keys")
    assert len(records) == 1
    record = records[0]
    assert record.serial == 4200
    assert record.ts == pytest.approx(1796540123.456)
    assert (record.uid, record.euid, record.auid) == ("0", "0", "1000")
    assert record.authorized_keys_hit is True


def test_format_record_contains_all_fields():
    record = parse_ausearch(RAW_BLOCK, "admin_keys")[0]
    text = format_record(record, TZ)
    for fragment in (
        "ключ auditd: admin_keys",
        "serial: 4200",
        "uid: 0, euid: 0, auid: 1000",
        "exe: /usr/bin/vim.basic",
        "команда: vim /root/.ssh/authorized_keys",
        "пути: /root/.ssh/authorized_keys (NORMAL)",
    ):
        assert fragment in text, f"нет {fragment!r} в {text!r}"


def test_parse_raw_config_change():
    records = parse_ausearch(RAW_CONFIG_CHANGE, "CONFIG_CHANGE")
    assert len(records) == 1
    assert records[0].serial == 4100
    assert records[0].config_change is True
    assert records[0].op == "add_rule"
    assert records[0].res == "1"


def test_parse_i_config_change():
    records = parse_ausearch(I_CONFIG_CHANGE, "CONFIG_CHANGE")
    assert len(records) == 1, "CONFIG_CHANGE в формате -i не распознан"
    assert records[0].serial == 4102
    assert records[0].config_change is True


def test_parse_multiple_events():
    output = RAW_BLOCK + "\n----\n" + RAW_CONFIG_CHANGE
    records = parse_ausearch(output, "admin_keys")
    assert [record.serial for record in records] == [4200, 4100]


def test_parse_empty_and_garbage():
    assert parse_ausearch("", "admin_keys") == []
    assert parse_ausearch("<no matches>\n", "admin_keys") == []


def test_new_sudoers_file_detected():
    output = "\n".join(
        [
            "type=SYSCALL msg=audit(1796541000.000:4300) : auid=1000 uid=0 "
            "euid=0 exe=/usr/bin/tee key=sudoers",
            "type=PATH msg=audit(1796541000.000:4300) : item=0 "
            "name=/etc/sudoers.d/90-new inode=1 nametype=CREATE",
        ]
    )
    record = parse_ausearch(output, "sudoers")[0]
    assert record.sudoers_d_new_file == ["/etc/sudoers.d/90-new"]
    assert record.authorized_keys_hit is False


def test_authorized_keys_create_nametype():
    output = "\n".join(
        [
            "type=SYSCALL msg=audit(1796541001.000:4301) : auid=1000 uid=0 "
            "euid=0 exe=/usr/bin/tee key=admin_keys",
            "type=PATH msg=audit(1796541001.000:4301) : item=0 "
            "name=/root/.ssh/authorized_keys nametype=CREATE",
        ]
    )
    assert parse_ausearch(output, "admin_keys")[0].authorized_keys_hit is True


# --- поллер ------------------------------------------------------------------


def make_monitor(runner, storage, notifier, settings) -> AuditMonitor:
    return AuditMonitor(runner, storage, notifier, settings)


def test_poll_first_run_only_sets_checkpoints(settings, storage, runner, notifier):
    import asyncio

    asyncio.run(make_monitor(runner, storage, notifier, settings).poll())
    assert runner.calls == []
    assert notifier.alerts == []
    assert storage.get_state("audit:admin_keys") is not None
    assert storage.get_state("audit:config") is not None


def test_poll_sends_critical_for_authorized_keys(settings, storage, runner, notifier):
    from monitor.runner import CommandResult

    now = time.time()
    storage.set_state("audit:admin_keys", {"ts": now - 60, "serial": 0})
    storage.set_state("audit:config", {"ts": now - 60, "serial": 0})
    runner.set("ausearch_key", CommandResult(0, RAW_BLOCK, ""))
    runner.set("ausearch_config", CommandResult(1, "", ""))
    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    asyncio.run(monitor.poll())

    assert len(notifier.alerts) == 1, notifier.alerts
    kind, text, _ = notifier.alerts[0]
    assert kind == "AUDIT CRITICAL"
    assert "authorized_keys" in text
    assert "serial: 4200" in text

    # повторный опрос тех же данных — без дублей
    runner.set("ausearch_key", CommandResult(0, RAW_BLOCK, ""))
    asyncio.run(monitor.poll())
    assert len(notifier.alerts) == 1


def test_poll_config_change_alert(settings, storage, runner, notifier):
    from monitor.runner import CommandResult

    now = time.time()
    for key in settings.audit_keys:
        storage.set_state(f"audit:{key}", {"ts": now - 60, "serial": 0})
    storage.set_state("audit:config", {"ts": now - 60, "serial": 0})
    runner.always("ausearch_key", CommandResult(1, "", ""))
    runner.set("ausearch_config", CommandResult(0, RAW_CONFIG_CHANGE, ""))
    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    asyncio.run(monitor.poll())
    assert len(notifier.alerts) == 1, notifier.alerts
    kind, text, _ = notifier.alerts[0]
    assert kind == "AUDIT CONFIG"
    assert "serial: 4100" in text


def test_poll_config_change_in_i_format(settings, storage, runner, notifier):
    from monitor.runner import CommandResult

    now = time.time()
    for key in settings.audit_keys:
        storage.set_state(f"audit:{key}", {"ts": now - 60, "serial": 0})
    storage.set_state("audit:config", {"ts": now - 60, "serial": 0})
    runner.always("ausearch_key", CommandResult(1, "", ""))
    runner.set("ausearch_config", CommandResult(0, I_CONFIG_CHANGE, ""))
    monitor = make_monitor(runner, storage, notifier, settings)
    import asyncio

    asyncio.run(monitor.poll())
    assert len(notifier.alerts) == 1, (
        "CONFIG_CHANGE в выводе `ausearch -i` не дошёл до алерта "
        f"({notifier.kinds}) — изменение правил auditd останется незамеченным"
    )


# --- контракт: относительные метки вместо абсолютной даты ---------------------

NOW = datetime(2026, 12, 6, 12, 0, 0, tzinfo=TZ)
START_TODAY = datetime(2026, 12, 6, 0, 0, 0, tzinfo=TZ)
START_YESTERDAY = datetime(2026, 12, 5, 0, 0, 0, tzinfo=TZ)


def set_audit_checkpoints(storage, settings, ts: float) -> None:
    for key in settings.audit_keys:
        storage.set_state(f"audit:{key}", {"ts": ts, "serial": 0})
    storage.set_state("audit:config", {"ts": ts, "serial": 0})


def captured_ts(runner, name: str) -> list[object]:
    return [params["ts"] for params in runner.params_for(name)]


@pytest.mark.parametrize(
    "checkpoint, expected",
    [
        (NOW, "recent"),
        (NOW.timestamp() - 120, "recent"),
        (START_TODAY, "today"),
        (START_TODAY.timestamp() - 1, "yesterday"),
        (START_YESTERDAY, "yesterday"),
        (START_YESTERDAY.timestamp() - 1, "this-week"),
        (NOW.timestamp() - 5 * 86400, "this-week"),
    ],
)
def test_poll_uses_relative_ausearch_ts(
    settings, storage, runner, notifier, monkeypatch, checkpoint, expected
):
    """Poll не передаёт абсолютную дату: только keyword (C-locale strptime %x).

    Свежий чекпойнт (<= 5 мин) -> recent: окно 10 мин дешевле today на большом
    журнале. Иначе checkpoint >= начало сегодня -> today; >= начало вчера ->
    yesterday; старше -> this-week. Ни одно значение не содержит "/" и
    4-значного года.
    """
    from monitor.runner import CommandResult

    ts = checkpoint if isinstance(checkpoint, (int, float)) else checkpoint.timestamp()
    monkeypatch.setattr(audit.time, "time", lambda: NOW.timestamp())
    set_audit_checkpoints(storage, settings, float(ts))
    runner.always("ausearch_key", CommandResult(0, "", ""))
    runner.always("ausearch_config", CommandResult(0, "", ""))

    import asyncio

    asyncio.run(make_monitor(runner, storage, notifier, settings).poll())

    key_ts = captured_ts(runner, "ausearch_key")
    config_ts = captured_ts(runner, "ausearch_config")
    assert key_ts and config_ts, "poll не вызвал ausearch после чекпойнта"
    assert set(key_ts) == {expected}, f"ausearch_key ts={key_ts}"
    assert set(config_ts) == {expected}, f"ausearch_config ts={config_ts}"
    for value in key_ts + config_ts:
        text = str(value)
        assert "/" not in text, f"абсолютная дата в -ts: {text!r}"
        assert len([c for c in text if c.isdigit()]) < 4, f"4-значный год в -ts: {text!r}"


def test_poll_uses_audit_timeout(settings, storage, runner, notifier, monkeypatch):
    """ausearch получает AUDIT_TIMEOUT, а не общий COMMAND_TIMEOUT (4 с)."""
    import asyncio

    from monitor.runner import CommandResult

    monkeypatch.setattr(audit.time, "time", lambda: NOW.timestamp())
    set_audit_checkpoints(storage, settings, NOW.timestamp())
    runner.always("ausearch_key", CommandResult(0, "", ""))
    runner.always("ausearch_config", CommandResult(0, "", ""))
    asyncio.run(make_monitor(runner, storage, notifier, settings).poll())
    ausearch_timeouts = [
        timeout for name, timeout in runner.timeouts if name.startswith("ausearch")
    ]
    assert ausearch_timeouts, "ausearch не вызывался"
    assert set(ausearch_timeouts) == {settings.audit_timeout}


def test_poll_first_run_keeps_previous_behavior(settings, storage, runner, notifier):
    """Без чекпойнта — прежний первый запуск: без ausearch и без алертов."""
    import asyncio

    asyncio.run(make_monitor(runner, storage, notifier, settings).poll())
    assert runner.calls == []
    assert notifier.alerts == []
    assert storage.get_state("audit:admin_keys") is not None


# --- контракт: rc=1 у ausearch ------------------------------------------------


def test_poll_rc1_no_matches_is_silent(settings, storage, runner, notifier, caplog):
    """`<no matches>` — штатное «событий нет»: ни алертов, ни WARNING."""
    from monitor.runner import CommandResult

    caplog.set_level(logging.WARNING)
    set_audit_checkpoints(storage, settings, time.time() - 60)
    runner.always("ausearch_key", CommandResult(1, "", "<no matches>\n"))
    runner.always("ausearch_config", CommandResult(1, "", "<no matches>\n"))

    import asyncio

    asyncio.run(make_monitor(runner, storage, notifier, settings).poll())

    assert notifier.alerts == []
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert warnings == [], [r.getMessage() for r in warnings]


def test_poll_rc1_error_logged_as_warning(settings, storage, runner, notifier, caplog):
    """Иной stderr при rc=1 — WARNING с текстом stderr, без исключения и алерта."""
    from monitor.runner import CommandResult

    stderr = "Error parsing start date (12/06/2026). Month, Day, and Year are required."
    caplog.set_level(logging.WARNING)
    set_audit_checkpoints(storage, settings, time.time() - 60)
    runner.always("ausearch_key", CommandResult(1, "", stderr))
    runner.always("ausearch_config", CommandResult(1, "", stderr))

    import asyncio

    asyncio.run(make_monitor(runner, storage, notifier, settings).poll())

    assert notifier.alerts == []
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert warnings, "ошибка ausearch (rc=1) не залогирована как WARNING"
    assert any("Error parsing start date" in r.getMessage() for r in warnings), [
        r.getMessage() for r in warnings
    ]
