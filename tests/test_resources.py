"""Тесты ресурсов: df/free/load/failed/boot_id и суточный отчёт."""

from __future__ import annotations

import re
from datetime import datetime

import pytest

import monitor.resources as resources
from monitor.resources import (
    ResourceMonitor,
    disk_level,
    format_kb,
    parse_df,
    parse_failed_units,
    parse_free,
    parse_loadavg,
    parse_nproc,
)
from monitor.runner import CommandResult

from conftest import TZ

DF_REAL = """Filesystem     1024-blocks     Used Available Capacity Mounted on
udev                989660        0    989660       0% /dev
tmpfs               202096     1200    200896       1% /run
/dev/loop0           63488    63488         0     100% /snap/core20/2318
/dev/loop1           63488    63488         0     100% /snap/lxd/24322
overlay           10485760 10485760         0     100% /var/lib/docker/overlay2/abc/merged
/dev/vda1        102400000 93184000   9216000      91% /
"""

FREE_OK = """               total        used        free      shared  buff/cache   available
Mem:            7862        7000         200          50         600         500
Swap:           2047           0        2047
"""

FREE_CRIT = FREE_OK.replace("Mem:            7862        7000", "Mem:            7862        7500")

FAILED_UNITS = "● nginx.service loaded failed failed A high performance web server\n"


# --- чистые парсеры ----------------------------------------------------------


def test_parse_df_realistic():
    usages = parse_df(DF_REAL)
    assert [usage.mount for usage in usages] == [
        "/dev",
        "/run",
        "/snap/core20/2318",
        "/snap/lxd/24322",
        "/var/lib/docker/overlay2/abc/merged",
        "/",
    ]
    root = usages[-1]
    assert root.used_pct == 91 and root.size_kb == 102400000 and root.avail_kb == 9216000


def test_parse_df_skips_header_and_garbage():
    output = "Filesystem 1024-blocks Used Available Capacity Mounted on\nbad line\n"
    assert parse_df(output) == []


def test_parse_free():
    memory = parse_free(FREE_OK)
    assert memory is not None
    assert (memory.total_mb, memory.used_mb, memory.available_mb) == (7862, 7000, 500)
    assert memory.used_pct == pytest.approx(89.04, abs=0.01)


def test_parse_free_without_mem_line():
    assert parse_free("nothing here\n") is None


def test_parse_loadavg():
    assert parse_loadavg("0.52 0.58 0.59 1/234 5678\n") == (0.52, 0.58, 0.59)
    assert parse_loadavg("garbage") is None


def test_parse_nproc():
    assert parse_nproc("4\n") == 4
    assert parse_nproc("0") is None
    assert parse_nproc("abc") is None


def test_parse_failed_units():
    assert parse_failed_units(FAILED_UNITS) == [
        "nginx.service — A high performance web server"
    ]
    assert parse_failed_units("") == []
    assert parse_failed_units("nginx.service loaded failed failed A web server") == [
        "nginx.service — A web server"
    ]


def test_disk_level_and_format():
    class S:
        disk_warn = 80
        disk_crit = 90

    assert disk_level(79, S) is None
    assert disk_level(80, S) == "warn"
    assert disk_level(90, S) == "crit"
    assert format_kb(512) == "512 КБ"
    assert format_kb(2048 * 1024) == "2.0 ГБ"


# --- проверки по состоянию ---------------------------------------------------


def make_monitor(runner, storage, notifier, settings) -> ResourceMonitor:
    return ResourceMonitor(runner, storage, notifier, settings)


def alerted_mounts(notifier) -> set[str]:
    mounts = set()
    for _, text, _ in notifier.alerts:
        match = re.search(r"Диск (\S+):", text)
        if match:
            mounts.add(match.group(1))
    return mounts


def test_disk_alert_only_for_real_filesystems(settings, storage, runner, notifier):
    """overlay/tmpfs/snap-loop на 100% — шум; алерт только по реальному ФС."""
    import asyncio

    monitor = make_monitor(runner, storage, notifier, settings)
    asyncio.run(monitor._check_disk(CommandResult(0, DF_REAL, "")))

    assert alerted_mounts(notifier) == {"/"}, (
        "алерты по псевдо-ФС: " f"{alerted_mounts(notifier)}"
    )


DF_MIXED = """Filesystem     1024-blocks     Used Available Capacity Mounted on
tmpfs               202096    202096         0     100% /run
devtmpfs            989660    989660         0     100% /dev
/dev/loop3           63488     63488         0     100% /snap/core22/123
overlay           10485760  10485760         0     100% /var/lib/docker/overlay2/abc/merged
none                102400     97280      5120      95% /mnt/none-bind
/dev/vda1        102400000  93184000   9216000      91% /
/dev/sdb1           204800    194560     10240      95% /run/media/user/backup
host:/export       1048576    995000     50000      95% /var/lib/docker/volumes/x
"""

# Контракт: исключаются только device /dev/loop*, псевдо-типы из набора и
# служебные точки монтирования; реальная ФС (в т.ч. NFS) включается.
MIXED_REAL_MOUNTS = {"/", "/run/media/user/backup", "/var/lib/docker/volumes/x"}


def test_real_disks_contract(settings):
    """Уточнённый контракт D3: фильтр по device/точной точке, не по префиксу."""
    usages = parse_df(DF_MIXED)
    kept = {usage.mount for usage in resources.real_disks(usages)}
    assert kept == MIXED_REAL_MOUNTS, f"real_disks вернул {sorted(kept)}"


def test_disk_alerts_real_fs_not_pseudo(settings, storage, runner, notifier):
    """`/dev/sdb1 95% /run/media/...` и NFS дают crit; loop/overlay/tmpfs/none — нет."""
    import asyncio

    monitor = make_monitor(runner, storage, notifier, settings)
    asyncio.run(monitor._check_disk(CommandResult(0, DF_MIXED, "")))

    assert alerted_mounts(notifier) == MIXED_REAL_MOUNTS, (
        "неверный набор crit-алертов по дискам: "
        f"{sorted(alerted_mounts(notifier))}"
    )


def test_disk_level_transitions(settings, storage, runner, notifier):
    import asyncio

    monitor = make_monitor(runner, storage, notifier, settings)

    def output(pct: int) -> CommandResult:
        return CommandResult(
            0,
            "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
            f"/dev/vda1 102400 81920 20480 {pct}% /\n",
            "",
        )

    asyncio.run(monitor._check_disk(output(85)))
    asyncio.run(monitor._check_disk(output(95)))
    asyncio.run(monitor._check_disk(output(95)))
    asyncio.run(monitor._check_disk(output(50)))
    asyncio.run(monitor._check_disk(output(50)))

    kinds = notifier.kinds
    assert kinds == ["ДИСК", "ДИСК", "ДИСК"]
    assert "WARN" in notifier.alerts[0][1]
    assert "CRIT" in notifier.alerts[1][1]
    assert "вернулся в норму" in notifier.alerts[2][1]


def test_memory_alert_once_with_reset(settings, storage, runner, notifier):
    import asyncio

    monitor = make_monitor(runner, storage, notifier, settings)
    asyncio.run(monitor._check_memory(CommandResult(0, FREE_OK, "")))
    asyncio.run(monitor._check_memory(CommandResult(0, FREE_CRIT, "")))
    asyncio.run(monitor._check_memory(CommandResult(0, FREE_CRIT, "")))
    asyncio.run(monitor._check_memory(CommandResult(0, FREE_OK, "")))
    asyncio.run(monitor._check_memory(CommandResult(0, FREE_CRIT, "")))

    assert notifier.kinds == ["ПАМЯТЬ", "ПАМЯТЬ"]


class Clock:
    def __init__(self, value: float = 1000.0) -> None:
        self.value = value

    def time(self) -> float:
        return self.value

    def monotonic(self) -> float:
        return self.value


def test_load_alert_after_sustained_threshold(settings, storage, runner, notifier, monkeypatch):
    import asyncio

    monkeypatch.setattr(resources, "time", Clock(1000.0))
    clock = resources.time
    monitor = make_monitor(runner, storage, notifier, settings)
    load = CommandResult(0, "5.00 4.50 3.00 2/100 1234\n", "")
    cores = CommandResult(0, "2\n", "")

    asyncio.run(monitor._check_load(load, cores))  # начало превышения
    clock.value = 1300.0
    asyncio.run(monitor._check_load(load, cores))  # 5 мин — рано
    assert notifier.alerts == []

    clock.value = 1600.0
    asyncio.run(monitor._check_load(load, cores))  # 10 мин — алерт
    assert len(notifier.alerts) == 1
    assert notifier.alerts[0][0] == "НАГРУЗКА"

    clock.value = 1700.0
    asyncio.run(monitor._check_load(load, cores))  # без дубля
    assert len(notifier.alerts) == 1


def test_load_below_threshold_resets(settings, storage, runner, notifier, monkeypatch):
    import asyncio

    monkeypatch.setattr(resources, "time", Clock(1000.0))
    clock = resources.time
    monitor = make_monitor(runner, storage, notifier, settings)
    high = CommandResult(0, "5.00 4.50 3.00 2/100 1\n", "")
    low = CommandResult(0, "0.10 0.20 0.30 2/100 1\n", "")
    cores = CommandResult(0, "2\n", "")

    asyncio.run(monitor._check_load(high, cores))
    clock.value = 1600.0
    asyncio.run(monitor._check_load(high, cores))
    assert len(notifier.alerts) == 1

    clock.value = 1700.0
    asyncio.run(monitor._check_load(low, cores))
    clock.value = 1800.0
    asyncio.run(monitor._check_load(high, cores))
    assert len(notifier.alerts) == 1  # отсчёт начался заново

    clock.value = 2400.0
    asyncio.run(monitor._check_load(high, cores))
    assert len(notifier.alerts) == 2


def test_failed_units_appear_and_recover(settings, storage, runner, notifier):
    import asyncio

    monitor = make_monitor(runner, storage, notifier, settings)
    asyncio.run(monitor._check_failed(CommandResult(0, "", "")))
    assert notifier.alerts == []

    asyncio.run(monitor._check_failed(CommandResult(0, FAILED_UNITS, "")))
    assert len(notifier.alerts) == 1
    assert "Упавший юнит: nginx.service" in notifier.alerts[0][1]

    asyncio.run(monitor._check_failed(CommandResult(0, FAILED_UNITS, "")))
    assert len(notifier.alerts) == 1

    asyncio.run(monitor._check_failed(CommandResult(0, "", "")))
    assert len(notifier.alerts) == 2
    assert "восстановлен: nginx.service" in notifier.alerts[1][1]


def test_reboot_detected_by_boot_id(settings, storage, runner, notifier):
    import asyncio

    monitor = make_monitor(runner, storage, notifier, settings)
    first = CommandResult(0, "boot-id-1\n", "")
    uptime = CommandResult(0, "2026-12-06 10:00:00\n", "")
    asyncio.run(monitor._check_boot(first, uptime))
    assert notifier.alerts == []

    asyncio.run(monitor._check_boot(first, uptime))
    assert notifier.alerts == []

    asyncio.run(monitor._check_boot(CommandResult(0, "boot-id-2\n", ""), uptime))
    assert len(notifier.alerts) == 1
    assert notifier.alerts[0][0] == "ПЕРЕЗАГРУЗКА"
    assert "2026-12-06 10:00:00" in notifier.alerts[0][1]


class FakeDatetime(datetime):
    fixed: datetime

    @classmethod
    def now(cls, tz=None):  # noqa: D401 - совместимость с datetime.now(tz)
        value = cls.fixed
        return value.astimezone(tz) if tz is not None else value


def test_daily_report_exactly_once(settings, storage, runner, notifier, monkeypatch):
    import asyncio

    monkeypatch.setattr(resources, "datetime", FakeDatetime)
    monitor = make_monitor(runner, storage, notifier, settings)

    FakeDatetime.fixed = datetime(2026, 12, 6, 8, 59, 0, tzinfo=TZ)
    asyncio.run(monitor.maybe_daily_report())
    assert notifier.outputs == []

    FakeDatetime.fixed = datetime(2026, 12, 6, 9, 0, 0, tzinfo=TZ)
    asyncio.run(monitor.maybe_daily_report())
    assert len(notifier.outputs) == 1
    header, body = notifier.outputs[0]
    assert "Отчёт" in (header or "")
    assert "Ежедневный отчёт за 2026-12-06" in body
    assert "SSH-входов за сутки" in body

    FakeDatetime.fixed = datetime(2026, 12, 6, 9, 5, 0, tzinfo=TZ)
    asyncio.run(monitor.maybe_daily_report())
    assert len(notifier.outputs) == 1, "суточный отчёт отправлен дважды"

    FakeDatetime.fixed = datetime(2026, 12, 7, 9, 0, 1, tzinfo=TZ)
    asyncio.run(monitor.maybe_daily_report())
    assert len(notifier.outputs) == 2
