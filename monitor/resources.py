"""Мониторинг ресурсов: диск, память, load, упавшие юниты, reboot, суточный отчёт."""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from datetime import datetime

from config import Settings
from monitor.runner import CommandResult, CommandTimeout, SSHRunner
from monitor.sshd import SOURCE_ACCEPTED
from notify import Notifier
from storage import Storage

_LOG = logging.getLogger(__name__)

_STATE_DISK = "res:disk"
_STATE_MEM = "res:mem"
_STATE_LOAD = "res:load"
_STATE_FAILED = "res:failed"
_STATE_BOOT = "res:boot"
_STATE_DAILY = "res:daily"

# Псевдо-ФС: их заполнение не сигнал администратору (snap-loop и overlay2
# на Ubuntu штатно показывают 100%). Фильтруем только по устройству и точным
# точкам монтирования — реальные ФС под /run/media, /var/lib/docker/volumes
# и т.п. должны оставаться в алертах.
_PSEUDO_DEVICES = frozenset(
    {"tmpfs", "devtmpfs", "overlay", "none", "udev", "ramfs", "squashfs"}
)
_PSEUDO_MOUNTS = frozenset({"/dev", "/run", "/sys", "/proc"})



@dataclass(frozen=True)
class DiskUsage:
    mount: str
    filesystem: str
    used_pct: int
    size_kb: int
    avail_kb: int


@dataclass(frozen=True)
class MemoryUsage:
    total_mb: int
    used_mb: int
    available_mb: int | None

    @property
    def used_pct(self) -> float:
        if self.total_mb <= 0:
            return 0.0
        return self.used_mb * 100.0 / self.total_mb


def parse_df(output: str) -> list[DiskUsage]:
    """Разобрать `df -P`. Строки-заголовки и мусор пропускаются."""
    result: list[DiskUsage] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or stripped.lower().startswith("filesystem"):
            continue
        parts = stripped.split(None, 5)
        if len(parts) < 5:
            continue
        filesystem, size = parts[0], parts[1]
        avail = parts[3]
        capacity = parts[4]
        if len(parts) == 5 or not capacity.endswith("%"):
            continue
        mount = parts[5]
        try:
            used_pct = int(capacity[:-1])
            size_kb = int(size)
            avail_kb = int(avail)
        except ValueError:
            continue
        result.append(
            DiskUsage(
                mount=mount.strip(),
                filesystem=filesystem,
                used_pct=used_pct,
                size_kb=size_kb,
                avail_kb=avail_kb,
            )
        )
    return result


def parse_free(output: str) -> MemoryUsage | None:
    for line in output.splitlines():
        if not line.strip().lower().startswith("mem:"):
            continue
        parts = line.split()
        if len(parts) < 4:
            return None
        try:
            total = int(parts[1])
            used = int(parts[2])
        except ValueError:
            return None
        available = None
        if len(parts) >= 7:
            try:
                available = int(parts[6])
            except ValueError:
                available = None
        return MemoryUsage(total_mb=total, used_mb=used, available_mb=available)
    return None


def parse_loadavg(output: str) -> tuple[float, float, float] | None:
    parts = output.split()
    if len(parts) < 3:
        return None
    try:
        return float(parts[0]), float(parts[1]), float(parts[2])
    except ValueError:
        return None


def parse_failed_units(output: str) -> list[str]:
    """Разобрать `systemctl --failed --plain --no-legend`."""
    units: list[str] = []
    for line in output.splitlines():
        stripped = line.strip().lstrip("●*○").strip()
        if not stripped:
            continue
        parts = stripped.split(None, 4)
        if not parts:
            continue
        unit = parts[0]
        if not unit or unit == "0" or "loaded" in unit:
            continue
        if len(parts) >= 4 and parts[2] != "failed":
            continue
        description = parts[4] if len(parts) > 4 else ""
        units.append(f"{unit} — {description}".strip(" —") if description else unit)
    return units


def parse_nproc(output: str) -> int | None:
    try:
        value = int(output.strip())
    except (TypeError, ValueError):
        return None
    return value if value > 0 else None


def format_kb(kb: int) -> str:
    if kb >= 1024 * 1024:
        return f"{kb / (1024 * 1024):.1f} ГБ"
    if kb >= 1024:
        return f"{kb / 1024:.0f} МБ"
    return f"{kb} КБ"


def disk_level(pct: int, settings: Settings) -> str | None:
    if pct >= settings.disk_crit:
        return "crit"
    if pct >= settings.disk_warn:
        return "warn"
    return None


def is_pseudo_filesystem(usage: DiskUsage) -> bool:
    """True только для loop-устройств, известных псевдо-ФС и служебных mount.

    Широких префиксов нет: `/run/media/...` (ext4/NFS) и
    `/var/lib/docker/volumes/...` — реальные ФС и должны алертиться.
    """
    device = usage.filesystem
    if device.startswith("/dev/loop"):
        return True
    if device in _PSEUDO_DEVICES:
        return True
    mount = usage.mount.rstrip("/") or "/"
    return mount in _PSEUDO_MOUNTS


def real_disks(usages: list[DiskUsage]) -> list[DiskUsage]:
    """Отфильтровать псевдо-ФС, оставив реальные файловые системы."""
    return [usage for usage in usages if not is_pseudo_filesystem(usage)]


class ResourceMonitor:
    """Периодический опрос ресурсов и суточный отчёт."""

    def __init__(
        self,
        runner: SSHRunner,
        storage: Storage,
        notifier: Notifier,
        settings: Settings,
    ) -> None:
        self._runner = runner
        self._storage = storage
        self._notifier = notifier
        self._settings = settings

    # --- инфраструктура ------------------------------------------------------

    async def _safe(self, name: str, **params: object) -> CommandResult | None:
        try:
            return await self._runner.run(name, **params)
        except CommandTimeout:
            _LOG.warning("resources: команда %s не уложилась в таймаут", name)
            return None

    async def _collect(self, *names: str) -> dict[str, CommandResult | None]:
        results = await asyncio.gather(
            *(self._safe(name) for name in names), return_exceptions=True
        )
        collected: dict[str, CommandResult | None] = {}
        for name, item in zip(names, results):
            if isinstance(item, BaseException):
                raise item
            collected[name] = item
        return collected

    # --- poll ----------------------------------------------------------------

    async def poll(self) -> None:
        data = await self._collect(
            "df", "free", "loadavg", "nproc", "failed_units", "boot_id", "uptime_s"
        )
        await self._check_boot(data.get("boot_id"), data.get("uptime_s"))
        await self._check_disk(data.get("df"))
        await self._check_memory(data.get("free"))
        await self._check_load(data.get("loadavg"), data.get("nproc"))
        await self._check_failed(data.get("failed_units"))
        await self.maybe_daily_report()

    # --- проверки ------------------------------------------------------------

    def _disk_state(self) -> dict[str, dict[str, object]]:
        state = self._storage.get_state(_STATE_DISK) or {}
        return {
            str(key): value for key, value in state.items() if isinstance(value, dict)
        }

    async def _check_disk(self, result: CommandResult | None) -> None:
        if result is None or result.rc != 0:
            return
        usages = real_disks(parse_df(result.stdout))
        if not usages:
            return
        state = self._disk_state()
        now = time.time()
        for usage in usages:
            previous = state.get(usage.mount, {})
            old_level = previous.get("level") if isinstance(previous, dict) else None
            level = disk_level(usage.used_pct, self._settings)
            state[usage.mount] = {"level": level, "pct": usage.used_pct}
            if level == old_level:
                continue
            if level in ("warn", "crit"):
                text = (
                    f"Диск {usage.mount}: {usage.used_pct}% занято "
                    f"({level.upper()}), свободно {format_kb(usage.avail_kb)} "
                    f"из {format_kb(usage.size_kb)} ({usage.filesystem})"
                )
                kind = "ДИСК"
                await self._notifier.send_alert(kind, text, now)
                _LOG.warning("resources: диск %s %s", usage.mount, level)
            elif old_level in ("warn", "crit"):
                text = (
                    f"Диск {usage.mount}: уровень вернулся в норму "
                    f"({usage.used_pct}%, свободно {format_kb(usage.avail_kb)})"
                )
                await self._notifier.send_alert("ДИСК", text, now)
        # убираем исчезнувшие монтирования
        known = {usage.mount for usage in usages}
        for mount in list(state):
            if mount not in known:
                del state[mount]
        self._storage.set_state(_STATE_DISK, state)

    async def _check_memory(self, result: CommandResult | None) -> None:
        if result is None or result.rc != 0:
            return
        memory = parse_free(result.stdout)
        if memory is None:
            return
        pct = memory.used_pct
        state = self._storage.get_state(_STATE_MEM) or {}
        alerted = bool(state.get("alerted", False))
        if pct >= self._settings.mem_crit and not alerted:
            text = (
                f"Память: {pct:.1f}% занято "
                f"({memory.used_mb} из {memory.total_mb} МБ"
                + (
                    f", доступно {memory.available_mb} МБ"
                    if memory.available_mb is not None
                    else ""
                )
                + ")"
            )
            await self._notifier.send_alert("ПАМЯТЬ", text, time.time())
            alerted = True
            _LOG.warning("resources: память %.1f%%", pct)
        elif alerted and pct < self._settings.mem_crit:
            alerted = False
        self._storage.set_state(
            _STATE_MEM, {"alerted": alerted, "pct": round(pct, 1)}
        )

    async def _check_load(
        self,
        load_result: CommandResult | None,
        nproc_result: CommandResult | None,
    ) -> None:
        if load_result is None or load_result.rc != 0:
            return
        loads = parse_loadavg(load_result.stdout)
        cores = parse_nproc(nproc_result.stdout) if nproc_result is not None else None
        if loads is None or cores is None:
            return
        load1 = loads[0]
        threshold = self._settings.load_multiplier * cores
        now = time.time()
        state = self._storage.get_state(_STATE_LOAD) or {}
        exceeded_since = state.get("exceeded_since")
        alerted = bool(state.get("alerted", False))

        if load1 > threshold:
            if not isinstance(exceeded_since, (int, float)):
                exceeded_since = now
            sustained = now - float(exceeded_since)
            if (
                not alerted
                and sustained >= self._settings.load_sustain_min * 60
            ):
                text = (
                    f"Load average {load1:.2f} > {threshold:.1f} "
                    f"({self._settings.load_multiplier:g}×{cores} ядер) "
                    f"дольше {self._settings.load_sustain_min} мин "
                    f"(load 1/5/15: {loads[0]:.2f}/{loads[1]:.2f}/{loads[2]:.2f})"
                )
                await self._notifier.send_alert("НАГРУЗКА", text, now)
                alerted = True
                _LOG.warning("resources: перегрузка load1=%.2f", load1)
        else:
            exceeded_since = None
            alerted = False

        self._storage.set_state(
            _STATE_LOAD,
            {"exceeded_since": exceeded_since, "alerted": alerted},
        )

    async def _check_failed(self, result: CommandResult | None) -> None:
        if result is None or result.rc != 0:
            return
        current = parse_failed_units(result.stdout)
        state = self._storage.get_state(_STATE_FAILED)
        previous = state.get("units", []) if isinstance(state, dict) else []
        previous_names = {str(u).split(" — ")[0] for u in previous}
        current_names = {u.split(" — ")[0] for u in current}
        now = time.time()

        first_run = state is None
        new_units = [u for u in current if u.split(" — ")[0] not in previous_names]
        restored = sorted(previous_names - current_names)

        for unit in new_units:
            text = f"Упавший юнит: {unit}"
            await self._notifier.send_alert("СЕРВИСЫ", text, now)
            _LOG.warning("resources: упавший юнит %s", unit)
        for unit in restored:
            text = f"Юнит восстановлен: {unit}"
            await self._notifier.send_alert("СЕРВИСЫ", text, now)
            _LOG.info("resources: юнит восстановлен %s", unit)

        if first_run:
            _LOG.info("resources: первичный список упавших юнитов (%d)", len(current))
        self._storage.set_state(_STATE_FAILED, {"units": current})

    async def _check_boot(
        self,
        boot_result: CommandResult | None,
        uptime_result: CommandResult | None,
    ) -> None:
        if boot_result is None or boot_result.rc != 0:
            return
        boot_id = boot_result.stdout.strip()
        if not boot_id:
            return
        state = self._storage.get_state(_STATE_BOOT)
        previous = state.get("boot_id") if isinstance(state, dict) else None
        if previous is None:
            self._storage.set_state(_STATE_BOOT, {"boot_id": boot_id})
            _LOG.info("resources: сохранён boot_id=%s", boot_id)
            return
        if previous == boot_id:
            return
        started_at = ""
        if uptime_result is not None and uptime_result.rc == 0:
            started_at = uptime_result.stdout.strip()
        text = "Сервер перезагружен"
        if started_at:
            text += f", система запущена {started_at}"
        await self._notifier.send_alert("ПЕРЕЗАГРУЗКА", text, time.time())
        _LOG.warning("resources: boot_id изменился (%s → %s)", previous, boot_id)
        self._storage.set_state(_STATE_BOOT, {"boot_id": boot_id})

    # --- суточный отчёт ------------------------------------------------------

    def _report_due(self) -> tuple[bool, str]:
        now = datetime.now(self._settings.tz)
        today = now.date().isoformat()
        state = self._storage.get_state(_STATE_DAILY) or {}
        if state.get("last_report") == today:
            return False, today
        target = now.replace(
            hour=self._settings.daily_report_at.hour,
            minute=self._settings.daily_report_at.minute,
            second=0,
            microsecond=0,
        )
        return now >= target, today

    async def maybe_daily_report(self) -> None:
        due, today = self._report_due()
        if not due:
            return
        data = await self._collect(
            "uptime_p",
            "uptime_s",
            "df",
            "free",
            "loadavg",
            "nproc",
            "failed_units",
            "hostname",
        )
        now = datetime.now(self._settings.tz)
        day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        logins = self._storage.count_events(
            SOURCE_ACCEPTED, day_start.timestamp()
        )
        sudo_sessions = self._storage.count_events("sudoio", day_start.timestamp())

        lines = [f"Ежедневный отчёт за {today}"]

        def value(name: str) -> str:
            item = data.get(name)
            return item.stdout.strip() if item is not None and item.rc == 0 else "н/д"

        lines.append(f"Хост: {value('hostname')}")
        lines.append(f"Uptime: {value('uptime_p')} (с {value('uptime_s')})")
        loads = parse_loadavg(value("loadavg"))
        load_text = (
            f"{loads[0]:.2f}/{loads[1]:.2f}/{loads[2]:.2f}" if loads else "н/д"
        )
        cores = parse_nproc(value("nproc"))
        lines.append(
            f"Load 1/5/15: {load_text} (ядер: {cores if cores is not None else 'н/д'})"
        )

        df_result = data.get("df")
        if df_result is not None and df_result.rc == 0:
            disks = sorted(
                real_disks(parse_df(df_result.stdout)), key=lambda d: -d.used_pct
            )
            for usage in disks[:5]:
                mark = disk_level(usage.used_pct, self._settings)
                suffix = f" — {mark.upper()}" if mark else ""
                lines.append(
                    f"Диск {usage.mount}: {usage.used_pct}% "
                    f"(свободно {format_kb(usage.avail_kb)}){suffix}"
                )

        free_result = data.get("free")
        if free_result is not None and free_result.rc == 0:
            memory = parse_free(free_result.stdout)
            if memory is not None:
                lines.append(
                    f"Память: {memory.used_pct:.1f}% "
                    f"({memory.used_mb} из {memory.total_mb} МБ)"
                )

        failed_result = data.get("failed_units")
        failed_units = (
            parse_failed_units(failed_result.stdout)
            if failed_result is not None and failed_result.rc == 0
            else []
        )
        lines.append(
            "Упавшие юниты: "
            + (", ".join(failed_units) if failed_units else "нет")
        )
        lines.append(f"SSH-входов за сутки: {logins}")
        lines.append(f"sudo-сессий за сутки: {sudo_sessions}")

        await self._notifier.send_output(
            "\n".join(lines), header=f"Отчёт {self._settings.mon_host}"
        )
        self._storage.set_state(_STATE_DAILY, {"last_report": today})
        _LOG.info("resources: отправлен суточный отчёт %s", today)
