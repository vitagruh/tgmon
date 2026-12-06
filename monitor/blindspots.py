"""«Слепые зоны»: недоступность SSH, остановка auditd/журнала, перезапуск auditd."""

from __future__ import annotations

import logging
import time

from config import Settings
from monitor.runner import CommandTimeout, SSHUnavailable, SSHRunner
from monitor.sshd import format_ts, parse_journal_line
from notify import Notifier
from storage import Storage

_LOG = logging.getLogger(__name__)

_S_SSH = "bs:ssh"
_S_AUDIT = "bs:audit"
_S_JOURNAL = "bs:journal"
_S_AUDIT_START = "bs:audit_start"

KIND_CRITICAL = "МОНИТОРИНГ ОСЛЕП"
KIND_RECOVERED = "МОНИТОРИНГ"


class BlindspotMonitor:
    """Проверяет, что бот действительно видит сервер и его логи."""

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

    async def poll(self) -> None:
        if not await self._check_ssh():
            return
        await self._check_audit()
        await self._check_journal()
        await self._check_audit_start()

    # --- SSH -----------------------------------------------------------------

    async def _check_ssh(self) -> bool:
        state = self._storage.get_state(_S_SSH) or {}
        fails = int(state.get("fails", 0))
        alerted = bool(state.get("alerted", False))
        alive = True
        try:
            result = await self._runner.run("hostname")
            if result.rc != 0:
                alive = False
        except (SSHUnavailable, CommandTimeout) as exc:
            _LOG.warning("blindspots: SSH-проба не удалась: %s", exc)
            alive = False

        now = time.time()
        if alive:
            if alerted:
                await self._notifier.send_alert(
                    KIND_RECOVERED,
                    f"Связь с сервером восстановлена, мониторинг продолжает работу "
                    f"(недоступность была зафиксирована в "
                    f"{format_ts(float(state.get('since', now)), self._settings.tz)})",
                    now,
                )
                _LOG.warning("blindspots: SSH восстановлен")
            self._storage.set_state(_S_SSH, {"fails": 0, "alerted": False})
            return True

        fails += 1
        if not isinstance(state.get("since"), (int, float)):
            since = now
        else:
            since = float(state["since"])
        if fails >= self._settings.ssh_fail_cycles and not alerted:
            await self._notifier.send_alert(
                KIND_CRITICAL,
                f"SSH недоступен {fails} циклов подряд с "
                f"{format_ts(since, self._settings.tz)} — бот не видит сервер",
                now,
            )
            alerted = True
            _LOG.error("blindspots: SSH недоступен %d циклов подряд", fails)
        self._storage.set_state(
            _S_SSH, {"fails": fails, "alerted": alerted, "since": since}
        )
        return False

    # --- auditd --------------------------------------------------------------

    async def _check_audit(self) -> None:
        problems: list[str] = []
        try:
            active = await self._runner.run("auditd_active")
            status = active.stdout.strip()
            if status != "active":
                problems.append(f"auditd не активен (status={status or 'empty'})")
        except (SSHUnavailable, CommandTimeout) as exc:
            problems.append(f"не удалось проверить auditd: {exc}")

        if not problems:
            try:
                probe = await self._runner.run(
                    "ausearch_config",
                    ts="recent",
                    timeout=self._settings.audit_timeout,
                )
                if probe.rc not in (0, 1):
                    problems.append(
                        f"ausearch возвращает ошибку (rc={probe.rc}: "
                        f"{probe.stderr.strip()[:200]})"
                    )
                elif "Error" in probe.stderr or "error" in probe.stderr:
                    problems.append(
                        f"ausearch ошибка: {probe.stderr.strip()[:200]}"
                    )
            except CommandTimeout:
                problems.append("ausearch не уложился в таймаут")
            except SSHUnavailable:
                return

        await self._apply_audit_state(problems)

    async def _apply_audit_state(self, problems: list[str]) -> None:
        state = self._storage.get_state(_S_AUDIT) or {}
        alerted = bool(state.get("alerted", False))
        now = time.time()
        if problems and not alerted:
            await self._notifier.send_alert(
                KIND_CRITICAL,
                "аудит недоступен: " + "; ".join(problems),
                now,
            )
            _LOG.error("blindspots: аудит недоступен: %s", problems)
            self._storage.set_state(
                _S_AUDIT, {"alerted": True, "problems": problems, "since": now}
            )
        elif problems and alerted:
            self._storage.set_state(
                _S_AUDIT,
                {
                    "alerted": True,
                    "problems": problems,
                    "since": float(state.get("since", now)),
                },
            )
        elif not problems and alerted:
            await self._notifier.send_alert(
                KIND_RECOVERED,
                "auditd снова доступен, аудит восстановлен",
                now,
            )
            _LOG.warning("blindspots: аудит восстановлен")
            self._storage.set_state(_S_AUDIT, {"alerted": False, "problems": []})

    # --- journal -------------------------------------------------------------

    async def _check_journal(self) -> None:
        try:
            result = await self._runner.run("journal_last")
        except (SSHUnavailable, CommandTimeout) as exc:
            _LOG.warning("blindspots: journalctl -n 1 не выполнена: %s", exc)
            return
        if result.rc != 0:
            _LOG.warning(
                "blindspots: journalctl rc=%d: %s",
                result.rc,
                result.stderr.strip()[:200],
            )
            return
        last_ts: float | None = None
        for line in result.stdout.splitlines():
            parsed = parse_journal_line(line)
            if parsed is not None:
                last_ts = parsed[0]
                break
        if last_ts is None:
            return

        silence = time.time() - last_ts
        limit = self._settings.log_silence_min * 60
        state = self._storage.get_state(_S_JOURNAL) or {}
        alerted = bool(state.get("alerted", False))
        now = time.time()
        if silence > limit and not alerted:
            await self._notifier.send_alert(
                KIND_CRITICAL,
                f"нет новых записей journald дольше {self._settings.log_silence_min} мин "
                f"(последняя: {format_ts(last_ts, self._settings.tz)}) при живом SSH",
                now,
            )
            _LOG.error(
                "blindspots: журнал молчит %.1f мин", silence / 60
            )
            self._storage.set_state(
                _S_JOURNAL, {"alerted": True, "last_ts": last_ts, "since": now}
            )
        elif silence <= limit and alerted:
            await self._notifier.send_alert(
                KIND_RECOVERED,
                f"journald снова пишет записи "
                f"(последняя: {format_ts(last_ts, self._settings.tz)})",
                now,
            )
            _LOG.info("blindspots: журнал восстановлен")
            self._storage.set_state(_S_JOURNAL, {"alerted": False, "last_ts": last_ts})
        else:
            self._storage.set_state(
                _S_JOURNAL,
                {
                    "alerted": alerted,
                    "last_ts": last_ts,
                    "since": float(state.get("since", now)),
                },
            )

    # --- перезапуск auditd ---------------------------------------------------

    async def _check_audit_start(self) -> None:
        try:
            result = await self._runner.run("auditd_started")
        except (SSHUnavailable, CommandTimeout) as exc:
            _LOG.warning("blindspots: ActiveEnterTimestamp не получен: %s", exc)
            return
        if result.rc != 0:
            return
        value = result.stdout.strip()
        if not value or value == "n/a":
            return
        state = self._storage.get_state(_S_AUDIT_START)
        previous = state.get("value") if isinstance(state, dict) else None
        if previous is None:
            self._storage.set_state(_S_AUDIT_START, {"value": value})
            return
        if previous == value:
            return
        await self._notifier.send_alert(
            KIND_CRITICAL,
            f"auditd перезапускался: ActiveEnterTimestamp изменился "
            f"({previous} → {value})",
            time.time(),
        )
        _LOG.error("blindspots: auditd перезапущен (%s → %s)", previous, value)
        self._storage.set_state(_S_AUDIT_START, {"value": value})
