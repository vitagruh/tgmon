"""Мониторинг новых sudo-сессий через `sudoreplay -l`."""

from __future__ import annotations

import hashlib
import logging
import re
import time
from dataclasses import dataclass
from datetime import datetime

from config import Settings
from monitor.runner import CommandTimeout, SSHRunner
from notify import Notifier
from storage import Storage

_LOG = logging.getLogger(__name__)

SOURCE_SUDO = "sudoio"

_CHECKPOINT = "sudoio"
_SHELL_COMMANDS = frozenset(
    {"/bin/bash", "/usr/bin/bash", "/bin/sh", "/usr/bin/su"}
)

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# Реальный формат sudo >= 1.9 (см. list_session в sudoreplay.c):
#   Dec  6 17:00:00 2026 : vasyan : HOST=web1 ; TTY=pts/0 ; CWD=/home/vasyan ;
#   USER=root ; TSID=01G712 ; COMMAND=/bin/bash
# Cтарый sudo 1.8 печатает то же без TSID. Дополнительно поддерживаем
# гипотетический префикс `ID : date : user : ...`.
_DATE_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hms>\d{2}:\d{2}:\d{2})"
    r"(?:\s+(?P<year>\d{4}))?"
    r"\s+:\s+(?P<user>[^:]+?)\s+:\s+(?P<fields>.*)$"
)
_IDENT_PREFIX_RE = re.compile(
    r"^(?P<ident>[0-9A-Za-z][0-9A-Za-z._-]{3,}(?::\d{1,12})?)\s+:\s+"
    r"(?P<rest>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}.*)$"
)
_TTY_RE = re.compile(r"TTY=(\S+)")
_RUNAS_RE = re.compile(r"USER=(\S+)")
_COMMAND_RE = re.compile(r"COMMAND=(.*)$")
_TSID_RE = re.compile(r"(?<![\w])(?:TSID|ID|SEQ)=(\S+)")
_SEQ_RE = re.compile(r"^\d{1,12}$")


@dataclass(frozen=True)
class SudoSession:
    ident: str | None
    seq: str | None
    ts: float
    user: str
    tty: str | None
    run_as: str | None
    command: str
    raw: str

    @property
    def interactive_root_shell(self) -> bool:
        first = self.command.strip().split(" ", 1)[0] if self.command.strip() else ""
        return first in _SHELL_COMMANDS

    @property
    def dedupe_id(self) -> str:
        if self.ident:
            return f"{self.ident}:{self.seq}" if self.seq else self.ident
        digest = hashlib.sha1(self.raw.encode("utf-8", "replace")).hexdigest()
        return f"h:{digest}"

    @property
    def replay_hint(self) -> str:
        if self.ident:
            ident = f"{self.ident}:{self.seq}" if self.seq else self.ident
            return f"sudoreplay {ident}"
        return (
            f"sudoreplay -l user {self.user} "
            f"(ID не указан — уточните сессию по времени)"
        )


def parse_line(
    line: str, now: datetime | None = None, tz=None  # type: ignore[no-untyped-def]
) -> SudoSession | None:
    """Разобрать одну строку `sudoreplay -l`. Чистая функция."""
    line = line.strip()
    if not line:
        return None

    prefix_ident: str | None = None
    prefix = _IDENT_PREFIX_RE.match(line)
    if prefix:
        prefix_ident = prefix.group("ident")
        line = prefix.group("rest")

    match = _DATE_RE.match(line)
    if not match:
        return None
    month = _MONTHS.get(match.group("mon"))
    if month is None:
        return None
    try:
        hour, minute, second = (int(x) for x in match.group("hms").split(":"))
    except ValueError:
        return None

    current = now or datetime.now(tz)
    year = int(match.group("year")) if match.group("year") else current.year
    if not match.group("year") and month > current.month:
        year -= 1
    try:
        stamp = datetime(
            year, month, int(match.group("day")), hour, minute, second, tzinfo=tz
        )
    except ValueError:
        return None

    fields = match.group("fields")
    tty_match = _TTY_RE.search(fields)
    runas_match = _RUNAS_RE.search(fields)
    command_match = _COMMAND_RE.search(fields)
    tsid_match = _TSID_RE.search(fields)
    command = command_match.group(1).strip() if command_match else fields.strip()

    ident = tsid_match.group(1) if tsid_match else prefix_ident
    seq: str | None = None
    if ident and ":" in ident:
        ident, suffix = ident.split(":", 1)
        if _SEQ_RE.match(suffix):
            seq = suffix

    user = match.group("user").strip()
    if not user:
        return None

    return SudoSession(
        ident=ident,
        seq=seq,
        ts=stamp.timestamp(),
        user=user,
        tty=tty_match.group(1) if tty_match else None,
        run_as=runas_match.group(1) if runas_match else None,
        command=command,
        raw=line,
    )


def parse_listing(
    output: str, now: datetime | None = None, tz=None  # type: ignore[no-untyped-def]
) -> list[SudoSession]:
    sessions: list[SudoSession] = []
    for line in output.splitlines():
        parsed = parse_line(line, now, tz)
        if parsed is not None:
            sessions.append(parsed)
    return sessions


def format_session(session: SudoSession, tz) -> str:  # type: ignore[no-untyped-def]
    moment = datetime.fromtimestamp(session.ts, tz=tz).strftime("%Y-%m-%d %H:%M:%S")
    parts = [
        f"sudo-сессия: {session.user}",
        f"время: {moment}",
    ]
    if session.run_as:
        parts.append(f"от имени: {session.run_as}")
    if session.tty:
        parts.append(f"TTY: {session.tty}")
    if session.ident:
        parts.append(f"ID: {session.ident}" + (f":{session.seq}" if session.seq else ""))
    parts.append(f"команда: {session.command or '-'}")
    if session.interactive_root_shell:
        parts.append("ИНТЕРАКТИВНЫЙ ROOT-SHELL")
    parts.append(f"воспроизведение: {session.replay_hint}")
    return ", ".join(parts)


class SudoMonitor:
    """Поллер новых записей sudo-io."""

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

    async def fetch_sessions(self) -> list[SudoSession]:
        result = await self._runner.run("sudoreplay_list")
        if result.rc != 0:
            _LOG.warning(
                "sudoreplay -l rc=%d: %s", result.rc, result.stderr.strip()[:300]
            )
            return []
        return parse_listing(
            result.stdout,
            now=datetime.now(self._settings.tz),
            tz=self._settings.tz,
        )

    async def poll(self) -> None:
        try:
            sessions = await self.fetch_sessions()
        except CommandTimeout:
            _LOG.warning("sudoio: sudoreplay -l не уложился в таймаут")
            return

        first_run = self._storage.get_checkpoint(_CHECKPOINT) is None
        for session in sorted(sessions, key=lambda s: s.ts):
            key = f"sudoio:{session.dedupe_id}"
            if not self._storage.record_event(
                SOURCE_SUDO,
                key,
                session.ts,
                {"user": session.user, "command": session.command},
            ):
                continue
            if first_run:
                # историю не заливаем: помечаем существующие сессии как отправленные
                self._storage.mark_sent(key)
                continue
            text = format_session(session, self._settings.tz)
            kind = "SUDO" if not session.interactive_root_shell else "SUDO ROOT-SHELL"
            sent = await self._notifier.send_alert(kind, text, session.ts)
            self._storage.mark_sent(key)
            _LOG.info(
                "sudoio: сессия %s (%s) отправлена=%s", session.user, key, sent
            )

        if first_run:
            self._storage.set_checkpoint(_CHECKPOINT, str(time.time()))
            _LOG.info(
                "sudoio: первичный запуск, существующие сессии (%d) помечены обработанными",
                len(sessions),
            )
