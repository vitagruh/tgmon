"""SSH-обёртка над asyncssh с жёстким read-only whitelist команд.

Модуль — единственное место, где формируются команды для наблюдаемого сервера.
Любая команда вне whitelist либо любой невалидный параметр приводит к исключению
`InvalidCommand`; произвольных строк и интерполяции нет. argv собирается из
whitelist и экранируется `shlex.join`: SSH-протокол (exec-запрос) всегда передаёт
одну строку, которую sshd выполняет через shell пользователя, поэтому безопасность
обеспечивается экранированием каждого аргумента, а не отсутствием shell.
"""

from __future__ import annotations

import asyncio
import logging
import re
import shlex
import time
from dataclasses import dataclass
from datetime import datetime

import asyncssh

from config import Settings

_LOG = logging.getLogger(__name__)

_MAX_LINES = 2000

_UNIT_VALUES = ("ssh", "sshd")
_ALLOWED_UNITS = frozenset(_UNIT_VALUES)

_SINCE_RE = re.compile(r"^@\d{1,12}$")
_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
# ausearch -ts принимает готовые ключевые метки либо абсолютное время.
# Абсолютное время передаётся двумя argv: MM/DD/YY и HH:MM:SS — именно так
# audit-userspace разбирает `-ts` (strptime "%x" в C-locale = %m/%d/%y).
_TS_KEYWORDS = frozenset({"today", "yesterday", "this-week", "boot", "now", "recent"})
_ABS_TS_RE = re.compile(r"^(\d{2})/(\d{2})/(\d{4})\s+(\d{2}):(\d{2}):(\d{2})$")


class RunnerError(RuntimeError):
    """Базовая ошибка SSH-раннера."""


class InvalidCommand(RunnerError):
    """Команда или параметр не входят в whitelist."""


class SSHUnavailable(RunnerError):
    """Соединение с наблюдаемым сервером недоступно."""


class CommandTimeout(RunnerError):
    """Команда не уложилась в COMMAND_TIMEOUT."""


@dataclass(frozen=True)
class CommandResult:
    rc: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.rc == 0


def validate_unit(value: str) -> str:
    if value not in _ALLOWED_UNITS:
        raise InvalidCommand(f"unit не разрешён: {value!r}")
    return value


def validate_since(value: str) -> str:
    if not _SINCE_RE.match(value):
        raise InvalidCommand(f"since должен быть @<epoch>, получено {value!r}")
    return value


def validate_key(value: str, allowed: tuple[str, ...] | list[str]) -> str:
    if not _KEY_RE.match(value) or value not in allowed:
        raise InvalidCommand(f"ключ auditd не разрешён: {value!r}")
    return value


def validate_n(value: object, maximum: int = 100) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise InvalidCommand(f"n должно быть целым, получено {value!r}")
    if not 1 <= value <= maximum:
        raise InvalidCommand(f"n вне диапазона 1..{maximum}: {value}")
    return value


def _parse_absolute_ts(value: str) -> datetime | None:
    """`MM/DD/YYYY HH:MM:SS` → datetime либо None (формат/дата неверны)."""
    if _ABS_TS_RE.match(value) is None:
        return None
    try:
        return datetime.strptime(value, "%m/%d/%Y %H:%M:%S")
    except ValueError:
        return None


def normalize_ausearch_ts(value: str) -> str:
    """Каноническая метка: keyword из списка либо `MM/DD/YYYY HH:MM:SS`."""
    stripped = value.strip()
    keyword = stripped.lower()
    if keyword in _TS_KEYWORDS:
        return keyword
    moment = _parse_absolute_ts(stripped)
    if moment is None:
        raise InvalidCommand(f"недопустимый формат времени ausearch: {value!r}")
    return moment.strftime("%m/%d/%Y %H:%M:%S")


def ausearch_ts_arguments(value: str) -> list[str]:
    """Аргументы для `ausearch -ts`.

    Ключевые метки (`today`, `yesterday`, `this-week`, `boot`, `now`,
    `recent`) передаются одним словом. Абсолютная метка `MM/DD/YYYY HH:MM:SS`
    превращается ровно в два argv: `MM/DD/YY` и `HH:MM:SS` — audit-userspace
    разбирает дату через C-locale `%x`, где год двузначный.
    """
    stripped = value.strip()
    keyword = stripped.lower()
    if keyword in _TS_KEYWORDS:
        return [keyword]
    moment = _parse_absolute_ts(stripped)
    if moment is None:
        raise InvalidCommand(f"недопустимый формат времени ausearch: {value!r}")
    return [moment.strftime("%m/%d/%y"), moment.strftime("%H:%M:%S")]


class SSHRunner:
    """Одно переиспользуемое SSH-соединение; повтор при обрыве."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._conn: asyncssh.SSHClientConnection | None = None
        self._connect_lock = asyncio.Lock()

    # --- соединение ----------------------------------------------------------

    @property
    def is_connected(self) -> bool:
        return self._conn is not None and not self._conn.is_closed()

    async def connect(self) -> None:
        async with self._connect_lock:
            await self._connect_locked()

    async def _connect_locked(self) -> None:
        if self._conn is not None and not self._conn.is_closed():
            return
        s = self._settings
        kwargs: dict[str, object] = {
            "host": s.mon_host,
            "port": s.mon_ssh_port,
            "username": s.mon_ssh_user,
            "client_keys": [s.mon_ssh_key],
            "preferred_auth": "publickey",
            "connect_timeout": s.connect_timeout,
            "keepalive_interval": 30,
            "keepalive_count_max": 3,
            # пустая строка -> строгая проверка по ~/.ssh/known_hosts,
            # путь -> строгая проверка по указанному файлу; None не используется
            "known_hosts": s.mon_ssh_known_hosts or (),
        }
        try:
            self._conn = await asyncssh.connect(**kwargs)  # type: ignore[arg-type]
        except (asyncssh.Error, OSError, asyncio.TimeoutError) as exc:
            self._conn = None
            raise SSHUnavailable(
                f"не удалось подключиться к {s.mon_host}:{s.mon_ssh_port}: {exc}"
            ) from exc
        _LOG.info("SSH-соединение с %s:%s установлено", s.mon_host, s.mon_ssh_port)

    async def close(self) -> None:
        conn, self._conn = self._conn, None
        if conn is not None:
            conn.close()
            try:
                await conn.wait_closed()
            except (asyncssh.Error, OSError):
                pass

    async def _drop_connection(self) -> None:
        conn, self._conn = self._conn, None
        if conn is not None:
            conn.abort()

    # --- whitelist -----------------------------------------------------------

    def build_argv(self, name: str, **params: object) -> list[str]:
        """Собрать argv строго из whitelist. Неизвестное — InvalidCommand."""
        s = self._settings

        fixed: dict[str, list[str]] = {
            "hostname": ["hostname"],
            "uptime_p": ["uptime", "-p"],
            "uptime_s": ["uptime", "-s"],
            "loadavg": ["cat", "/proc/loadavg"],
            "nproc": ["nproc"],
            "df": ["df", "-P"],
            "free": ["free", "-m"],
            "failed_units": [
                "systemctl",
                "--failed",
                "--plain",
                "--no-legend",
                "--no-pager",
            ],
            "auditd_active": ["systemctl", "is-active", "auditd"],
            "auditd_started": [
                "systemctl",
                "show",
                "auditd",
                "-p",
                "ActiveEnterTimestamp",
                "--value",
            ],
            "boot_id": ["cat", "/proc/sys/kernel/random/boot_id"],
            "who": ["who", "-u"],
            "authlog": ["tail", "-n", str(_MAX_LINES), "/var/log/auth.log"],
            "journal_last": [
                "/usr/bin/sudo",
                "-n",
                "/usr/bin/journalctl",
                "-n",
                "1",
                "-o",
                "json",
                "--no-pager",
            ],
            "sudoreplay_list": ["/usr/bin/sudo", "-n", "/usr/bin/sudoreplay", "-l"],
        }
        if name in fixed:
            if params:
                raise InvalidCommand(f"команда {name} не принимает параметров")
            return fixed[name]

        allowed_params = {
            "last": {"n"},
            "journal_unit": {"unit", "since"},
            "ausearch_key": {"ts", "key"},
            "ausearch_config": {"ts"},
        }
        if name not in allowed_params:
            raise InvalidCommand(f"команда не входит в whitelist: {name!r}")
        unknown = set(params) - allowed_params[name]
        if unknown:
            raise InvalidCommand(
                f"команда {name} не принимает параметров {sorted(unknown)}"
            )

        if name == "last":
            return ["last", "-n", str(validate_n(params.get("n", 10)))]

        if name == "journal_unit":
            unit = validate_unit(str(params.get("unit", "")))
            since = validate_since(str(params.get("since", "")))
            return [
                "/usr/bin/sudo",
                "-n",
                "/usr/bin/journalctl",
                "-u",
                unit,
                "-o",
                "json",
                "--since",
                since,
                "--no-pager",
                "-n",
                str(_MAX_LINES),
            ]

        if name == "ausearch_key":
            ts_args = ausearch_ts_arguments(str(params.get("ts", "")))
            key = validate_key(str(params.get("key", "")), s.audit_keys)
            return [
                "/usr/bin/sudo",
                "-n",
                "/usr/sbin/ausearch",
                "-ts",
                *ts_args,
                "-k",
                key,
                "-i",
            ]

        if name == "ausearch_config":
            ts_args = ausearch_ts_arguments(str(params.get("ts", "")))
            return [
                "/usr/bin/sudo",
                "-n",
                "/usr/sbin/ausearch",
                "-m",
                "CONFIG_CHANGE",
                "-ts",
                *ts_args,
                "-i",
            ]

        raise InvalidCommand(f"команда не реализована: {name!r}")  # pragma: no cover

    # --- выполнение ----------------------------------------------------------

    async def run(
        self,
        name: str,
        *,
        timeout: float | None = None,
        **params: object,
    ) -> CommandResult:
        """Выполнить whitelisted-команду. Ошибки соединения — SSHUnavailable.

        `timeout` переопределяет COMMAND_TIMEOUT для отдельной команды (например,
        `ausearch` по большому журналу auditd). При истечении таймаута удалённый
        процесс убивается: иначе канал остаётся занятым, sshd упирается в
        MaxSessions и перестаёт открывать новые сессии.
        """
        argv = self.build_argv(name, **params)
        limit = self._settings.command_timeout if timeout is None else timeout
        _LOG.debug("ssh run: %s (лимит %.1f с)", shlex.join(argv), limit)

        last_exc: Exception | None = None
        for attempt in (1, 2):
            await self.connect()
            conn = self._conn
            if conn is None:  # pragma: no cover - connect() гарантирует соединение
                raise SSHUnavailable("соединение не установлено")
            started = time.monotonic()
            proc = None
            try:
                proc = await conn.create_process(
                    shlex.join(argv), stdin=asyncssh.DEVNULL
                )
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=limit
                )
            except (asyncio.TimeoutError, TimeoutError) as exc:
                if proc is not None:
                    try:
                        proc.kill()
                        await proc.wait()
                    except (asyncssh.Error, OSError, ConnectionError):
                        pass
                raise CommandTimeout(
                    f"команда {name} превысила таймаут {limit:g} с"
                ) from exc
            except (asyncssh.Error, OSError, ConnectionError) as exc:
                last_exc = exc
                _LOG.warning(
                    "SSH-команда %s: обрыв соединения (попытка %d): %s",
                    name,
                    attempt,
                    exc,
                )
                await self._drop_connection()
                continue
            elapsed = time.monotonic() - started
            if elapsed > limit / 2:
                _LOG.info(
                    "ssh: %s заняла %.1f с (лимит %.1f с)", name, elapsed, limit
                )
            rc = proc.exit_status if proc.exit_status is not None else -1
            return CommandResult(
                rc=rc,
                stdout=stdout or "",
                stderr=stderr or "",
            )
        raise SSHUnavailable(f"команда {name}: сервер недоступен: {last_exc}")
