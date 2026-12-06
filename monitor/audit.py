"""Мониторинг auditd: изменения ключей admin_keys/sudoers/sshd_config и CONFIG_CHANGE."""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from config import Settings
from monitor.runner import CommandResult, CommandTimeout, SSHRunner
from notify import Notifier
from storage import Storage

_LOG = logging.getLogger(__name__)

SOURCE_AUDIT = "audit"

_SERIAL_RE = re.compile(r"msg=audit\((?P<ts>[^)]*):(?P<serial>\d+)\)")
_EPOCH_TS_RE = re.compile(r"^\d+(?:\.\d+)?$")
_LOCAL_TS_FORMATS = (
    "%m/%d/%y %H:%M:%S.%f",
    "%m/%d/%y %H:%M:%S",
    "%m/%d/%Y %H:%M:%S.%f",
    "%m/%d/%Y %H:%M:%S",
)
_UID_RE = re.compile(r"(?<![\w])uid=([^\s,;]+)")
_EUID_RE = re.compile(r"(?<![\w])euid=([^\s,;]+)")
_AUID_RE = re.compile(r"(?<![\w])auid=([^\s,;]+)")
_EXE_RE = re.compile(r'(?<![\w])exe="([^"]*)"|(?<![\w])exe=(\S+)')
_COMM_RE = re.compile(r'(?<![\w])comm="([^"]*)"|(?<![\w])comm=(\S+)')
_PROCTITLE_RE = re.compile(r"(?<![\w])proctitle=(.*)$")
_KEY_RE = re.compile(r'(?<![\w])key="([^"]*)"|(?<![\w])key=(\S+)')
_NAME_RE = re.compile(r'(?<![\w])name="([^"]*)"|(?<![\w])name=(\S+)')
_NAMETYPE_RE = re.compile(r'nametype=([A-Z_]+)')
_RES_RE = re.compile(r"(?<![\w])res=([a-z0-9]+)")
_OP_RE = re.compile(r"(?<![\w])op=([\w-]+)")
_HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")

_AUTHORIZED_KEYS = ("authorized_keys", "authorized_keys2")
_SUDOERS_D = "/etc/sudoers.d/"


@dataclass
class AuditRecord:
    key: str
    serial: int
    ts: float
    uid: str | None = None
    euid: str | None = None
    auid: str | None = None
    exe: str | None = None
    comm: str | None = None
    proctitle: str | None = None
    paths: list[tuple[str, str | None]] = field(default_factory=list)
    res: str | None = None
    op: str | None = None
    config_change: bool = False

    @property
    def authorized_keys_hit(self) -> bool:
        for name, nametype in self.paths:
            base = name.rstrip("/").rsplit("/", 1)[-1]
            if base in _AUTHORIZED_KEYS and nametype in (None, "CREATE", "NORMAL"):
                return True
        return False

    @property
    def sudoers_d_new_file(self) -> list[str]:
        hits = []
        for name, nametype in self.paths:
            if name.startswith(_SUDOERS_D) and nametype == "CREATE":
                hits.append(name)
        return hits


def _decode_proctitle(raw: str) -> str:
    raw = raw.strip().strip('"')
    if raw and len(raw) % 2 == 0 and _HEX_RE.match(raw):
        try:
            decoded = bytes.fromhex(raw).decode("utf-8", "replace")
            return decoded.replace("\x00", " ").strip()
        except ValueError:
            return raw
    return raw


def _first(group_a: str | None, group_b: str | None) -> str | None:
    return group_a if group_a is not None else group_b


def _local_zone(tz):  # type: ignore[no-untyped-def]
    """Зона для timestamp `ausearch -i`: явная из настроек либо локальная."""
    return tz if tz is not None else datetime.now().astimezone().tzinfo


def _parse_audit_timestamp(raw: str, tz) -> float | None:  # type: ignore[no-untyped-def]
    """Epoch (`1796540123.456`) или локальное `MM/DD/YY[YY] HH:MM:SS[.mmm]`.

    `ausearch -i` печатает время в локальной TZ сервера, поэтому
    локализованную метку переводим в epoch через зону `tz`.
    """
    value = raw.strip()
    if not value:
        return None
    if _EPOCH_TS_RE.match(value):
        try:
            return float(value)
        except ValueError:
            return None
    for fmt in _LOCAL_TS_FORMATS:
        try:
            naive = datetime.strptime(value, fmt)
        except ValueError:
            continue
        return naive.replace(tzinfo=_local_zone(tz)).timestamp()
    return None


def parse_ausearch(output: str, key: str = "", tz=None) -> list[AuditRecord]:  # type: ignore[no-untyped-def]
    """Разобрать вывод `ausearch -i` на записи. Устойчиво к незнакомым строкам.

    Поддерживаются оба формата времени: epoch (сырой вывод) и локальный
    `MM/DD/YY HH:MM:SS.mmm` (вывод `-i`); uid/euid/auid могут быть именами.
    """
    records: list[AuditRecord] = []
    blocks: list[list[str]] = []
    current: list[str] = []
    for line in output.splitlines():
        if line.startswith("----"):
            if current:
                blocks.append(current)
            current = []
        elif line.strip():
            current.append(line)
    if current:
        blocks.append(current)

    for block in blocks:
        serial: int | None = None
        ts: float | None = None
        record = AuditRecord(key=key, serial=0, ts=0.0)
        for line in block:
            found = _SERIAL_RE.search(line)
            if found:
                serial = int(found.group("serial"))
                parsed_ts = _parse_audit_timestamp(found.group("ts"), tz)
                if parsed_ts is not None:
                    ts = parsed_ts
            if line.startswith("type=CONFIG_CHANGE"):
                record.config_change = True
            if record.uid is None:
                match = _UID_RE.search(line)
                if match:
                    record.uid = match.group(1)
            if record.euid is None:
                match = _EUID_RE.search(line)
                if match:
                    record.euid = match.group(1)
            if record.auid is None:
                match = _AUID_RE.search(line)
                if match:
                    record.auid = match.group(1)
            if record.exe is None:
                match = _EXE_RE.search(line)
                if match:
                    record.exe = _first(match.group(1), match.group(2))
            if record.comm is None:
                match = _COMM_RE.search(line)
                if match:
                    record.comm = _first(match.group(1), match.group(2))
            if record.proctitle is None:
                match = _PROCTITLE_RE.search(line)
                if match:
                    record.proctitle = _decode_proctitle(match.group(1))
            if record.res is None:
                match = _RES_RE.search(line)
                if match:
                    record.res = match.group(1)
            if record.op is None:
                match = _OP_RE.search(line)
                if match:
                    record.op = match.group(1)
            if "type=PATH" in line:
                match = _NAME_RE.search(line)
                if match:
                    nametype = _NAMETYPE_RE.search(line)
                    record.paths.append(
                        (
                            _first(match.group(1), match.group(2)) or "",
                            nametype.group(1) if nametype else None,
                        )
                    )
        if serial is None or ts is None:
            continue
        record.serial = serial
        record.ts = ts
        records.append(record)
    return records


def format_record(record: AuditRecord, tz) -> str:  # type: ignore[no-untyped-def]
    moment = datetime.fromtimestamp(record.ts, tz=tz).strftime("%Y-%m-%d %H:%M:%S")
    parts = [f"ключ auditd: {record.key or '-'}", f"serial: {record.serial}", f"время: {moment}"]
    if record.uid is not None or record.euid is not None or record.auid is not None:
        parts.append(
            f"uid: {record.uid or '-'}, euid: {record.euid or '-'}, "
            f"auid: {record.auid or '-'}"
        )
    if record.exe:
        parts.append(f"exe: {record.exe}")
    elif record.comm:
        parts.append(f"comm: {record.comm}")
    if record.proctitle:
        parts.append(f"команда: {record.proctitle[:400]}")
    unique_paths = []
    for name, nametype in record.paths:
        if name and name not in unique_paths:
            unique_paths.append(name if not nametype else f"{name} ({nametype})")
    if unique_paths:
        parts.append("пути: " + ", ".join(unique_paths[:4]))
    return ", ".join(parts)


class AuditMonitor:
    """Поллер `ausearch` по настроенным ключам + CONFIG_CHANGE."""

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

    # --- чекпойнты -----------------------------------------------------------

    def _since_keyword(self, since: float, now: float) -> str:
        """`-ts` без абсолютной даты: recent/today/yesterday/this-week.

        Штатный поллинг идёт каждые POLL_INTERVAL секунд, поэтому чекпойнт
        почти всегда свежий: `recent` (последние 10 минут) заметно дешевле
        `today` на большом журнале auditd. Календарное окно нужно только
        после простоя бота.

        Абсолютную метку не передаём: audit-userspace разбирает её через
        C-locale `%x` и отвергает несовпадающий остаток строки.
        """
        if since >= now - 300:
            return "recent"
        current = datetime.fromtimestamp(now, self._settings.tz)
        today_start = current.replace(hour=0, minute=0, second=0, microsecond=0)
        if since >= today_start.timestamp():
            return "today"
        yesterday_start = today_start - timedelta(days=1)
        if since >= yesterday_start.timestamp():
            return "yesterday"
        return "this-week"

    @staticmethod
    def _ausearch_unusable(result: CommandResult, label: str) -> bool:
        """True — ответ не содержит событий / завершился ошибкой.

        `rc=1` с `<no matches>` — штатное «событий нет», без warning.
        Любой другой `rc=1` и `rc>1` — WARNING с stderr, без исключения.
        """
        if result.rc == 0:
            return False
        stderr = result.stderr.strip()
        if result.rc == 1 and "<no matches>" in stderr:
            _LOG.debug("%s: событий нет (no matches)", label)
        else:
            _LOG.warning(
                "%s: ausearch rc=%d: %s",
                label,
                result.rc,
                stderr[:300] or "stderr пуст",
            )
        return True

    def _load_checkpoint(self, name: str) -> dict[str, float | int] | None:
        state = self._storage.get_state(name)
        if state is None:
            return None
        try:
            return {"ts": float(state.get("ts", 0)), "serial": int(state.get("serial", 0))}
        except (TypeError, ValueError):
            return None

    def _save_checkpoint(self, name: str, ts: float, serial: int) -> None:
        self._storage.set_state(name, {"ts": ts, "serial": serial})

    # --- poll ----------------------------------------------------------------

    async def poll(self) -> None:
        now = time.time()
        for key in self._settings.audit_keys:
            await self._poll_key(key, now)
        await self._poll_config(now)

    async def _poll_key(self, key: str, now: float) -> None:
        checkpoint_name = f"audit:{key}"
        checkpoint = self._load_checkpoint(checkpoint_name)
        if checkpoint is None:
            self._save_checkpoint(checkpoint_name, now, 0)
            _LOG.info("audit[%s]: первичный чекпойнт = сейчас", key)
            return
        since = float(checkpoint["ts"])
        try:
            result = await self._runner.run(
                "ausearch_key",
                ts=self._since_keyword(since, now),
                key=key,
                timeout=self._settings.audit_timeout,
            )
        except CommandTimeout:
            _LOG.warning("audit[%s]: ausearch не уложился в таймаут", key)
            return
        if self._ausearch_unusable(result, f"audit[{key}]"):
            return
        records = parse_ausearch(result.stdout, key, self._settings.tz)
        max_ts = since
        max_serial = int(checkpoint["serial"])
        for record in sorted(records, key=lambda r: (r.ts, r.serial)):
            record.key = key
            max_ts = max(max_ts, record.ts)
            if record.serial > max_serial:
                max_serial = record.serial
            await self._process_record(record)
        self._save_checkpoint(checkpoint_name, max_ts, max_serial)

    async def _poll_config(self, now: float) -> None:
        checkpoint_name = "audit:config"
        checkpoint = self._load_checkpoint(checkpoint_name)
        if checkpoint is None:
            self._save_checkpoint(checkpoint_name, now, 0)
            _LOG.info("audit[CONFIG_CHANGE]: первичный чекпойнт = сейчас")
            return
        since = float(checkpoint["ts"])
        try:
            result = await self._runner.run(
                "ausearch_config",
                ts=self._since_keyword(since, now),
                timeout=self._settings.audit_timeout,
            )
        except CommandTimeout:
            _LOG.warning("audit[CONFIG_CHANGE]: таймаут ausearch")
            return
        if self._ausearch_unusable(result, "audit[CONFIG_CHANGE]"):
            return
        max_ts = since
        max_serial = int(checkpoint["serial"])
        for record in sorted(
            parse_ausearch(result.stdout, "CONFIG_CHANGE", self._settings.tz),
            key=lambda r: (r.ts, r.serial),
        ):
            max_ts = max(max_ts, record.ts)
            if record.serial > max_serial:
                max_serial = record.serial
            await self._process_config_change(record)
        self._save_checkpoint(checkpoint_name, max_ts, max_serial)

    # --- отправка ------------------------------------------------------------

    async def _process_record(self, record: AuditRecord) -> None:
        dedupe = f"audit:{record.key}:{record.serial}"
        if self._storage.event_exists(dedupe):
            return

        kind = "AUDIT"
        highlights: list[str] = []
        if record.authorized_keys_hit:
            highlights.append("ДОБАВЛЕНА/ИЗМЕНЕНА СТРОКА В authorized_keys")
        new_sudoers = record.sudoers_d_new_file
        if new_sudoers:
            highlights.append(
                "НОВЫЙ ФАЙЛ В /etc/sudoers.d: " + ", ".join(new_sudoers)
            )
        if highlights:
            kind = "AUDIT CRITICAL"

        text = format_record(record, self._settings.tz)
        if highlights:
            text = " | ".join(highlights) + " — " + text
        sent = await self._notifier.send_alert(kind, text, record.ts)
        self._storage.record_event(SOURCE_AUDIT, dedupe, record.ts, {"key": record.key})
        self._storage.mark_sent(dedupe)
        _LOG.info(
            "audit[%s]: serial=%d обработан (отправлено=%s)",
            record.key,
            record.serial,
            sent,
        )

    async def _process_config_change(self, record: AuditRecord) -> None:
        dedupe = f"audit:config:{record.serial}"
        if self._storage.event_exists(dedupe):
            return
        details = [
            "изменение конфигурации auditd",
            f"serial: {record.serial}",
            f"время: {datetime.fromtimestamp(record.ts, tz=self._settings.tz):%Y-%m-%d %H:%M:%S}",
        ]
        if record.op:
            details.append(f"op: {record.op}")
        if record.res:
            details.append(f"res: {record.res}")
        if record.auid is not None:
            details.append(f"auid: {record.auid}")
        if record.exe:
            details.append(f"exe: {record.exe}")
        sent = await self._notifier.send_alert(
            "AUDIT CONFIG", ", ".join(details), record.ts
        )
        self._storage.record_event(SOURCE_AUDIT, dedupe, record.ts, {"config": True})
        self._storage.mark_sent(dedupe)
        _LOG.warning(
            "audit: CONFIG_CHANGE serial=%d (отправлено=%s)", record.serial, sent
        )
