"""Мониторинг SSH-входов: journald JSON с fallback на /var/log/auth.log."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass
from datetime import datetime

from config import Settings
from monitor.runner import CommandTimeout, CommandResult, SSHRunner
from notify import Notifier
from storage import Storage

_LOG = logging.getLogger(__name__)

SOURCE_ACCEPTED = "sshd:accepted"
SOURCE_FAILED = "sshd:failed"

_CHECKPOINT = "sshd"
_UNIT_CHECKPOINT = "sshd_unit"
_AGG_STATE = "sshd_failagg"

_ACCEPTED_RE = re.compile(
    r"^Accepted (?P<method>publickey|password|keyboard-interactive/pam) "
    r"for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
    r"(?: ssh2)?(?:: (?P<keytype>\S+) (?P<fingerprint>\S+))?",
    re.IGNORECASE,
)
_FAILED_RE = re.compile(
    r"^Failed (?P<method>password|publickey|none) for "
    r"(?:(?:invalid user) )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)"
    r"(?: port (?P<port>\d+))?",
    re.IGNORECASE,
)
_INVALID_RE = re.compile(
    r"^Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)"
    r"(?: port (?P<port>\d+))?",
    re.IGNORECASE,
)
_SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<rest>.*)$"
)
_RFC3339_RE = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z)?)\s+"
    r"(?P<rest>.*)$"
)

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


@dataclass(frozen=True)
class SshEvent:
    kind: str  # "accepted" | "failed"
    user: str
    ip: str
    method: str
    port: str | None
    keytype: str | None
    fingerprint: str | None
    ts: float
    message: str


def _sha1(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()


def parse_message(message: str, ts: float) -> SshEvent | None:
    """Разобрать MESSAGE sshd в событие входа. Чистая функция."""
    text = message.strip()
    accepted = _ACCEPTED_RE.match(text)
    if accepted:
        return SshEvent(
            kind="accepted",
            user=accepted.group("user"),
            ip=accepted.group("ip"),
            method=accepted.group("method").lower(),
            port=accepted.group("port"),
            keytype=accepted.group("keytype"),
            fingerprint=accepted.group("fingerprint"),
            ts=ts,
            message=text,
        )
    failed = _FAILED_RE.match(text)
    if failed:
        return SshEvent(
            kind="failed",
            user=failed.group("user"),
            ip=failed.group("ip"),
            method=failed.group("method").lower(),
            port=failed.group("port"),
            keytype=None,
            fingerprint=None,
            ts=ts,
            message=text,
        )
    invalid = _INVALID_RE.match(text)
    if invalid:
        # publickey-only sshd пишет только эту строку, без "Failed ...";
        # при включённом пароле рядом придёт "Failed ... invalid user",
        # дубль отбрасывается на уровне батча (см. _drop_invalid_duplicates).
        return SshEvent(
            kind="failed",
            user=invalid.group("user"),
            ip=invalid.group("ip"),
            method="invalid",
            port=invalid.group("port"),
            keytype=None,
            fingerprint=None,
            ts=ts,
            message=text,
        )
    return None


def _drop_invalid_duplicates(events: list[SshEvent]) -> list[SshEvent]:
    """Убрать `Invalid user`, если та же попытка уже есть строкой `Failed ...`.

    Обе строки OpenSSH пишет для одного подключения (ip, port, user),
    поэтому `Failed ...` имеет приоритет. Без порта дедуп ненадёжен —
    событие сохраняется.
    """
    failed_triples = {
        (event.ip, event.port, event.user)
        for event in events
        if event.kind == "failed" and event.method != "invalid"
    }
    kept: list[SshEvent] = []
    for event in events:
        if (
            event.kind == "failed"
            and event.method == "invalid"
            and event.port is not None
            and (event.ip, event.port, event.user) in failed_triples
        ):
            continue
        kept.append(event)
    return kept


def parse_journal_line(line: str) -> tuple[float, str] | None:
    """Вернуть (ts, MESSAGE) из строки `journalctl -o json` или None."""
    line = line.strip()
    if not line:
        return None
    try:
        record = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(record, dict):
        return None
    message = record.get("MESSAGE")
    realtime = record.get("__REALTIME_TIMESTAMP")
    if isinstance(message, bytes):
        message = message.decode("utf-8", "replace")
    if not isinstance(message, str):
        return None
    try:
        ts = int(realtime) / 1_000_000.0
    except (TypeError, ValueError):
        return None
    return ts, message


def _syslog_message(rest: str) -> str:
    """Отрезать `hostname sshd[pid]: ` — вернуть полезную часть."""
    marker = rest.find("]: ")
    if marker == -1:
        marker = rest.find(": ")
        if marker == -1:
            return rest.strip()
    return rest[marker + 2 :].strip()


def parse_authlog_line(
    line: str, now: datetime | None = None
) -> tuple[float, str] | None:
    """Разобрать строку /var/log/auth.log → (ts, sshd-сообщение).

    Поддерживаются классический syslog-формат (без года) и RFC3339-префикс.
    """
    line = line.rstrip("\n")
    if not line.strip():
        return None
    current = now or datetime.now()

    rfc = _RFC3339_RE.match(line)
    if rfc:
        try:
            parsed = datetime.fromisoformat(rfc.group("iso").replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed.timestamp(), _syslog_message(rfc.group("rest"))

    classic = _SYSLOG_RE.match(line)
    if not classic:
        return None
    month = _MONTHS.get(classic.group("mon"))
    if month is None:
        return None
    try:
        hour, minute, second = (int(x) for x in classic.group("hms").split(":"))
    except ValueError:
        return None
    year = current.year
    if month > current.month:
        year -= 1
    try:
        stamp = datetime(
            year,
            month,
            int(classic.group("day")),
            hour,
            minute,
            second,
            tzinfo=current.tzinfo,
        )
    except ValueError:
        return None
    return stamp.timestamp(), _syslog_message(classic.group("rest"))


def format_ts(ts: float, tz) -> str:  # type: ignore[no-untyped-def]
    return datetime.fromtimestamp(ts, tz=tz).strftime("%Y-%m-%d %H:%M:%S")


class SshdMonitor:
    """Поллер SSH-входов и агрегатор неудачных попыток."""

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

    # --- состояние -----------------------------------------------------------

    def _unit(self) -> str:
        stored = self._storage.get_checkpoint(_UNIT_CHECKPOINT)
        if stored in ("ssh", "sshd"):
            return stored
        if self._settings.mon_ssh_unit in ("ssh", "sshd"):
            return self._settings.mon_ssh_unit
        return "ssh"

    def _set_unit(self, unit: str) -> None:
        if unit != self._unit():
            _LOG.info("SSH-юнит journald переключён на %s", unit)
            self._storage.set_checkpoint(_UNIT_CHECKPOINT, unit)

    def _checkpoint(self) -> float | None:
        raw = self._storage.get_checkpoint(_CHECKPOINT)
        if raw is None:
            return None
        try:
            return float(raw)
        except ValueError:
            _LOG.warning("битый чекпойнт sshd=%r, сбрасываю", raw)
            return None

    # --- сбор записей --------------------------------------------------------

    async def _fetch_journal(
        self, since: float
    ) -> tuple[list[tuple[float, str]], bool]:
        """Прочитать journald. Возвращает (записи, journal_доступен)."""
        since_arg = f"@{int(since)}"
        candidates = [self._unit()]
        if self._settings.mon_ssh_unit == "auto":
            for unit in ("ssh", "sshd"):
                if unit not in candidates:
                    candidates.append(unit)

        last_result: CommandResult | None = None
        for unit in candidates:
            try:
                result = await self._runner.run(
                    "journal_unit", unit=unit, since=since_arg
                )
            except CommandTimeout:
                _LOG.warning("journalctl -u %s: таймаут", unit)
                continue
            last_result = result
            if result.rc != 0:
                _LOG.warning(
                    "journalctl -u %s вернул rc=%d: %s",
                    unit,
                    result.rc,
                    result.stderr.strip()[:200],
                )
                continue
            entries: list[tuple[float, str]] = []
            bad_lines = 0
            for line in result.stdout.splitlines():
                parsed = parse_journal_line(line)
                if parsed is None:
                    if line.strip():
                        bad_lines += 1
                    continue
                entries.append(parsed)
            if bad_lines:
                _LOG.warning("journalctl: пропущено %d нераспознанных строк", bad_lines)
            if entries:
                self._set_unit(unit)
                return entries, True
            # записей нет: при auto пробуем другой юнит, иначе это валидная пустота
            if self._settings.mon_ssh_unit != "auto":
                self._set_unit(unit)
                return [], True

        if last_result is not None and last_result.rc == 0:
            return [], True
        return [], False

    async def _fetch_authlog(self, since: float) -> list[tuple[float, str]]:
        try:
            result = await self._runner.run("authlog")
        except CommandTimeout:
            _LOG.warning("tail auth.log: таймаут")
            return []
        if result.rc != 0:
            _LOG.warning(
                "auth.log недоступен (rc=%d): %s",
                result.rc,
                result.stderr.strip()[:200],
            )
            return []
        now = datetime.now(self._settings.tz)
        entries: list[tuple[float, str]] = []
        for line in result.stdout.splitlines():
            parsed = parse_authlog_line(line, now)
            if parsed is None:
                continue
            ts, message = parsed
            if ts < since:
                continue
            if not message.startswith(("Accepted ", "Failed ", "Invalid user ")):
                continue
            entries.append((ts, message))
        return entries

    # --- обработка -----------------------------------------------------------

    async def poll(self) -> None:
        now = time.time()
        checkpoint = self._checkpoint()
        if checkpoint is None:
            self._storage.set_checkpoint(_CHECKPOINT, str(now))
            _LOG.info("sshd: первичный чекпойнт = сейчас, история не отправляется")
            return

        earliest = now - self._settings.journal_since_limit_seconds
        if checkpoint < earliest:
            _LOG.warning(
                "sshd: чекпойнт старше 24 ч (%s), окно усечено",
                format_ts(checkpoint, self._settings.tz),
            )
            checkpoint = earliest

        entries, journal_ok = await self._fetch_journal(checkpoint)
        if not journal_ok:
            _LOG.warning("sshd: journald недоступен, fallback на auth.log")
            entries = await self._fetch_authlog(checkpoint)
            source = "authlog"
        else:
            source = "journal"

        max_ts = checkpoint
        parsed: list[SshEvent] = []
        for ts, message in sorted(entries, key=lambda item: item[0]):
            max_ts = max(max_ts, ts)
            event = parse_message(message, ts)
            if event is not None:
                parsed.append(event)

        for event in _drop_invalid_duplicates(parsed):
            await self._handle(event)

        if entries:
            self._storage.set_checkpoint(_CHECKPOINT, str(max_ts + 0.000001))
        else:
            self._storage.set_checkpoint(_CHECKPOINT, str(max(now, checkpoint)))
        await self._flush_failed_aggregates()
        _LOG.debug("sshd: обработано %d записей из %s", len(entries), source)

    async def _handle(self, event: SshEvent) -> None:
        if event.kind == "accepted":
            await self._handle_accepted(event)
        else:
            await self._handle_failed(event)

    async def _handle_accepted(self, event: SshEvent) -> None:
        if event.user in self._settings.ssh_ignore_users:
            # Служебный аккаунт бота подключается каждый полл — это шум, не событие.
            _LOG.debug(
                "sshd: вход %s с %s не алертится (SSH_IGNORE_USERS)",
                event.user,
                event.ip,
            )
            return
        key = f"ssh:accepted:{int(event.ts * 1_000_000)}:{_sha1(event.message)}"
        if self._storage.event_exists(key):
            return
        parts = [
            "Вход по SSH выполнен",
            f"пользователь: {event.user}",
            f"IP: {event.ip}",
            f"метод: {'ключ' if event.method == 'publickey' else event.method}",
        ]
        if event.keytype or event.fingerprint:
            parts.append(f"ключ: {event.keytype or '?'} {event.fingerprint or ''}".strip())
        if event.port:
            parts.append(f"порт: {event.port}")
        text = ", ".join(parts)
        sent = await self._notifier.send_alert("SSH-ВХОД", text, event.ts)
        self._storage.record_event(
            SOURCE_ACCEPTED, key, event.ts, {"user": event.user, "ip": event.ip}
        )
        self._storage.mark_sent(key)
        _LOG.info("sshd: вход %s с %s (отправлено=%s)", event.user, event.ip, sent)

    async def _handle_failed(self, event: SshEvent) -> None:
        key = f"ssh:failed:{int(event.ts * 1_000_000)}:{_sha1(event.message)}"
        if not self._storage.record_event(
            SOURCE_FAILED, key, event.ts, {"user": event.user, "ip": event.ip}
        ):
            return
        # индивидуальные провалы не отправляются — только агрегат;
        # помечаем «обработано», чтобы retention мог их вычистить
        self._storage.mark_sent(key)
        await self._aggregate_failed(event)

    def _agg_state(self) -> dict[str, dict[str, object]]:
        """Состояние скользящих окон; старые форматы безопасно отбрасываются."""
        raw = self._storage.get_state(_AGG_STATE) or {}
        state: dict[str, dict[str, object]] = {}
        if not isinstance(raw, dict):
            return state
        for ip, entry in raw.items():
            if isinstance(entry, dict) and isinstance(entry.get("events"), list):
                state[str(ip)] = dict(entry)
        return state

    @staticmethod
    def _clean_events(
        events: object, cutoff: float
    ) -> list[list[object]]:
        """Оставить события окна [cutoff, ∞), отсортировать по времени."""
        cleaned: list[list[object]] = []
        if not isinstance(events, list):
            return cleaned
        for item in events:
            if not isinstance(item, (list, tuple)) or len(item) < 2:
                continue
            try:
                event_ts = float(item[0])  # type: ignore[arg-type]
            except (TypeError, ValueError):
                continue
            if event_ts >= cutoff:
                cleaned.append([event_ts, str(item[1])])
        cleaned.sort(key=lambda entry: entry[0])
        return cleaned

    async def _aggregate_failed(self, event: SshEvent) -> None:
        """Накопить провал в скользящем окне FAIL_WINDOW_MIN по IP.

        Алерт не отправляется здесь: после обработки всех записей полла
        `_flush_failed_aggregates` отправит один агрегат с полным count.
        """
        window = self._settings.fail_window_seconds
        threshold = self._settings.fail_threshold
        cutoff = event.ts - window

        state = self._agg_state()
        previous = state.get(event.ip) or {}
        events = self._clean_events(previous.get("events", []), cutoff)
        events.append([event.ts, event.user])
        events.sort(key=lambda entry: entry[0])

        count = len(events)
        alerted = bool(previous.get("alerted", False))
        if count < threshold:
            alerted = False
        state[event.ip] = {
            "events": events,
            "alerted": alerted,
            "pending": count >= threshold and not alerted,
        }

        # убираем IP, у которых окно уже пусто
        for ip in list(state):
            if ip == event.ip:
                continue
            remaining = self._clean_events(state[ip].get("events", []), cutoff)
            if remaining:
                state[ip] = {
                    "events": remaining,
                    "alerted": bool(state[ip].get("alerted", False)),
                    "pending": bool(state[ip].get("pending", False)),
                }
            else:
                del state[ip]
        self._storage.set_state(_AGG_STATE, state)

    async def _flush_failed_aggregates(self) -> None:
        """Отправить по одному агрегированному алерту на эпизод каждого IP."""
        threshold = self._settings.fail_threshold
        state = self._agg_state()
        changed = False
        for ip, entry in state.items():
            if not entry.get("pending") or entry.get("alerted"):
                continue
            events = self._clean_events(entry.get("events", []), float("-inf"))
            if len(events) < threshold:
                continue
            first = float(events[0][0])  # type: ignore[arg-type]
            last = float(events[-1][0])  # type: ignore[arg-type]
            users: list[str] = []
            for _, user in events:
                if user not in users:
                    users.append(str(user))
            dedupe = f"ssh:failagg:{ip}:{int(first * 1_000_000)}"
            if not self._storage.event_exists(dedupe):
                text = (
                    f"Серия неудачных входов: IP {ip}, "
                    f"{len(events)} попыток за {self._settings.fail_window_min} мин, "
                    f"пользователи: {', '.join(users[:20])}; "
                    f"первая: {format_ts(first, self._settings.tz)}, "
                    f"последняя: {format_ts(last, self._settings.tz)}"
                )
                sent = await self._notifier.send_alert("SSH-ПРОВАЛЫ", text, last)
                self._storage.record_event(
                    SOURCE_FAILED, dedupe, last, {"ip": ip}
                )
                self._storage.mark_sent(dedupe)
                _LOG.info(
                    "sshd: агрегат %d провалов с %s (отправлено=%s)",
                    len(events),
                    ip,
                    sent,
                )
            entry["alerted"] = True
            entry["pending"] = False
            changed = True
        if changed:
            self._storage.set_state(_AGG_STATE, state)
