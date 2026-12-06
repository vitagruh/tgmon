"""SQLite-хранилище: чекпойнты, дедупликация событий, состояние поллеров.

Синхронный sqlite3 с `check_same_thread=False` и `threading.Lock`.
Все вызовы короткие (одиночные запросы), поэтому вызов из async-кода
без `to_thread` допустим: блокировка event loop минимальна.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
from typing import Any

_LOG = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    source      TEXT    NOT NULL,
    dedupe_key  TEXT    NOT NULL UNIQUE,
    ts          REAL    NOT NULL,
    payload     TEXT    NOT NULL DEFAULT '',
    sent_at     REAL
);

CREATE TABLE IF NOT EXISTS checkpoints (
    source  TEXT PRIMARY KEY,
    value   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_source_ts ON events(source, ts);
CREATE INDEX IF NOT EXISTS idx_events_ts        ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_sent_at   ON events(sent_at);
"""

_STATE_PREFIX = "state:"


class Storage:
    """Обёртка над SQLite-файлом состояния бота."""

    def __init__(self, path: str) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False, timeout=30.0)
        self._conn.row_factory = sqlite3.Row
        try:
            self._conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.DatabaseError:  # :memory: и экзотические ФС
            _LOG.warning("не удалось включить WAL для %s", path)
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self.init()

    # --- схема ---------------------------------------------------------------

    def init(self) -> None:
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # --- чекпойнты -----------------------------------------------------------

    def get_checkpoint(self, source: str) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM checkpoints WHERE source = ?", (source,)
            ).fetchone()
        return str(row["value"]) if row is not None else None

    def set_checkpoint(self, source: str, value: str | int | float) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO checkpoints(source, value) VALUES(?, ?) "
                "ON CONFLICT(source) DO UPDATE SET value = excluded.value",
                (source, str(value)),
            )
            self._conn.commit()

    # --- произвольное состояние (JSON) ---------------------------------------

    def get_state(self, name: str) -> dict[str, Any] | None:
        """Вернуть сохранённый JSON-словарь состояния или None."""
        raw = self.get_checkpoint(_STATE_PREFIX + name)
        if raw is None:
            return None
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            _LOG.warning("повреждённое состояние %r в БД, сбрасываю", name)
            return None
        if not isinstance(data, dict):
            _LOG.warning("состояние %r не является объектом, сбрасываю", name)
            return None
        return data

    def set_state(self, name: str, value: dict[str, Any]) -> None:
        self.set_checkpoint(_STATE_PREFIX + name, json.dumps(value, ensure_ascii=False))

    # --- события -------------------------------------------------------------

    def event_exists(self, dedupe_key: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM events WHERE dedupe_key = ? LIMIT 1", (dedupe_key,)
            ).fetchone()
        return row is not None

    def record_event(
        self,
        source: str,
        dedupe_key: str,
        ts: float | int,
        payload: str | dict[str, Any] = "",
    ) -> bool:
        """Записать событие. True — если оно новое и должно быть отправлено."""
        if not isinstance(payload, str):
            payload = json.dumps(payload, ensure_ascii=False)
        with self._lock:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO events(source, dedupe_key, ts, payload) "
                "VALUES(?, ?, ?, ?)",
                (source, dedupe_key, float(ts), payload),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def mark_sent(self, dedupe_key: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE events SET sent_at = ? WHERE dedupe_key = ? AND sent_at IS NULL",
                (time.time(), dedupe_key),
            )
            self._conn.commit()

    def is_sent(self, dedupe_key: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT sent_at FROM events WHERE dedupe_key = ?", (dedupe_key,)
            ).fetchone()
        return row is not None and row["sent_at"] is not None

    def count_events(self, source: str, since_ts: float) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS n FROM events WHERE source = ? AND ts >= ?",
                (source, float(since_ts)),
            ).fetchone()
        return int(row["n"]) if row is not None else 0

    # --- retention -----------------------------------------------------------

    def cleanup(self, days: int = 90) -> int:
        """Удалить отправленные события старше `days` суток. Возвращает число строк."""
        cutoff = time.time() - days * 86400
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM events WHERE sent_at IS NOT NULL AND sent_at < ?",
                (cutoff,),
            )
            self._conn.commit()
            deleted = cur.rowcount
        if deleted:
            _LOG.info("retention: удалено %d событий старше %d дней", deleted, days)
        return deleted
