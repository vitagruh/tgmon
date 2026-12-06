"""Тесты SQLite-хранилища: дедупликация, чекпойнты, состояние, retention."""

from __future__ import annotations

import storage as storage_module
from storage import Storage


def test_tables_created(storage: Storage):
    assert storage.get_checkpoint("missing") is None
    assert storage.event_exists("missing") is False
    assert storage.count_events("x", 0) == 0


def test_checkpoint_roundtrip_and_overwrite(storage: Storage):
    storage.set_checkpoint("sshd", "100.5")
    assert storage.get_checkpoint("sshd") == "100.5"
    storage.set_checkpoint("sshd", 200)
    assert storage.get_checkpoint("sshd") == "200"


def test_record_event_dedupes_by_key(storage: Storage):
    assert storage.record_event("sshd:accepted", "k-1", 10.0, {"a": 1}) is True
    assert storage.record_event("sshd:accepted", "k-1", 10.0, {"a": 1}) is False
    assert storage.event_exists("k-1") is True


def test_mark_sent_and_is_sent(storage: Storage):
    storage.record_event("src", "k", 1.0)
    assert storage.is_sent("k") is False
    storage.mark_sent("k")
    assert storage.is_sent("k") is True
    # повторный mark_sent не меняет sent_at
    assert storage.is_sent("missing") is False


def test_state_json_roundtrip(storage: Storage):
    storage.set_state("agg", {"count": 3, "users": ["a", "b"]})
    assert storage.get_state("agg") == {"count": 3, "users": ["a", "b"]}


def test_state_corrupted_json_returns_none(storage: Storage):
    storage.set_checkpoint("state:agg", "{not json")
    assert storage.get_state("agg") is None


def test_state_non_object_returns_none(storage: Storage):
    storage.set_checkpoint("state:agg", "[1, 2, 3]")
    assert storage.get_state("agg") is None


def test_count_events_since(storage: Storage):
    storage.record_event("sshd:accepted", "a", 100.0)
    storage.record_event("sshd:accepted", "b", 200.0)
    storage.record_event("sshd:accepted", "c", 300.0)
    storage.record_event("sudoio", "d", 300.0)
    assert storage.count_events("sshd:accepted", 150.0) == 2
    assert storage.count_events("sshd:accepted", 0) == 3
    assert storage.count_events("sudoio", 0) == 1


def test_cleanup_removes_only_old_sent_events(storage: Storage, monkeypatch):
    class Clock:
        value = 0.0

        def time(self):
            return self.value

    clock = Clock()
    monkeypatch.setattr(storage_module, "time", clock)

    clock.value = 0.0
    storage.record_event("src", "old-sent", 0.0)
    storage.mark_sent("old-sent")

    clock.value = 91 * 86400.0 - 100
    storage.record_event("src", "fresh-sent", clock.value)
    storage.mark_sent("fresh-sent")
    storage.record_event("src", "unsent", clock.value)

    clock.value = 91 * 86400.0
    deleted = storage.cleanup(90)
    assert deleted == 1
    assert storage.event_exists("old-sent") is False
    assert storage.event_exists("fresh-sent") is True
    assert storage.event_exists("unsent") is True


def test_cleanup_keeps_recent_sent(storage: Storage):
    storage.record_event("src", "k", 0.0)
    storage.mark_sent("k")
    assert storage.cleanup(90) == 0
    assert storage.event_exists("k") is True


def test_reopen_keeps_state(tmp_path):
    path = str(tmp_path / "state.db")
    first = Storage(path)
    first.record_event("src", "k", 1.0)
    first.set_checkpoint("sshd", "42")
    first.close()

    second = Storage(path)
    try:
        assert second.event_exists("k") is True
        assert second.get_checkpoint("sshd") == "42"
    finally:
        second.close()
