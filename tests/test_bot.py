"""Тесты бота: фильтры доступа, команды, формат /status, адресация ответов."""

from __future__ import annotations

import asyncio
import logging
import time
from types import SimpleNamespace

import pytest
from aiogram.filters import CommandObject

import bot
import notify
from bot import OwnerOnly, PrivateOnly, Runtime, create_router, format_status
from monitor.runner import CommandResult, SSHUnavailable
from monitor.sudoio import SudoMonitor
from notify import Notifier
from storage import Storage

from conftest import FakeBot, FakeNotifier, FakeRunner, make_message

DF_STATUS = """Filesystem 1024-blocks Used Available Capacity Mounted on
/dev/vda1 102400 93184 9216 91% /
/dev/vdb1 102400 51200 51200 50% /var
/dev/vdc1 102400 20480 81920 20% /home
/dev/vdd1 102400 10240 92160 10% /boot
"""


def build(settings, storage, runner, notifier, sudo=None, audit=None) -> Runtime:
    return Runtime(
        settings=settings,
        storage=storage,
        runner=runner,
        notifier=notifier,
        sudo=sudo or SimpleNamespace(),
        audit=audit or SimpleNamespace(),
    )


def callbacks(router):
    result = {}
    for handler in router.message.handlers:
        result.setdefault(handler.callback.__name__, handler.callback)
    return result


def invoke(callback, message, **kwargs):
    return asyncio.run(callback(message, **kwargs))


def command(name: str, args: str | None = None) -> CommandObject:
    return CommandObject(prefix="/", command=name, args=args)


def status_router(settings, storage, runner, notifier, sudo=None):
    router = create_router(build(settings, storage, runner, notifier, sudo=sudo))
    return router, callbacks(router)


def healthy_runner(runner) -> FakeRunner:
    runner.always("hostname", CommandResult(0, "web1\n", ""))
    runner.always("uptime_p", CommandResult(0, "up 2 days, 3 hours\n", ""))
    runner.always("loadavg", CommandResult(0, "0.52 0.48 0.30 1/234 5678\n", ""))
    runner.always("df", CommandResult(0, DF_STATUS, ""))
    runner.always(
        "failed_units",
        CommandResult(0, "● nginx.service loaded failed failed A high performance web server\n", ""),
    )
    runner.always("auditd_active", CommandResult(0, "active\n", ""))
    runner.always(
        "last", CommandResult(0, "vasyan   pts/0  203.0.113.45  Sat Dec  6 09:00  still logged in\n", "")
    )
    return runner


# --- фильтры -----------------------------------------------------------------


def test_owner_filter():
    owner = OwnerOnly(frozenset({111}))
    assert asyncio.run(owner(make_message(111))) is True
    assert asyncio.run(owner(make_message(222))) is False
    assert asyncio.run(owner(make_message(None))) is False


def test_private_only_filter():
    private = PrivateOnly()
    assert asyncio.run(private(make_message(111, chat_type="private"))) is True
    assert asyncio.run(private(make_message(111, chat_type="group"))) is False
    assert asyncio.run(private(make_message(111, chat_type="supergroup"))) is False


# --- регистрация -------------------------------------------------------------


def test_all_handlers_registered(settings, storage, runner, notifier):
    router, _ = status_router(settings, storage, runner, notifier)
    assert len(router.message.handlers) == 9


# --- fallback ----------------------------------------------------------------


def test_stranger_gets_silence_and_log(settings, storage, runner, notifier, caplog):
    router, handlers = status_router(settings, storage, runner, notifier)
    caplog.set_level(logging.WARNING)
    invoke(handlers["fallback"], make_message(999, username="stranger"))
    assert notifier.rich == [], "незнакомцу отправлен ответ"
    assert any("игнорировано" in record.message for record in caplog.records)


def test_owner_unknown_command_gets_help(settings, storage, runner, notifier):
    router, handlers = status_router(settings, storage, runner, notifier)
    invoke(handlers["fallback"], make_message(111))
    assert len(notifier.rich) == 1
    assert "Неизвестная команда" in notifier.rich[0]
    assert "/status" in notifier.rich[0]


# --- /last -------------------------------------------------------------------


@pytest.mark.parametrize("args", ["abc", "0", "101", "-1", "1.5"])
def test_last_validation(settings, storage, runner, notifier, args):
    router, handlers = status_router(settings, storage, runner, notifier)
    invoke(handlers["cmd_last"], make_message(111), command=command("last", args))
    assert runner.calls == []
    assert "Использование: /last" in notifier.rich[0]


def test_last_valid_passes_n(settings, storage, runner, notifier):
    healthy_runner(runner)
    router, handlers = status_router(settings, storage, runner, notifier)
    invoke(handlers["cmd_last"], make_message(111), command=command("last", "5"))
    assert runner.params_for("last") == [{"n": 5}]
    assert notifier.outputs[0][0] == "Последние 5 входов"


# --- /audit ------------------------------------------------------------------


def test_audit_unknown_key_rejected(settings, storage, runner, notifier):
    router, handlers = status_router(settings, storage, runner, notifier)
    invoke(handlers["cmd_audit"], make_message(111), command=command("audit", "rm"))
    assert runner.calls == []
    text = notifier.rich[0]
    assert "Неизвестный ключ" in text
    assert "admin_keys" in text


def test_audit_default_key(settings, storage, runner, notifier):
    router, handlers = status_router(settings, storage, runner, notifier)
    invoke(handlers["cmd_audit"], make_message(111), command=command("audit"))
    assert runner.params_for("ausearch_key") == [{"ts": "today", "key": "admin_keys"}]
    assert "за сегодня нет" in notifier.rich[0]


def test_cmd_audit_passes_tz_to_parser(settings, storage, runner, notifier, monkeypatch):
    """Контракт: формат -i зависит от локали хоста, tz обязана приходить из настроек."""
    captured: dict[str, object] = {}

    def spy(output: str, key: str = "", tz=None):
        captured["output"] = output
        captured["key"] = key
        captured["tz"] = tz
        return []

    monkeypatch.setattr(bot, "parse_ausearch", spy)
    router, handlers = status_router(settings, storage, runner, notifier)
    invoke(handlers["cmd_audit"], make_message(111), command=command("audit"))

    assert captured, "parse_ausearch не вызывался"
    assert captured["key"] == "admin_keys"
    assert captured["tz"] == settings.tz, (
        f"в parse_ausearch ушёл tz={captured['tz']!r}, ожидался settings.tz={settings.tz!r}"
    )


# --- /status -----------------------------------------------------------------


def test_status_success(settings, storage, runner, notifier):
    healthy_runner(runner)
    router, handlers = status_router(settings, storage, runner, notifier)
    invoke(handlers["cmd_status"], make_message(111))

    text = notifier.rich[0]
    assert text.startswith("[10.0.0.10] [")
    for fragment in (
        "Хост: web1",
        "Uptime: up 2 days",
        "Load 1/5/15: 0.52/0.48/0.30",
        "/: 91%",
        "[CRIT]",
        "/var: 50%",
        "/home: 20%",
        "nginx.service — A high performance web server",
        "auditd: active",
        "Последний вход: vasyan",
    ):
        assert fragment in text, f"нет {fragment!r} в {text!r}"
    assert "/boot" not in text, "в /status больше 3 монтирований"


def test_status_ssh_error_shows_plain_text(settings, storage, runner, notifier):
    # SSH лежит: недоступны ВСЕ команды, как в реальности при обрыве соединения.
    for name in (
        "hostname",
        "uptime_p",
        "loadavg",
        "df",
        "failed_units",
        "auditd_active",
        "last",
    ):
        runner.always(name, SSHUnavailable("connection refused"))
    router, handlers = status_router(settings, storage, runner, notifier)
    invoke(handlers["cmd_status"], make_message(111))

    text = notifier.rich[0]
    assert "НЕ ВИЖУ СЕРВЕР" in text
    assert "Traceback" not in text
    assert "connection refused" not in text, "детали исключения утекли в чат"


def test_status_partial_error_still_answers(settings, storage, runner, notifier):
    healthy_runner(runner)
    runner.always("loadavg", SSHUnavailable("timeout"))
    router, handlers = status_router(settings, storage, runner, notifier)
    invoke(handlers["cmd_status"], make_message(111))
    assert "Load 1/5/15: н/д" in notifier.rich[0]
    assert "Хост: web1" in notifier.rich[0]


def test_status_deadline_under_five_seconds(settings, storage, runner, notifier, monkeypatch):
    assert bot._STATUS_DEADLINE < 5.0

    class SlowRunner(FakeRunner):
        async def run(self, name, **params):
            await asyncio.sleep(0.5)
            return CommandResult(0, "", "")

    monkeypatch.setattr(bot, "_STATUS_DEADLINE", 0.05)
    router, handlers = status_router(settings, storage, SlowRunner(), notifier)
    started = time.monotonic()
    invoke(handlers["cmd_status"], make_message(111))
    elapsed = time.monotonic() - started
    assert elapsed < 0.45, f"дедлайн не сработал: {elapsed:.2f} с"
    assert "таймаут" in notifier.rich[0]


def test_format_status_auditd_unknown(settings):
    text = format_status(
        settings,
        CommandResult(0, "web1", ""),
        CommandResult(0, "up 1 day", ""),
        None,
        None,
        None,
        CommandResult(1, "", "error"),
        None,
    )
    assert "Load 1/5/15: н/д" in text
    assert "Диски: н/д" in text
    assert "Упавшие юниты: нет" in text
    assert "auditd: н/д" in text


# --- прочие команды ----------------------------------------------------------


def test_who(settings, storage, runner, notifier):
    runner.always("who", CommandResult(0, "vasyan   pts/0        2026-12-06 09:00\n", ""))
    router, handlers = status_router(settings, storage, runner, notifier)
    invoke(handlers["cmd_who"], make_message(111))
    assert notifier.outputs[0][0] == "Активные сессии (who -u)"
    assert "vasyan" in notifier.outputs[0][1]


def test_disk_command_marks_levels(settings, storage, runner, notifier):
    runner.always("df", CommandResult(0, DF_STATUS, ""))
    router, handlers = status_router(settings, storage, runner, notifier)
    invoke(handlers["cmd_disk"], make_message(111))
    header, body = notifier.outputs[0]
    assert header == "Заполнение файловых систем"
    assert "/: 91%" in body and "[CRIT]" in body


def test_sudo_filter_by_user(settings, storage, runner, notifier):
    listing = "\n".join(
        [
            "Dec  6 12:00:01 : vasyan : HOST=web1 ; TTY=pts/0 ; CWD=/home/vasyan ; "
            "USER=root ; TSID=000001 ; COMMAND=/usr/bin/apt-get update",
            "Dec  6 12:20:00 : petya : HOST=web1 ; TTY=pts/1 ; CWD=/home/petya ; "
            "USER=root ; TSID=000002 ; COMMAND=/bin/bash",
        ]
    )
    runner.always("sudoreplay_list", CommandResult(0, listing, ""))
    sudo = SudoMonitor(runner, storage, notifier, settings)
    router, handlers = status_router(settings, storage, runner, notifier, sudo=sudo)
    invoke(handlers["cmd_sudo"], make_message(111), command=command("sudo", "vasyan"))

    header, body = notifier.outputs[0]
    assert "vasyan" in body and "petya" not in body
    assert "ID 000001" in body


# --- адресация ответов -------------------------------------------------------


def test_reply_goes_only_to_requesting_chat(make_settings, storage, monkeypatch):
    monkeypatch.setattr(notify, "MIN_SEND_INTERVAL", 0.0)
    two_owners = make_settings(telegram_allowed_ids=frozenset({111, 222}))
    fake_bot = FakeBot()
    real_notifier = Notifier(fake_bot, two_owners)
    router = create_router(build(two_owners, storage, FakeRunner(), real_notifier))
    invoke(callbacks(router)["cmd_help"], make_message(111, chat_id=111))

    chats = [message["chat_id"] for message in fake_bot.messages]
    assert chats == [111], f"ответ разослан всем allowed_ids: {chats}"
