"""Telegram-бот мониторинга Ubuntu-сервера (aiogram 3, long polling).

Импорт модуля не запускает бота: всё выполняется из `main()` под
`if __name__ == "__main__"`.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import os
import sys
from dataclasses import dataclass

from aiogram import Bot, Dispatcher, Router
from aiogram.client.default import DefaultBotProperties
from aiogram.filters import BaseFilter, Command, CommandObject
from aiogram.types import Message

from config import ConfigError, Settings, load_settings, setup_logging
from monitor.audit import AuditMonitor, format_record, parse_ausearch
from monitor.blindspots import BlindspotMonitor
from monitor.resources import (
    ResourceMonitor,
    disk_level,
    format_kb,
    parse_df,
    parse_failed_units,
    parse_loadavg,
    real_disks,
)
from monitor.runner import CommandResult, CommandTimeout, SSHRunner, SSHUnavailable
from monitor.sshd import SshdMonitor, format_ts
from monitor.sudoio import SudoMonitor
from notify import Notifier
from storage import Storage

_LOG = logging.getLogger(__name__)

SERVER_UNREACHABLE = "НЕ ВИЖУ СЕРВЕР"
_STATUS_DEADLINE = 4.5
_REPORT_ITEMS_LIMIT = 20

_HELP_TEXT = (
    "Доступные команды:\n"
    "/status — состояние сервера\n"
    "/who — активные сессии\n"
    "/last [n] — последние входы (1..100, по умолчанию 10)\n"
    "/sudo [user] — последние sudo-сессии\n"
    "/audit [key] — события auditd по ключу\n"
    "/disk — заполнение файловых систем\n"
    "/help — эта справка"
)


@dataclass
class Runtime:
    """Зависимости, которые нужны хендлерам."""

    settings: Settings
    storage: Storage
    runner: SSHRunner
    notifier: Notifier
    sudo: SudoMonitor
    audit: AuditMonitor


class OwnerOnly(BaseFilter):
    """Пускает только числовые Telegram ID из allowlist."""

    def __init__(self, allowed: frozenset[int]) -> None:
        self._allowed = allowed

    async def __call__(self, message: Message) -> bool:
        user = message.from_user
        return user is not None and user.id in self._allowed


class PrivateOnly(BaseFilter):
    async def __call__(self, message: Message) -> bool:
        return message.chat.type == "private"


def _decorate(settings: Settings, notifier: Notifier, body: str) -> str:
    """Префикс `[хост] [время сервера]` для текстовых ответов."""
    return f"[{settings.mon_host}] [{notifier.now_str()}]\n{body}"


def _first_line(text: str) -> str:
    for line in text.splitlines():
        if line.strip():
            return line.strip()
    return ""


def _supports_chat_id(method: object) -> bool:
    """Есть ли у метода адресная отправка (`chat_id`).

    Реальный Notifier умеет адресовать ответ в чат запроса; альтернативные
    реализации (например, тестовые фейки) получают broadcast-вызов.
    """
    try:
        parameters = inspect.signature(method).parameters  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return False
    return "chat_id" in parameters


def _value(result: object, label_default: str = "н/д") -> str:
    if isinstance(result, CommandResult) and result.rc == 0:
        stripped = result.stdout.strip()
        return stripped or label_default
    return label_default


def format_status(
    settings: Settings,
    hostname: CommandResult | None,
    uptime: CommandResult | None,
    loadavg: CommandResult | None,
    df: CommandResult | None,
    failed: CommandResult | None,
    auditd: CommandResult | None,
    last: CommandResult | None,
) -> str:
    """Собрать текст /status. Чистая функция, удобна для тестов."""
    lines = [f"Хост: {_value(hostname)}", f"Uptime: {_value(uptime)}"]
    loads = parse_loadavg(loadavg.stdout) if isinstance(loadavg, CommandResult) else None
    if loads:
        lines.append(f"Load 1/5/15: {loads[0]:.2f}/{loads[1]:.2f}/{loads[2]:.2f}")
    else:
        lines.append("Load 1/5/15: н/д")

    disks = (
        real_disks(parse_df(df.stdout))
        if isinstance(df, CommandResult) and df.rc == 0
        else []
    )
    if disks:
        lines.append("Диски (топ-3 по заполнению):")
        for usage in sorted(disks, key=lambda d: -d.used_pct)[:3]:
            level = disk_level(usage.used_pct, settings)
            mark = f" [{level.upper()}]" if level else ""
            lines.append(
                f"  {usage.mount}: {usage.used_pct}% "
                f"(свободно {format_kb(usage.avail_kb)}){mark}"
            )
    else:
        lines.append("Диски: н/д")

    units = (
        parse_failed_units(failed.stdout)
        if isinstance(failed, CommandResult) and failed.rc == 0
        else []
    )
    lines.append("Упавшие юниты: " + (", ".join(units) if units else "нет"))
    status = auditd.stdout.strip() if isinstance(auditd, CommandResult) and auditd.rc == 0 else "н/д"
    lines.append(f"auditd: {status or 'н/д'}")
    last_line = _first_line(last.stdout) if isinstance(last, CommandResult) and last.rc == 0 else ""
    lines.append(f"Последний вход: {last_line or 'н/д'}")
    return "\n".join(lines)


def create_router(runtime: Runtime) -> Router:
    settings = runtime.settings
    notifier = runtime.notifier
    runner = runtime.runner
    router = Router(name="tgmon")
    owner = OwnerOnly(settings.telegram_allowed_ids)
    private = PrivateOnly()
    rich_targeted = _supports_chat_id(notifier.send_rich)
    output_targeted = _supports_chat_id(notifier.send_output)

    async def reply_text(message: Message, body: str) -> None:
        text = _decorate(settings, notifier, body)
        if rich_targeted:
            await notifier.send_rich(text, escape=True, chat_id=message.chat.id)
        else:
            await notifier.send_rich(text, escape=True)

    async def reply_output(message: Message, text: str, header: str) -> None:
        if output_targeted:
            await notifier.send_output(text, header=header, chat_id=message.chat.id)
        else:
            await notifier.send_output(text, header=header)

    async def reply_unreachable(message: Message, detail: str = "") -> None:
        text = SERVER_UNREACHABLE
        if detail:
            text += f": {detail}"
        await reply_text(message, text)

    @router.message(Command("start"), owner, private)
    @router.message(Command("help"), owner, private)
    async def cmd_help(message: Message) -> None:
        await reply_text(message, _HELP_TEXT)

    @router.message(Command("status"), owner, private)
    async def cmd_status(message: Message) -> None:
        names = ["hostname", "uptime_p", "loadavg", "df", "failed_units", "auditd_active"]
        coros = [runner.run(name) for name in names]
        coros.append(runner.run("last", n=1))
        try:
            results = await asyncio.wait_for(
                asyncio.gather(*coros, return_exceptions=True), _STATUS_DEADLINE
            )
        except (asyncio.TimeoutError, TimeoutError):
            await reply_unreachable(message, "таймаут сбора статуса")
            return

        errors = [r for r in results if isinstance(r, BaseException)]
        if errors and len(errors) == len(results):
            reason = errors[0]
            await reply_unreachable(
                message,
                "SSH-ошибка" if isinstance(reason, SSHUnavailable) else type(reason).__name__,
            )
            return

        def item(index: int) -> CommandResult | None:
            value = results[index]
            return value if isinstance(value, CommandResult) else None

        body = format_status(
            settings,
            item(0),
            item(1),
            item(2),
            item(3),
            item(4),
            item(5),
            item(6),
        )
        await reply_text(message, body)

    @router.message(Command("who"), owner, private)
    async def cmd_who(message: Message) -> None:
        try:
            result = await runner.run("who")
        except (SSHUnavailable, CommandTimeout) as exc:
            await reply_unreachable(message, str(exc))
            return
        if result.rc != 0:
            await reply_unreachable(message, "who завершился с ошибкой")
            return
        text = result.stdout.strip()
        await reply_output(
            message, text or "Активных сессий нет", "Активные сессии (who -u)"
        )

    @router.message(Command("last"), owner, private)
    async def cmd_last(message: Message, command: CommandObject) -> None:
        raw = (command.args or "").strip()
        n = 10
        if raw:
            if not raw.isdigit() or not 1 <= int(raw) <= 100:
                await reply_text(message, "Использование: /last [n], где n = 1..100")
                return
            n = int(raw)
        try:
            result = await runner.run("last", n=n)
        except (SSHUnavailable, CommandTimeout) as exc:
            await reply_unreachable(message, str(exc))
            return
        if result.rc != 0:
            await reply_unreachable(message, "last завершился с ошибкой")
            return
        await reply_output(
            message, result.stdout.strip() or "Записей нет", f"Последние {n} входов"
        )

    @router.message(Command("sudo"), owner, private)
    async def cmd_sudo(message: Message, command: CommandObject) -> None:
        user_filter = (command.args or "").strip() or None
        try:
            sessions = await runtime.sudo.fetch_sessions()
        except (SSHUnavailable, CommandTimeout) as exc:
            await reply_unreachable(message, str(exc))
            return
        if user_filter:
            sessions = [
                s for s in sessions if s.user.casefold() == user_filter.casefold()
            ]
        sessions = sorted(sessions, key=lambda s: s.ts, reverse=True)[:_REPORT_ITEMS_LIMIT]
        if not sessions:
            hint = f" для пользователя {user_filter}" if user_filter else ""
            await reply_text(message, f"sudo-сессий не найдено{hint}")
            return
        body = "\n".join(
            f"- {format_ts(s.ts, settings.tz)} | {s.user} → {s.run_as or '-'} | "
            f"{s.command or '-'}"
            + (f" | ID {s.ident}{':' + s.seq if s.seq else ''}" if s.ident else "")
            + (" | ИНТЕРАКТИВНЫЙ ROOT-SHELL" if s.interactive_root_shell else "")
            for s in sessions
        )
        header = "sudo-сессии" + (f" пользователя {user_filter}" if user_filter else "")
        await reply_output(message, body, header)

    @router.message(Command("audit"), owner, private)
    async def cmd_audit(message: Message, command: CommandObject) -> None:
        raw = (command.args or "").strip()
        default_key = "admin_keys" if "admin_keys" in settings.audit_keys else settings.audit_keys[0]
        key = raw or default_key
        if key not in settings.audit_keys:
            await reply_text(
                message,
                "Неизвестный ключ auditd. Доступные ключи: "
                + ", ".join(settings.audit_keys),
            )
            return
        try:
            result = await runner.run("ausearch_key", ts="today", key=key)
        except (SSHUnavailable, CommandTimeout) as exc:
            await reply_unreachable(message, str(exc))
            return
        if result.rc not in (0, 1):
            await reply_text(message, f"ausearch вернул ошибку (rc={result.rc})")
            return
        records = sorted(
            parse_ausearch(result.stdout, key, settings.tz),
            key=lambda r: (r.ts, r.serial),
        )[:_REPORT_ITEMS_LIMIT]
        if not records:
            await reply_text(message, f"Событий auditd по ключу {key} за сегодня нет")
            return
        body = "\n".join(format_record(record, settings.tz) for record in records)
        await reply_output(message, body, f"auditd, ключ {key} (сегодня)")

    @router.message(Command("disk"), owner, private)
    async def cmd_disk(message: Message) -> None:
        try:
            result = await runner.run("df")
        except (SSHUnavailable, CommandTimeout) as exc:
            await reply_unreachable(message, str(exc))
            return
        if result.rc != 0:
            await reply_unreachable(message, "df завершился с ошибкой")
            return
        usages = sorted(real_disks(parse_df(result.stdout)), key=lambda d: -d.used_pct)
        if not usages:
            await reply_text(message, "Не удалось разобрать вывод df")
            return
        body = "\n".join(
            f"{usage.mount}: {usage.used_pct}% "
            f"(свободно {format_kb(usage.avail_kb)} из {format_kb(usage.size_kb)})"
            + (f" [{disk_level(usage.used_pct, settings).upper()}]"
               if disk_level(usage.used_pct, settings) else "")
            for usage in usages
        )
        await reply_output(message, body, "Заполнение файловых систем")

    @router.message()
    async def fallback(message: Message) -> None:
        """Незнакомцы — молчание в лог; владелец получает подсказку."""
        user = message.from_user
        user_id = user.id if user else None
        if (
            user_id is not None
            and user_id in settings.telegram_allowed_ids
            and message.chat.type == "private"
        ):
            await reply_text(
                message, "Неизвестная команда.\n\n" + _HELP_TEXT
            )
            return
        _LOG.warning(
            "игнорировано сообщение: user_id=%s username=%s chat_type=%s chat_id=%s",
            user_id,
            user.username if user else None,
            message.chat.type,
            message.chat.id,
        )

    return router


# --- фоновые задачи ----------------------------------------------------------


async def _periodic(
    name: str,
    interval_seconds: int,
    action,
    initial_delay: float = 0.0,
) -> None:
    """Бесконечный поллинг с изоляцией ошибок."""
    if initial_delay:
        await asyncio.sleep(initial_delay)
    while True:
        try:
            await action()
        except asyncio.CancelledError:  # noqa: PERF203
            raise
        except SSHUnavailable as exc:
            _LOG.debug("%s: сервер недоступен: %s", name, exc)
        except Exception:  # noqa: BLE001 - поллер не должен умирать
            _LOG.exception("%s: необработанная ошибка поллера", name)
        await asyncio.sleep(interval_seconds)


async def _retention_loop(storage: Storage, days: int) -> None:
    while True:
        try:
            storage.cleanup(days)
        except Exception:  # noqa: BLE001
            _LOG.exception("retention: ошибка очистки")
        await asyncio.sleep(86400)


def build_tasks(runtime: Runtime) -> list[asyncio.Task[None]]:
    settings = runtime.settings
    sshd_monitor = SshdMonitor(
        runtime.runner, runtime.storage, runtime.notifier, settings
    )
    return [
        asyncio.create_task(
            _periodic(
                "sshd",
                settings.poll_interval,
                sshd_monitor.poll,
                initial_delay=0.5,
            ),
            name="poll-sshd",
        ),
        asyncio.create_task(
            _periodic(
                "audit",
                settings.poll_interval,
                runtime.audit.poll,
                initial_delay=1.0,
            ),
            name="poll-audit",
        ),
        asyncio.create_task(
            _periodic(
                "sudoio",
                settings.poll_interval,
                runtime.sudo.poll,
                initial_delay=1.5,
            ),
            name="poll-sudoio",
        ),
        asyncio.create_task(
            _periodic(
                "resources",
                settings.resource_interval,
                _resource_poll(runtime),
                initial_delay=2.0,
            ),
            name="poll-resources",
        ),
        asyncio.create_task(
            _periodic(
                "blindspots",
                settings.poll_interval,
                _blindspot_poll(runtime),
                initial_delay=3.0,
            ),
            name="poll-blindspots",
        ),
        asyncio.create_task(
            _retention_loop(runtime.storage, settings.retention_days),
            name="retention",
        ),
    ]


def _resource_poll(runtime: Runtime):
    monitor = ResourceMonitor(
        runtime.runner, runtime.storage, runtime.notifier, runtime.settings
    )

    async def action() -> None:
        await monitor.poll()

    return action


def _blindspot_poll(runtime: Runtime):
    monitor = BlindspotMonitor(
        runtime.runner, runtime.storage, runtime.notifier, runtime.settings
    )

    async def action() -> None:
        await monitor.poll()

    return action


async def main(env_path: str | None = None) -> int:
    try:
        settings = load_settings(env_path)
    except ConfigError as exc:
        print(f"Ошибка конфигурации: {exc}", file=sys.stderr)
        return 2
    setup_logging(settings)
    _LOG.info("запуск tgmon: хост=%s юнит=%s", settings.mon_host, settings.mon_ssh_unit)

    db_dir = os.path.dirname(os.path.abspath(settings.db_path))
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    storage = Storage(settings.db_path)
    runner = SSHRunner(settings)
    bot = Bot(
        token=settings.telegram_bot_token,
        default=DefaultBotProperties(parse_mode="HTML"),
    )
    notifier = Notifier(bot, settings)
    runtime = Runtime(
        settings=settings,
        storage=storage,
        runner=runner,
        notifier=notifier,
        sudo=SudoMonitor(runner, storage, notifier, settings),
        audit=AuditMonitor(runner, storage, notifier, settings),
    )
    dispatcher = Dispatcher()
    dispatcher.include_router(create_router(runtime))
    tasks = build_tasks(runtime)
    try:
        await dispatcher.start_polling(
            bot, allowed_updates=dispatcher.resolve_used_update_types()
        )
    finally:
        _LOG.info("остановка tgmon")
        for task in tasks:
            task.cancel()
        with contextlib.suppress(Exception):
            await asyncio.gather(*tasks, return_exceptions=True)
        await runner.close()
        await bot.session.close()
        storage.close()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else None)))
    except KeyboardInterrupt:
        sys.exit(0)
