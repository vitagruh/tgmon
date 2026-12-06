"""Отправка сообщений в Telegram: формат, HTML-escape, троттлинг, 429."""

from __future__ import annotations

import asyncio
import html
import logging
import time
from datetime import datetime

from aiogram import Bot
from aiogram.exceptions import TelegramAPIError, TelegramBadRequest, TelegramRetryAfter

from config import Settings

_LOG = logging.getLogger(__name__)

# 4096 — жёсткий лимит Telegram; оставляем запас под <pre></pre>.
MESSAGE_LIMIT = 4096
CHUNK_LIMIT = 3900
MIN_SEND_INTERVAL = 1.1  # секунд между сообщениями в один чат
_ESCAPE_EXPANSION = 5  # худший случай: '&' -> '&amp;'
_PRE_OPEN = "<pre>"
_PRE_CLOSE = "</pre>"
_PRE_OVERHEAD = len(_PRE_OPEN) + len(_PRE_CLOSE)


def split_output_chunks(text: str, limit: int = CHUNK_LIMIT) -> list[str]:
    """Экранировать текст и нарезать на куски ≤ limit, каждый в <pre>.

    Режем по строкам; сверхдлинная строка делится по сырым символам так,
    чтобы после экранирования кусок гарантированно уложился в лимит.
    Теги и HTML-сущности не разрываются. Лимит считается с учётом <pre>.
    """
    # Резерв под "<pre></pre>", чтобы итоговое сообщение тоже уложилось в limit.
    body_limit = max(1, limit - _PRE_OVERHEAD)
    raw_segment = max(1, body_limit // _ESCAPE_EXPANSION)
    escaped_lines: list[str] = []
    for raw_line in text.splitlines() or [""]:
        if len(raw_line) <= raw_segment:
            escaped_lines.append(html.escape(raw_line, quote=False))
        else:
            for start in range(0, len(raw_line), raw_segment):
                escaped_lines.append(
                    html.escape(raw_line[start : start + raw_segment], quote=False)
                )

    chunks: list[str] = []
    current: list[str] = []
    current_len = 0
    for line in escaped_lines:
        extra = len(line) + (1 if current else 0)
        if current and current_len + extra > body_limit:
            chunks.append("\n".join(current))
            current = [line]
            current_len = len(line)
        else:
            current.append(line)
            current_len += extra
    if current:
        chunks.append("\n".join(current))

    return [f"{_PRE_OPEN}{chunk}{_PRE_CLOSE}" for chunk in chunks] or [
        f"{_PRE_OPEN}{_PRE_CLOSE}"
    ]


class Notifier:
    """Единая точка исходящих сообщений владельцу."""

    def __init__(self, bot: Bot, settings: Settings) -> None:
        self._bot = bot
        self._settings = settings
        self._locks: dict[int, asyncio.Lock] = {}
        self._last_sent: dict[int, float] = {}

    # --- форматирование ------------------------------------------------------

    def now_str(self, ts: float | None = None) -> str:
        moment = datetime.fromtimestamp(
            time.time() if ts is None else ts, tz=self._settings.tz
        )
        return moment.strftime("%Y-%m-%d %H:%M:%S")

    def format_alert(self, kind: str, text: str, ts: float | None = None) -> str:
        """Канонический формат: `[хост] [время] [тип] описание` (HTML-escaped)."""
        host = html.escape(self._settings.mon_host, quote=False)
        return (
            f"[{host}] [{self.now_str(ts)}] "
            f"[{html.escape(kind, quote=False)}] "
            f"{html.escape(text, quote=False)}"
        )

    def format_with_host(self, text: str) -> str:
        """HTML-сообщение с префиксом `[хост] [время]` без «типа»."""
        host = html.escape(self._settings.mon_host, quote=False)
        return f"[{host}] [{self.now_str()}] {html.escape(text, quote=False)}"

    # --- отправка ------------------------------------------------------------

    def _lock_for(self, chat_id: int) -> asyncio.Lock:
        lock = self._locks.get(chat_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[chat_id] = lock
        return lock

    async def _send_one(self, chat_id: int, text: str) -> bool:
        async with self._lock_for(chat_id):
            delay = MIN_SEND_INTERVAL - (
                time.monotonic() - self._last_sent.get(chat_id, 0.0)
            )
            if delay > 0:
                await asyncio.sleep(delay)
            try:
                await self._bot.send_message(chat_id, text, parse_mode="HTML")
                return True
            except TelegramRetryAfter as exc:
                wait = float(getattr(exc, "retry_after", 5) or 5) + 0.5
                _LOG.warning("429 от Telegram, пауза %.1f с и одна повторная попытка", wait)
                await asyncio.sleep(wait)
                try:
                    await self._bot.send_message(chat_id, text, parse_mode="HTML")
                    return True
                except TelegramAPIError as retry_exc:
                    _LOG.error("повтор после 429 не удался: %s", retry_exc)
                    return False
            except TelegramBadRequest as exc:
                _LOG.error("Telegram отклонил сообщение (chat %s): %s", chat_id, exc)
                return False
            except TelegramAPIError as exc:
                _LOG.warning("ошибка Telegram API (chat %s): %s", chat_id, exc)
                return False
            finally:
                self._last_sent[chat_id] = time.monotonic()

    async def _send_to_all(self, text: str) -> bool:
        sent_any = False
        for chat_id in sorted(self._settings.telegram_allowed_ids):
            if await self._send_one(chat_id, text):
                sent_any = True
        return sent_any

    async def _deliver(self, text: str, chat_id: int | None = None) -> bool:
        """Отправить в конкретный чат либо broadcast по allowlist (алерты)."""
        if chat_id is None:
            return await self._send_to_all(text)
        return await self._send_one(chat_id, text)

    async def send_alert(self, kind: str, text: str, ts: float | None = None) -> bool:
        """Отправить алерт владельцу. True — если доставлен хотя бы одному чату."""
        message = self.format_alert(kind, text, ts)
        if len(message) <= MESSAGE_LIMIT:
            return await self._send_to_all(message)
        # Слишком длинный алерт: префикс отдельно, тело — кусками в <pre>.
        header = self.format_alert(kind, "", ts).rstrip()
        delivered = await self._send_to_all(header)
        for chunk in split_output_chunks(text):
            delivered = await self._send_to_all(chunk) or delivered
        return delivered

    async def send_output(
        self, text: str, header: str | None = None, *, chat_id: int | None = None
    ) -> bool:
        """Отправить произвольный (например, вывод команды) текст кусками в <pre>.

        `chat_id` адресует ответ конкретному чату (команды); без него —
        broadcast по allowlist (фоновые уведомления).
        """
        delivered = False
        if header:
            delivered = await self._deliver(self.format_with_host(header), chat_id)
        for chunk in split_output_chunks(text):
            delivered = await self._deliver(chunk, chat_id) or delivered
        return delivered

    async def send_rich(
        self,
        html_text: str,
        *,
        escape: bool = False,
        chat_id: int | None = None,
    ) -> bool:
        """Отправить готовый HTML (например, /status); длинное — по лимиту.

        Для готового HTML режем по строкам без <pre>, не ломая строки.
        `chat_id` адресует ответ конкретному чату (команды).
        """
        text = html.escape(html_text, quote=False) if escape else html_text
        if len(text) <= MESSAGE_LIMIT:
            return await self._deliver(text, chat_id)
        parts: list[str] = []
        buffer: list[str] = []
        size = 0
        for line in text.splitlines(keepends=True):
            if size + len(line) > CHUNK_LIMIT and buffer:
                parts.append("".join(buffer).rstrip())
                buffer, size = [], 0
            buffer.append(line)
            size += len(line)
        if buffer:
            parts.append("".join(buffer).rstrip())
        result = False
        for part in parts:
            result = await self._deliver(part, chat_id) or result
        return result
