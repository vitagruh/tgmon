"""Тесты отправки: формат алертов, HTML-escape, нарезка, 429, троттлинг."""

from __future__ import annotations

import re

import pytest
from aiogram.exceptions import TelegramBadRequest, TelegramRetryAfter

import notify
from notify import MESSAGE_LIMIT, Notifier, split_output_chunks

from conftest import FakeBot

ENTITY_RE = re.compile(r"&(?!(amp|lt|gt|quot|#x27);)")


def make_notifier(settings, bot=None) -> tuple[Notifier, FakeBot]:
    bot = bot or FakeBot()
    return Notifier(bot, settings), bot


# --- формат ------------------------------------------------------------------


def test_format_alert_exact_layout(settings):
    notifier, _ = make_notifier(settings)
    text = notifier.format_alert("SSH-ВХОД", "вход с 1.2.3.4", ts=0)
    assert text.startswith("[10.0.0.10] [")
    assert "] [SSH-ВХОД] вход с 1.2.3.4" in text
    # время в TZ сервера (Europe/Moscow): 1970-01-01 03:00:00
    assert "1970-01-01 03:00:00" in text


def test_format_alert_escapes_html(settings):
    notifier, _ = make_notifier(settings)
    text = notifier.format_alert("A<b>", "<script>&x&</script>", ts=0)
    assert "<script>" not in text
    assert "&lt;script&gt;" in text
    assert "&amp;x&amp;" in text
    assert "[A&lt;b&gt;]" in text


def test_send_alert_uses_html_parse_mode(settings):
    notifier, bot = make_notifier(settings)
    asyncio_run(notifier.send_alert("ТИП", "текст"))
    assert bot.messages, "алерт не отправлен"
    assert bot.messages[0]["parse_mode"] == "HTML"
    assert bot.messages[0]["chat_id"] == 111


def test_send_alert_long_message_is_chunked(settings):
    notifier, bot = make_notifier(settings)
    asyncio_run(notifier.send_alert("BIG", "&" * 12000))
    assert len(bot.messages) >= 4
    for message in bot.messages:
        assert len(message["text"]) <= MESSAGE_LIMIT
    header = bot.messages[0]["text"]
    assert header.startswith("[10.0.0.10] [") and "[BIG]" in header


def test_send_output_header_and_body(settings):
    notifier, bot = make_notifier(settings)
    asyncio_run(notifier.send_output("строка1\nстрока2", header="Вывод"))
    assert len(bot.messages) == 2
    assert "[10.0.0.10] [" in bot.messages[0]["text"]
    assert "Вывод" in bot.messages[0]["text"]
    assert bot.messages[1]["text"].startswith("<pre>")
    assert "строка1" in bot.messages[1]["text"]


def test_send_rich_escapes_body(settings):
    notifier, bot = make_notifier(settings)
    asyncio_run(notifier.send_rich("a < b & c", escape=True))
    assert bot.messages[0]["text"] == "a &lt; b &amp; c"


def test_send_rich_splits_long_html(settings):
    notifier, bot = make_notifier(settings)
    body = "\n".join("x" * 100 for _ in range(100))  # 10100 символов
    asyncio_run(notifier.send_rich(body))
    assert len(bot.messages) >= 3
    for message in bot.messages:
        assert len(message["text"]) <= MESSAGE_LIMIT


# --- нарезка -----------------------------------------------------------------


@pytest.mark.parametrize("limit", [100, 300, 3900])
def test_chunks_respect_limit_with_pre_tags(limit):
    text = "\n".join("a" * 40 for _ in range(300))
    chunks = split_output_chunks(text, limit=limit)
    assert chunks
    for chunk in chunks:
        assert chunk.startswith("<pre>") and chunk.endswith("</pre>")
        assert len(chunk) <= limit


def test_chunks_do_not_break_entities():
    text = "&" * 5000
    chunks = split_output_chunks(text)
    for chunk in chunks:
        body = chunk[len("<pre>"):-len("</pre>")]
        assert not ENTITY_RE.search(body), "HTML-сущность разорвана"


def test_chunks_preserve_all_lines_for_normal_output():
    lines = [f"line-{i:03d}" for i in range(200)]
    chunks = split_output_chunks("\n".join(lines))
    restored = []
    for chunk in chunks:
        restored.extend(chunk[len("<pre>"):-len("</pre>")].split("\n"))
    assert restored == lines


def test_chunks_empty_text():
    assert split_output_chunks("") == ["<pre></pre>"]


# --- ошибки Telegram ---------------------------------------------------------


def asyncio_run(coro):
    import asyncio

    return asyncio.run(coro)


def test_retry_after_is_retried_once(settings, monkeypatch):
    sleeps: list[float] = []

    async def fake_sleep(delay):
        sleeps.append(delay)

    monkeypatch.setattr(notify.asyncio, "sleep", fake_sleep)
    notifier, bot = make_notifier(settings)
    bot.behaviour = [
        TelegramRetryAfter(method="sendMessage", message="flood", retry_after=2),
        None,
    ]
    assert asyncio_run(notifier.send_alert("T", "x")) is True
    assert len(bot.messages) == 2
    assert sleeps == [2.5]


def test_retry_after_second_failure_returns_false(settings, monkeypatch):
    async def fake_sleep(delay):
        return None

    monkeypatch.setattr(notify.asyncio, "sleep", fake_sleep)
    notifier, bot = make_notifier(settings)
    error = TelegramRetryAfter(method="sendMessage", message="flood", retry_after=1)
    bot.behaviour = [error, error]
    assert asyncio_run(notifier.send_alert("T", "x")) is False


def test_bad_request_returns_false_without_raise(settings):
    notifier, bot = make_notifier(settings)
    bot.behaviour = [TelegramBadRequest(method="sendMessage", message="chat not found")]
    assert asyncio_run(notifier.send_alert("T", "x")) is False


def test_throttling_between_messages(settings, monkeypatch):
    monkeypatch.setattr(notify, "MIN_SEND_INTERVAL", 0.05)
    notifier, bot = make_notifier(settings)
    assert asyncio_run(notifier.send_alert("A", "1")) is True
    assert asyncio_run(notifier.send_alert("B", "2")) is True
    delta = bot.timestamps[1] - bot.timestamps[0]
    assert delta >= 0.04, f"нет троттлинга: интервал {delta:.3f} с"


def test_alert_is_broadcast_to_all_allowed_ids(make_settings, monkeypatch):
    monkeypatch.setattr(notify, "MIN_SEND_INTERVAL", 0.0)
    settings = make_settings(telegram_allowed_ids=frozenset({111, 222}))
    notifier, bot = make_notifier(settings)
    asyncio_run(notifier.send_alert("T", "x"))
    assert sorted(m["chat_id"] for m in bot.messages) == [111, 222]
