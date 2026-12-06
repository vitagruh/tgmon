"""Тесты конфигурации: чтение env, строгая валидация, маскирование секретов."""

from __future__ import annotations

import logging

import pytest

import config
from config import ConfigError, SecretMaskingFilter, load_settings

VALID_TOKEN = "123456789:AAFakeTokenForTestsOnly_0123456789"

VALID = {
    "TELEGRAM_BOT_TOKEN": VALID_TOKEN,
    "TELEGRAM_ALLOWED_IDS": "111111111",
    "MON_HOST": "10.0.0.10",
    "MON_SSH_KEY": "/etc/server-bot/id_ed25519",
    "DB_PATH": "/tmp/state.db",
}

ALL_ENV = [
    "TELEGRAM_BOT_TOKEN",
    "TELEGRAM_ALLOWED_IDS",
    "MON_HOST",
    "MON_SSH_PORT",
    "MON_SSH_USER",
    "MON_SSH_KEY",
    "MON_SSH_KNOWN_HOSTS",
    "MON_SSH_UNIT",
    "SSH_IGNORE_USERS",
    "POLL_INTERVAL",
    "RESOURCE_INTERVAL",
    "DISK_WARN",
    "DISK_CRIT",
    "MEM_CRIT",
    "FAIL_WINDOW_MIN",
    "FAIL_THRESHOLD",
    "SSH_FAIL_CYCLES",
    "LOG_SILENCE_MIN",
    "LOAD_MULTIPLIER",
    "LOAD_SUSTAIN_MIN",
    "COMMAND_TIMEOUT",
    "CONNECT_TIMEOUT",
    "AUDIT_TIMEOUT",
    "RETENTION_DAYS",
    "DAILY_REPORT_AT",
    "TZ",
    "DB_PATH",
    "AUDIT_KEYS",
]


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    """Убираем переменные конфигурации из окружения до и после каждого теста."""
    for name in ALL_ENV:
        monkeypatch.delenv(name, raising=False)


def write_env(tmp_path, **values: str):
    path = tmp_path / "env"
    path.write_text(
        "\n".join(f"{key}={value}" for key, value in values.items()) + "\n",
        encoding="utf-8",
    )
    return path


def load(tmp_path, **overrides: str):
    values = dict(VALID)
    values.update(overrides)
    return load_settings(write_env(tmp_path, **values))


# --- успешная загрузка и значения по умолчанию ------------------------------


def test_load_settings_with_defaults(tmp_path):
    settings = load(tmp_path)
    assert settings.telegram_bot_token == VALID_TOKEN
    assert settings.telegram_allowed_ids == frozenset({111111111})
    assert settings.mon_host == "10.0.0.10"
    assert settings.mon_ssh_port == 22
    assert settings.mon_ssh_user == "tgmon"
    assert settings.poll_interval == 20
    assert (settings.disk_warn, settings.disk_crit, settings.mem_crit) == (80, 90, 90)
    assert settings.daily_report_at.hour == 9 and settings.daily_report_at.minute == 0
    assert settings.tz.key == "UTC"
    assert settings.audit_keys == ("admin_keys", "sudoers", "sshd_config")
    assert settings.mon_ssh_known_hosts is None
    assert settings.mon_ssh_unit == "auto"
    assert settings.ssh_ignore_users == frozenset({"tgmon"})
    assert settings.fail_window_seconds == 600
    assert settings.command_timeout == 4.0
    assert settings.audit_timeout == 30.0
    assert settings.is_allowed(111111111) and not settings.is_allowed(222)


def test_tz_is_parsed_from_env(tmp_path):
    """ТЗ §7: TZ=Europe/Moscow — рабочая зона сервера для сообщений/отчётов."""
    settings = load(tmp_path, TZ="Europe/Moscow")
    assert settings.tz.key == "Europe/Moscow"


def test_allowed_ids_parse_list(tmp_path):
    settings = load(tmp_path, TELEGRAM_ALLOWED_IDS="111, 222;333")
    assert settings.telegram_allowed_ids == frozenset({111, 222, 333})


def test_known_hosts_empty_becomes_none(tmp_path):
    settings = load(tmp_path, MON_SSH_KNOWN_HOSTS="   ")
    assert settings.mon_ssh_known_hosts is None


def test_ssh_unit_explicit(tmp_path):
    assert load(tmp_path, MON_SSH_UNIT="sshd").mon_ssh_unit == "sshd"


def test_ignore_users_defaults_to_ssh_user(tmp_path):
    assert load(tmp_path, MON_SSH_USER="monitor").ssh_ignore_users == frozenset({"monitor"})


def test_ignore_users_parse_list(tmp_path):
    settings = load(tmp_path, SSH_IGNORE_USERS="tgmon, backup;agent")
    assert settings.ssh_ignore_users == frozenset({"tgmon", "backup", "agent"})


def test_ignore_users_invalid_name(tmp_path):
    with pytest.raises(ConfigError, match="SSH_IGNORE_USERS"):
        load(tmp_path, SSH_IGNORE_USERS="tgmon, bad user!")


# --- ошибки валидации --------------------------------------------------------


def test_missing_token(tmp_path):
    values = dict(VALID)
    values.pop("TELEGRAM_BOT_TOKEN")
    with pytest.raises(ConfigError, match="TELEGRAM_BOT_TOKEN"):
        load_settings(write_env(tmp_path, **values))


def test_bad_token_format(tmp_path):
    with pytest.raises(ConfigError, match="TELEGRAM_BOT_TOKEN"):
        load(tmp_path, TELEGRAM_BOT_TOKEN="short")


def test_missing_allowed_ids(tmp_path):
    values = dict(VALID)
    values.pop("TELEGRAM_ALLOWED_IDS")
    with pytest.raises(ConfigError, match="TELEGRAM_ALLOWED_IDS"):
        load_settings(write_env(tmp_path, **values))


@pytest.mark.parametrize("value", ["abc", "0", "-5", ""])
def test_bad_allowed_ids(tmp_path, value):
    with pytest.raises(ConfigError, match="TELEGRAM_ALLOWED_IDS"):
        load(tmp_path, TELEGRAM_ALLOWED_IDS=value)


def test_disk_thresholds_ordered(tmp_path):
    with pytest.raises(ConfigError, match="DISK_WARN"):
        load(tmp_path, DISK_WARN="95", DISK_CRIT="90")


def test_poll_interval_lower_bound(tmp_path):
    with pytest.raises(ConfigError, match="POLL_INTERVAL"):
        load(tmp_path, POLL_INTERVAL="5")


def test_bad_daily_report_time(tmp_path):
    with pytest.raises(ConfigError, match="DAILY_REPORT_AT"):
        load(tmp_path, DAILY_REPORT_AT="25:00")


def test_bad_timezone(tmp_path):
    with pytest.raises(ConfigError, match="TZ"):
        load(tmp_path, TZ="Mars/Olympus")


def test_bad_ssh_unit(tmp_path):
    with pytest.raises(ConfigError, match="MON_SSH_UNIT"):
        load(tmp_path, MON_SSH_UNIT="dropbear")


def test_bad_audit_key(tmp_path):
    with pytest.raises(ConfigError, match="AUDIT_KEYS"):
        load(tmp_path, AUDIT_KEYS="admin_keys,bad key!")


def test_missing_mon_host(tmp_path):
    values = dict(VALID)
    values.pop("MON_HOST")
    with pytest.raises(ConfigError, match="MON_HOST"):
        load_settings(write_env(tmp_path, **values))


def test_missing_ssh_key(tmp_path):
    values = dict(VALID)
    values.pop("MON_SSH_KEY")
    with pytest.raises(ConfigError, match="MON_SSH_KEY"):
        load_settings(write_env(tmp_path, **values))


def test_errors_are_aggregated(tmp_path):
    values = dict(VALID)
    values.pop("MON_HOST")
    values["TELEGRAM_ALLOWED_IDS"] = "abc"
    values["TZ"] = "Nowhere/Nothing"
    with pytest.raises(ConfigError) as excinfo:
        load_settings(write_env(tmp_path, **values))
    message = str(excinfo.value)
    assert "MON_HOST" in message
    assert "TELEGRAM_ALLOWED_IDS" in message
    assert "TZ" in message


def test_missing_env_file():
    with pytest.raises(ConfigError, match="не найден"):
        load_settings("/nonexistent/path/to/env")


# --- маскирование секретов ---------------------------------------------------


def test_secret_filter_masks_token():
    token = VALID_TOKEN
    record = logging.LogRecord(
        "tgmon", logging.INFO, __file__, 1, "sending with token %s", (token,), None
    )
    assert SecretMaskingFilter((token,)).filter(record) is True
    assert token not in record.getMessage()
    assert "***" in record.getMessage()


def test_secret_filter_keeps_other_messages():
    record = logging.LogRecord("tgmon", logging.INFO, __file__, 1, "обычная строка", (), None)
    assert SecretMaskingFilter(("secret",)).filter(record) is True
    assert record.getMessage() == "обычная строка"


def test_secret_filter_without_secrets():
    record = logging.LogRecord("tgmon", logging.INFO, __file__, 1, "x", (), None)
    assert SecretMaskingFilter(()).filter(record) is True


def test_settings_repr_hides_token(tmp_path):
    settings = load(tmp_path)
    assert VALID_TOKEN not in repr(settings)
