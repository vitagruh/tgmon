"""Загрузка и строгая валидация конфигурации бота-наблюдателя.

Все значения читаются из окружения (файл `.env` или переменные процесса).
Пороги, интервалы и лимиты не хардкодятся в остальных модулях — только здесь.
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from datetime import time
from typing import Mapping
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from dotenv import load_dotenv

_LOG = logging.getLogger(__name__)

_AUDIT_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_UNIT_RE = re.compile(r"^[A-Za-z0-9@._:-]{1,64}$")
_USER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_TIME_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")

_VALID_SSH_UNITS = ("auto", "ssh", "sshd")
_SECRET_ENV_NAMES = ("TELEGRAM_BOT_TOKEN", "MON_SSH_KEY")


class ConfigError(ValueError):
    """Конфигурация отсутствует или некорректна."""


@dataclass(frozen=True)
class Settings:
    """Полная конфигурация приложения (неизменяемая)."""

    telegram_bot_token: str = field(repr=False)
    telegram_allowed_ids: frozenset[int]
    mon_host: str
    mon_ssh_port: int
    mon_ssh_user: str
    mon_ssh_key: str
    mon_ssh_known_hosts: str | None
    mon_ssh_unit: str
    ssh_ignore_users: frozenset[str]
    poll_interval: int
    disk_warn: int
    disk_crit: int
    mem_crit: int
    daily_report_at: time
    tz: ZoneInfo
    db_path: str
    resource_interval: int
    fail_window_min: int
    fail_threshold: int
    ssh_fail_cycles: int
    log_silence_min: int
    load_multiplier: float
    load_sustain_min: int
    retention_days: int
    command_timeout: float
    connect_timeout: float
    audit_timeout: float
    audit_keys: tuple[str, ...]

    # --- производные значения -------------------------------------------------

    @property
    def fail_window_seconds(self) -> int:
        return self.fail_window_min * 60

    @property
    def allowed_ids(self) -> frozenset[int]:
        """Псевдоним для читаемости в bot.py."""
        return self.telegram_allowed_ids

    def is_allowed(self, user_id: int | None) -> bool:
        return user_id is not None and user_id in self.telegram_allowed_ids

    @property
    def journal_since_limit_seconds(self) -> int:
        """Максимальная глубина окна journalctl (24 часа)."""
        return 24 * 3600


def _get(env: Mapping[str, str], name: str, default: str | None = None) -> str:
    value = env.get(name)
    if value is None or not value.strip():
        if default is None:
            raise ConfigError(f"не задана обязательная переменная {name}")
        return default
    return value.strip()


def _get_int(
    env: Mapping[str, str],
    name: str,
    default: int | None = None,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    raw = _get(env, name, None if default is None else str(default))
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{name}: ожидалось целое число, получено {raw!r}") from exc
    if minimum is not None and value < minimum:
        raise ConfigError(f"{name}: значение {value} меньше минимума {minimum}")
    if maximum is not None and value > maximum:
        raise ConfigError(f"{name}: значение {value} больше максимума {maximum}")
    return value


def _get_float(
    env: Mapping[str, str],
    name: str,
    default: float,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float:
    raw = _get(env, name, str(default))
    try:
        value = float(raw)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{name}: ожидалось число, получено {raw!r}") from exc
    if minimum is not None and value < minimum:
        raise ConfigError(f"{name}: значение {value} меньше минимума {minimum}")
    if maximum is not None and value > maximum:
        raise ConfigError(f"{name}: значение {value} больше максимума {maximum}")
    return value


def _get_ids(env: Mapping[str, str], name: str) -> frozenset[int]:
    raw = _get(env, name)
    ids: set[int] = set()
    for chunk in raw.replace(";", ",").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            value = int(chunk)
        except ValueError as exc:
            raise ConfigError(f"{name}: {chunk!r} не является Telegram user id") from exc
        if value <= 0:
            raise ConfigError(f"{name}: id должен быть положительным, получено {value}")
        ids.add(value)
    if not ids:
        raise ConfigError(f"{name}: allowlist пуст")
    return frozenset(ids)


def _get_time(env: Mapping[str, str], name: str, default: str) -> time:
    raw = _get(env, name, default)
    match = _TIME_RE.match(raw)
    if not match:
        raise ConfigError(f"{name}: ожидался формат HH:MM, получено {raw!r}")
    return time(hour=int(match.group(1)), minute=int(match.group(2)))


def _get_tz(env: Mapping[str, str], name: str) -> ZoneInfo:
    raw = _get(env, name, "UTC")
    try:
        return ZoneInfo(raw)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ConfigError(f"{name}: неизвестная таймзона {raw!r}") from exc


def _get_unit(env: Mapping[str, str], name: str) -> str:
    raw = _get(env, name, "auto").lower()
    if raw not in _VALID_SSH_UNITS:
        raise ConfigError(f"{name}: допустимо {', '.join(_VALID_SSH_UNITS)}, получено {raw!r}")
    return raw


def _get_users(
    env: Mapping[str, str], name: str, default: str
) -> frozenset[str]:
    """Список пользователей через запятую (успешные входы игнорируются)."""
    raw = _get(env, name, default)
    users: set[str] = set()
    for chunk in raw.replace(";", ",").split(","):
        user = chunk.strip()
        if not user:
            continue
        if not _USER_RE.match(user):
            raise ConfigError(f"{name}: недопустимое имя пользователя {user!r}")
        users.add(user)
    if not users:
        raise ConfigError(f"{name}: список пуст")
    return frozenset(users)


def _get_audit_keys(env: Mapping[str, str], name: str) -> tuple[str, ...]:
    raw = _get(env, name, "admin_keys,sudoers,sshd_config")
    keys: list[str] = []
    for chunk in raw.split(","):
        key = chunk.strip()
        if not key:
            continue
        if not _AUDIT_KEY_RE.match(key):
            raise ConfigError(f"{name}: недопустимый ключ auditd {key!r}")
        if key not in keys:
            keys.append(key)
    if not keys:
        raise ConfigError(f"{name}: список ключей пуст")
    return tuple(keys)


def _validate_token(token: str) -> str:
    if ":" not in token or len(token) < 20:
        raise ConfigError("TELEGRAM_BOT_TOKEN: не похоже на токен бота (формат <id>:<secret>)")
    return token


def load_settings(env_path: str | os.PathLike[str] | None = None) -> Settings:
    """Прочитать `.env` (если указан) и окружение, вернуть провалидированный Settings.

    Ошибки собираются в один ConfigError, чтобы исправить конфиг за один проход.
    """
    if env_path is not None:
        path = os.fspath(env_path)
        if not os.path.isfile(path):
            raise ConfigError(f"файл конфигурации не найден: {path}")
        load_dotenv(path, override=True)
    else:
        load_dotenv(override=False)

    env: Mapping[str, str] = os.environ
    errors: list[str] = []

    try:
        token = _validate_token(_get(env, "TELEGRAM_BOT_TOKEN"))
    except ConfigError as exc:
        errors.append(str(exc))
        token = ""

    def collect(fn, *args, **kwargs):
        try:
            return fn(env, *args, **kwargs)
        except ConfigError as exc:
            errors.append(str(exc))
            return None

    allowed = collect(_get_ids, "TELEGRAM_ALLOWED_IDS")
    mon_host = collect(_get, "MON_HOST")
    ssh_port = collect(_get_int, "MON_SSH_PORT", 22, minimum=1, maximum=65535)
    ssh_user = collect(_get, "MON_SSH_USER", "tgmon")
    ssh_key = collect(_get, "MON_SSH_KEY")
    known_hosts = env.get("MON_SSH_KNOWN_HOSTS", "").strip() or None
    ssh_unit = collect(_get_unit, "MON_SSH_UNIT")
    ignore_users = collect(_get_users, "SSH_IGNORE_USERS", ssh_user or "tgmon")
    poll_interval = collect(_get_int, "POLL_INTERVAL", 20, minimum=15, maximum=3600)
    disk_warn = collect(_get_int, "DISK_WARN", 80, minimum=1, maximum=100)
    disk_crit = collect(_get_int, "DISK_CRIT", 90, minimum=1, maximum=100)
    mem_crit = collect(_get_int, "MEM_CRIT", 90, minimum=1, maximum=100)
    daily_at = collect(_get_time, "DAILY_REPORT_AT", "09:00")
    tz = collect(_get_tz, "TZ")
    db_path = collect(_get, "DB_PATH")
    resource_interval = collect(_get_int, "RESOURCE_INTERVAL", 300, minimum=30, maximum=86400)
    fail_window_min = collect(_get_int, "FAIL_WINDOW_MIN", 10, minimum=1, maximum=1440)
    fail_threshold = collect(_get_int, "FAIL_THRESHOLD", 5, minimum=1, maximum=1000)
    ssh_fail_cycles = collect(_get_int, "SSH_FAIL_CYCLES", 3, minimum=1, maximum=100)
    log_silence_min = collect(_get_int, "LOG_SILENCE_MIN", 15, minimum=1, maximum=1440)
    load_multiplier = collect(_get_float, "LOAD_MULTIPLIER", 2.0, minimum=1.0, maximum=100.0)
    load_sustain_min = collect(_get_int, "LOAD_SUSTAIN_MIN", 10, minimum=1, maximum=1440)
    retention_days = collect(_get_int, "RETENTION_DAYS", 90, minimum=1, maximum=3650)
    command_timeout = collect(_get_float, "COMMAND_TIMEOUT", 4.0, minimum=1.0, maximum=120.0)
    connect_timeout = collect(_get_float, "CONNECT_TIMEOUT", 5.0, minimum=1.0, maximum=120.0)
    audit_timeout = collect(_get_float, "AUDIT_TIMEOUT", 30.0, minimum=1.0, maximum=300.0)
    audit_keys = collect(_get_audit_keys, "AUDIT_KEYS")

    if disk_warn is not None and disk_crit is not None and disk_warn >= disk_crit:
        errors.append(f"DISK_WARN ({disk_warn}) должен быть меньше DISK_CRIT ({disk_crit})")

    if errors:
        raise ConfigError("; ".join(errors))

    assert allowed is not None and mon_host is not None and ssh_port is not None
    assert ssh_user is not None and ssh_key is not None and ssh_unit is not None
    assert ignore_users is not None
    assert poll_interval is not None and disk_warn is not None and disk_crit is not None
    assert mem_crit is not None and daily_at is not None and tz is not None
    assert db_path is not None and resource_interval is not None
    assert fail_window_min is not None and fail_threshold is not None
    assert ssh_fail_cycles is not None and log_silence_min is not None
    assert load_multiplier is not None and load_sustain_min is not None
    assert retention_days is not None and command_timeout is not None
    assert connect_timeout is not None and audit_timeout is not None
    assert audit_keys is not None

    if not _UNIT_RE.match(ssh_unit):
        raise ConfigError(f"MON_SSH_UNIT: недопустимое имя юнита {ssh_unit!r}")

    return Settings(
        telegram_bot_token=token,
        telegram_allowed_ids=allowed,
        mon_host=mon_host,
        mon_ssh_port=ssh_port,
        mon_ssh_user=ssh_user,
        mon_ssh_key=ssh_key,
        mon_ssh_known_hosts=known_hosts,
        mon_ssh_unit=ssh_unit,
        ssh_ignore_users=ignore_users,
        poll_interval=poll_interval,
        disk_warn=disk_warn,
        disk_crit=disk_crit,
        mem_crit=mem_crit,
        daily_report_at=daily_at,
        tz=tz,
        db_path=db_path,
        resource_interval=resource_interval,
        fail_window_min=fail_window_min,
        fail_threshold=fail_threshold,
        ssh_fail_cycles=ssh_fail_cycles,
        log_silence_min=log_silence_min,
        load_multiplier=load_multiplier,
        load_sustain_min=load_sustain_min,
        retention_days=retention_days,
        command_timeout=command_timeout,
        connect_timeout=connect_timeout,
        audit_timeout=audit_timeout,
        audit_keys=audit_keys,
    )


class SecretMaskingFilter(logging.Filter):
    """Вырезает секреты (токен, путь к ключу) из любых лог-записей."""

    def __init__(self, secrets: tuple[str, ...]) -> None:
        super().__init__()
        self._secrets = tuple(s for s in secrets if s)

    def filter(self, record: logging.LogRecord) -> bool:
        if not self._secrets:
            return True
        message = record.getMessage()
        masked = message
        for secret in self._secrets:
            if secret and secret in masked:
                masked = masked.replace(secret, "***")
        if masked != message:
            record.msg = masked
            record.args = ()
        return True


def setup_logging(settings: Settings, level: int = logging.INFO) -> None:
    """Базовая настройка логирования с маскированием токена."""
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    )
    handler = logging.getLogger().handlers[0] if logging.getLogger().handlers else None
    filt = SecretMaskingFilter((settings.telegram_bot_token,))
    if handler is not None:
        handler.addFilter(filt)
    else:  # pragma: no cover - basicConfig всегда создаёт handler
        logging.getLogger().addFilter(filt)
