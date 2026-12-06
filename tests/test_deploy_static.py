"""Статические проверки требований ТЗ: deploy/, секреты, whitelist, зависимости.

Тесты не запускают сервисы: только чтение файлов, compile() и `bash -n`
(если bash доступен; иначе тест скипается).
"""

from __future__ import annotations

import re
import shutil
import subprocess
from importlib.metadata import PackageNotFoundError, metadata
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
APP_PY = [
    "bot.py",
    "config.py",
    "notify.py",
    "storage.py",
    "monitor/__init__.py",
    "monitor/audit.py",
    "monitor/blindspots.py",
    "monitor/resources.py",
    "monitor/runner.py",
    "monitor/sshd.py",
    "monitor/sudoio.py",
]
DEPLOY = ROOT / "deploy"
INSTALL = DEPLOY / "install.sh"
CHECK_SOURCE = DEPLOY / "check-source.sh"
SERVICE = DEPLOY / "server-bot.service"
SUDOERS = DEPLOY / "tgmon.sudoers"
REQ = ROOT / "requirements.txt"
REQ_DEV = ROOT / "requirements-dev.txt"
ENV_EXAMPLE = ROOT / ".env.example"

SUDOERS_RULE = (
    "tgmon ALL=(root) NOPASSWD: /usr/sbin/ausearch *, "
    "/usr/bin/sudoreplay -l, /usr/bin/sudoreplay -l *, /usr/bin/journalctl *"
)

TOKEN_RE = re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{30,}\b")


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


# --- синтаксис и компиляция --------------------------------------------------


def test_install_sh_syntax():
    if shutil.which("bash") is None:
        pytest.skip("bash недоступен в среде тестов")
    completed = subprocess.run(
        ["bash", "-n", str(INSTALL)], capture_output=True, text=True, timeout=30
    )
    assert completed.returncode == 0, completed.stderr


def test_check_source_sh_syntax():
    if shutil.which("bash") is None:
        pytest.skip("bash недоступен в среде тестов")
    completed = subprocess.run(
        ["bash", "-n", str(CHECK_SOURCE)], capture_output=True, text=True, timeout=30
    )
    assert completed.returncode == 0, completed.stderr


def test_check_source_repeats_bot_commands():
    text = read(CHECK_SOURCE)
    for fragment in (
        "sudo -n /usr/sbin/ausearch",
        "sudo -n /usr/bin/sudoreplay -l",
        "sudo -n /usr/bin/journalctl",
        "authorized_keys",
        "--all",
    ):
        assert fragment in text, fragment


def test_python_sources_compile():
    problems = []
    for relative in APP_PY:
        path = ROOT / relative
        try:
            compile(read(path), str(path), "exec")
        except SyntaxError as exc:  # pragma: no cover - сообщение для репорта
            problems.append(f"{relative}:{exc.lineno}: {exc.msg}")
    assert not problems, problems


# --- systemd-юнит ------------------------------------------------------------


@pytest.mark.parametrize(
    "directive",
    [
        "User=tgbot",
        "Group=tgbot",
        "EnvironmentFile=/etc/server-bot/env",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "StateDirectory=server-bot",
        "Restart=on-failure",
        "ReadOnlyPaths=/opt/server-bot",
        "ReadOnlyPaths=/etc/server-bot",
    ],
)
def test_service_hardening(directive):
    assert directive in read(SERVICE), f"в юните нет {directive!r}"


def test_service_execstart_uses_venv():
    text = read(SERVICE)
    assert "ExecStart=/opt/server-bot/.venv/bin/python /opt/server-bot/bot.py" in text


# --- sudoers -----------------------------------------------------------------


def test_sudoers_rule_matches_tz():
    lines = [line.strip() for line in read(SUDOERS).splitlines()]
    assert SUDOERS_RULE in lines, "правило sudoers не совпадает с §6 ТЗ"


def test_sudoers_documents_visudo_and_mode():
    text = read(SUDOERS)
    assert "visudo -cf" in text
    assert "0440" in text


# --- install.sh ---------------------------------------------------------------


def test_install_is_strict_and_idempotent():
    text = read(INSTALL)
    assert "set -euo pipefail" in text
    assert "systemctl enable server-bot.service" in text
    assert "rsync -a --delete" in text
    assert "useradd --system" in text


def test_install_env_file_owned_root_root_mode_0600():
    """ТЗ §6: токен только в /etc/server-bot/env, владелец root:root, режим 0600."""
    text = read(INSTALL)
    assert re.search(
        r"install\s+-m\s+0?600\b[^\n]*\$\{ENV_FILE\}", text
    ), "env-файл с токеном должен создаваться через install -m 0600"
    assert re.search(
        r"chmod\s+0?600\s+\"?\$\{ENV_FILE\}\"?", text
    ), "env-файл с токеном должен выставляться в 0600"
    assert re.search(
        r"chown\s+root:root\s+\"?\$\{ENV_FILE\}\"?", text
    ), "env-файл с токеном должен принадлежать root:root"
    assert not re.search(
        r"chown\s+-R\s+root:root\s+\"?\$\{ENV_DIR\}", text
    ), "рекурсивный chown root:root по ENV_DIR лишит tgbot доступа к своим файлам"


def test_install_private_key_owned_by_service_user():
    """Сервис работает как tgbot и читает ключ: владелец tgbot:tgbot, режим 0600/0640."""
    text = read(INSTALL)
    assert "id_ed25519" in text

    assert re.search(
        r"chown\s+\"?\$\{APP_USER\}:\$\{APP_USER\}\"?\s+\"?\$\{ENV_DIR\}/id_ed25519\"?",
        text,
    ), "ключ должен принадлежать tgbot:tgbot (сервис User=tgbot)"
    assert re.search(
        r"chmod\s+0?6(?:00|40)\s+\"?\$\{ENV_DIR\}/id_ed25519\"?", text
    ), "ключ должен иметь режим 0600 (или 0640 group-read), найдено иное"
    assert not re.search(
        r"chown\s+-R\s+root:root\s+\"?\$\{ENV_DIR\}", text
    ), "рекурсивный chown root:root по ENV_DIR сломает доступ tgbot к ключу"


def test_install_mentions_known_hosts_verification():
    text = read(INSTALL)
    assert "ssh-keyscan" in text
    assert "known_hosts" in text


# --- секреты и запрещённые вызовы --------------------------------------------


@pytest.mark.parametrize(
    "relative",
    APP_PY + ["deploy/install.sh", "deploy/check-source.sh", ".env.example"],
)
def test_no_telegram_token_in_repo(relative):
    text = read(ROOT / relative)
    assert TOKEN_RE.search(text) is None, f"похожий на токен секрет в {relative}"


@pytest.mark.parametrize("relative", APP_PY)
def test_no_private_keys_in_repo(relative):
    text = read(ROOT / relative)
    assert "BEGIN OPENSSH PRIVATE KEY" not in text
    assert "BEGIN RSA PRIVATE KEY" not in text


@pytest.mark.parametrize("relative", APP_PY)
def test_no_shell_or_subprocess(relative):
    text = read(ROOT / relative)
    for forbidden in ("subprocess", "os.system", "shell=True", "create_subprocess"):
        assert forbidden not in text, f"{forbidden!r} в {relative}"


# --- зависимости --------------------------------------------------------------


def test_requirements_pinned_to_major_four():
    text = read(REQ)
    assert re.search(r"aiogram\s*>=\s*3\.\d+\s*,\s*<4", text)
    assert "asyncssh" in text
    assert "python-dotenv" in text
    assert "<4" in text, "без верхней границы aiogram может приехать 4.x"


def test_dev_requirements_include_pytest():
    assert "pytest" in read(REQ_DEV)


def test_requirements_resolvable_on_python310():
    """Ubuntu 22.04 = Python 3.10: диапазон должен допускать установку 3.x для 3.10."""
    match = re.search(r"aiogram\s*>=\s*(\d+)\.(\d+)", read(REQ))
    assert match is not None
    lower = (int(match.group(1)), int(match.group(2)))
    assert lower <= (3, 26), (
        f"нижняя граница aiogram {lower} не оставляет выбора для Python 3.10"
    )
    try:
        requires = metadata("aiogram").get("Requires-Python")
    except PackageNotFoundError:  # pragma: no cover
        pytest.skip("aiogram не установлен в окружении тестов")
    assert requires, "метаданные aiogram без Requires-Python"


def test_env_example_covers_tz_section():
    text = read(ENV_EXAMPLE)
    for name in (
        "TELEGRAM_BOT_TOKEN",
        "TELEGRAM_ALLOWED_IDS",
        "MON_HOST",
        "MON_SSH_PORT",
        "MON_SSH_USER",
        "MON_SSH_KEY",
        "POLL_INTERVAL",
        "DISK_WARN",
        "DISK_CRIT",
        "MEM_CRIT",
        "DAILY_REPORT_AT",
        "TZ",
        "DB_PATH",
    ):
        assert re.search(rf"^{name}=", text, re.MULTILINE), name
