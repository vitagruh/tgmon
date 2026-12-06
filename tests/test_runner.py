"""Тесты SSH-раннера: whitelist argv, валидация параметров, known_hosts, retry."""

from __future__ import annotations

import asyncio
import re
import shlex
from types import SimpleNamespace

import pytest

import monitor.runner as runner_module
from monitor.runner import (
    CommandTimeout,
    InvalidCommand,
    SSHRunner,
    SSHUnavailable,
    ausearch_ts_arguments,
    normalize_ausearch_ts,
)


def run(coro):
    return asyncio.run(coro)


class FakeProcess:
    """Подмена asyncssh.SSHClientProcess."""

    def __init__(self, rc: int | None = 0, out="", err="", hang=False):
        self.exit_status = rc
        self._out = out
        self._err = err
        self.hang = hang
        self.killed = False

    async def communicate(self, input=None):
        if self.hang and not self.killed:
            await asyncio.sleep(3600)
        return self._out, self._err

    def kill(self) -> None:
        self.killed = True

    async def wait(self):
        return SimpleNamespace(exit_status=-9, stdout="", stderr="")


class FakeConn:
    def __init__(self, proc=None, exc=None):
        self.proc = proc
        self.exc = exc
        self.closed = False
        self.argvs: list[str] = []
        self.timeouts: list[float | None] = []

    def is_closed(self) -> bool:
        return self.closed

    def close(self) -> None:
        self.closed = True

    def abort(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None

    async def create_process(self, command, stdin=None):
        self.argvs.append(command)
        if self.exc is not None:
            raise self.exc
        return self.proc


def proc(rc=0, out="", err=""):
    return FakeProcess(rc, out, err)


def patch_connect(monkeypatch, *connections):
    calls = []

    async def fake_connect(**kwargs):
        calls.append(kwargs)
        item = connections[len(calls) - 1]
        if isinstance(item, BaseException):
            raise item
        return item

    monkeypatch.setattr(runner_module.asyncssh, "connect", fake_connect)
    return calls


# --- whitelist ---------------------------------------------------------------


def test_fixed_commands(settings):
    runner = SSHRunner(settings)
    assert runner.build_argv("df") == ["df", "-P"]
    assert runner.build_argv("free") == ["free", "-m"]
    assert runner.build_argv("who") == ["who", "-u"]
    assert runner.build_argv("boot_id") == ["cat", "/proc/sys/kernel/random/boot_id"]
    failed = runner.build_argv("failed_units")
    assert failed[0] == "systemctl" and "--failed" in failed and "--no-legend" in failed


def test_privileged_commands_use_sudo(settings):
    runner = SSHRunner(settings)
    for name, params in [
        ("journal_unit", {"unit": "ssh", "since": "@100"}),
        ("ausearch_key", {"ts": "today", "key": "admin_keys"}),
        ("ausearch_config", {"ts": "recent"}),
        ("sudoreplay_list", {}),
    ]:
        argv = runner.build_argv(name, **params)
        assert argv[:2] == ["/usr/bin/sudo", "-n"], name
    # read-only без root не должны получать sudo
    for name in ("df", "free", "who", "boot_id", "hostname", "authlog"):
        assert runner.build_argv(name)[0] != "/usr/bin/sudo", name


def test_journal_argv_contains_validated_params(settings):
    runner = SSHRunner(settings)
    argv = runner.build_argv("journal_unit", unit="sshd", since="@1796540000")
    assert isinstance(argv, list)
    journal = argv[argv.index("/usr/bin/journalctl") :]
    assert journal[journal.index("-u") + 1] == "sshd"
    assert journal[journal.index("--since") + 1] == "@1796540000"
    assert journal[journal.index("-n") + 1] == "2000"


def test_unknown_command_rejected(settings):
    runner = SSHRunner(settings)
    with pytest.raises(InvalidCommand):
        runner.build_argv("cat", path="/etc/shadow")


def test_fixed_command_rejects_parameters(settings):
    runner = SSHRunner(settings)
    with pytest.raises(InvalidCommand):
        runner.build_argv("df", unit="ssh")


@pytest.mark.parametrize(
    "unit", ["ssh; rm -rf /", "sshd\n", "boot", "", "ssh ssh"]
)
def test_unit_injection_rejected(settings, unit):
    runner = SSHRunner(settings)
    with pytest.raises(InvalidCommand):
        runner.build_argv("journal_unit", unit=unit, since="@1")


@pytest.mark.parametrize(
    "since", ["now", "@1234567890123", "@abc", "100", "@1;ls", "@1 2"]
)
def test_since_injection_rejected(settings, since):
    runner = SSHRunner(settings)
    with pytest.raises(InvalidCommand):
        runner.build_argv("journal_unit", unit="ssh", since=since)


def test_key_outside_allowlist_rejected(settings):
    runner = SSHRunner(settings)
    with pytest.raises(InvalidCommand):
        runner.build_argv("ausearch_key", ts="today", key="rm")
    with pytest.raises(InvalidCommand):
        runner.build_argv("ausearch_key", ts="today", key="admin_keys; ls")


@pytest.mark.parametrize("value", [0, 101, -1, 1000])
def test_last_n_bounds(settings, value):
    runner = SSHRunner(settings)
    with pytest.raises(InvalidCommand):
        runner.build_argv("last", n=value)


def test_last_n_rejects_non_integer_types(settings):
    """n должен быть строго int 1..100; строки/float/bool — InvalidCommand."""
    runner = SSHRunner(settings)
    problems = []
    for value in ("abc", 1.5, True):
        try:
            runner.build_argv("last", n=value)
        except InvalidCommand:
            continue
        except Exception as exc:  # noqa: BLE001
            problems.append((value, f"неверное исключение {type(exc).__name__}"))
        else:
            problems.append((value, "принято"))
    assert not problems, f"невалидные n не отвергнуты: {problems}"


def test_last_valid(settings):
    runner = SSHRunner(settings)
    assert runner.build_argv("last", n=5) == ["last", "-n", "5"]
    assert runner.build_argv("last") == ["last", "-n", "10"]


def test_ausearch_ts_relative_ok(settings):
    runner = SSHRunner(settings)
    argv = runner.build_argv("ausearch_key", ts="today", key="admin_keys")
    assert argv[argv.index("-ts") + 1] == "today"


def test_ausearch_ts_is_two_argv(settings):
    """Контракт ausearch -ts: MM/DD/YY (2-значный год) и время — два argv.

    audit-userspace 4.1.2 разбирает дату через strptime("%x"), в C-locale это
    MM/DD/YY; 4-значный год отвергается ("Error parsing start date").
    """
    runner = SSHRunner(settings)
    argv = runner.build_argv("ausearch_key", ts="12/06/2026 09:55:23", key="admin_keys")
    assert "-ts" in argv
    index = argv.index("-ts")
    assert all(" " not in arg for arg in argv), f"пробел внутри argv: {argv}"
    date_arg, time_arg = argv[index + 1], argv[index + 2]
    assert re.fullmatch(r"\d{2}/\d{2}/\d{2}", date_arg), date_arg
    assert re.fullmatch(r"\d{2}:\d{2}:\d{2}", time_arg), time_arg
    assert argv[index + 3] == "-k", f"после -ts ожидались ровно 2 argv: {argv}"


def test_ausearch_ts_arguments_date_two_argv():
    """Функция контракта: MM/DD/YYYY HH:MM:SS -> ["MM/DD/YY", "HH:MM:SS"]."""
    assert ausearch_ts_arguments("12/06/2026 09:55:23") == ["12/06/26", "09:55:23"]


@pytest.mark.parametrize(
    "keyword", ["today", "yesterday", "this-week", "boot", "now", "recent"]
)
def test_ausearch_ts_arguments_keywords(keyword):
    """Ключевые слова ausearch передаются одним argv без преобразования."""
    assert ausearch_ts_arguments(keyword) == [keyword]


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("TODAY", "today"),
        ("Yesterday", "yesterday"),
        ("THIS-WEEK", "this-week"),
        ("Boot", "boot"),
        ("NOW", "now"),
        ("Recent", "recent"),
    ],
)
def test_ausearch_ts_arguments_keywords_case_insensitive(raw, expected):
    assert ausearch_ts_arguments(raw) == [expected]


@pytest.mark.parametrize(
    "garbage",
    ["", "abc", "06.12.2026 09:55", "today extra"],
)
def test_ausearch_ts_arguments_rejects_garbage(garbage):
    with pytest.raises(InvalidCommand):
        ausearch_ts_arguments(garbage)


def test_normalize_ausearch_ts_rejects_garbage():
    with pytest.raises(InvalidCommand):
        normalize_ausearch_ts("06.12.2026 09:55")


def test_ausearch_config_argv(settings):
    runner = SSHRunner(settings)
    argv = runner.build_argv("ausearch_config", ts="recent")
    assert argv[argv.index("-m") + 1] == "CONFIG_CHANGE"
    assert argv[argv.index("-ts") + 1] == "recent"
    assert argv[-1] == "-i"


# --- выполнение --------------------------------------------------------------


def test_run_returns_result(settings, monkeypatch):
    runner = SSHRunner(settings)
    conn = FakeConn(proc(0, "web1\n", ""))
    patch_connect(monkeypatch, conn)
    result = run(runner.run("hostname"))
    assert result.rc == 0 and result.stdout == "web1\n"
    assert conn.argvs == ["hostname"]


def test_run_passes_single_shell_quoted_string(settings, monkeypatch):
    """asyncssh принимает только строку: exec-запрос sshd выполняет через shell."""
    runner = SSHRunner(settings)
    conn = FakeConn(proc(0, "", ""))
    patch_connect(monkeypatch, conn)
    run(runner.run("journal_unit", unit="ssh", since="@1"))
    command = conn.argvs[0]
    expected = runner.build_argv("journal_unit", unit="ssh", since="@1")
    assert isinstance(command, str)
    assert command == shlex.join(expected)
    # Обратное разбиение даёт исходный argv: экранирование не искажает аргументы.
    assert shlex.split(command) == expected


def test_run_rc_none_becomes_minus_one(settings, monkeypatch):
    runner = SSHRunner(settings)
    patch_connect(monkeypatch, FakeConn(FakeProcess(rc=None)))

    result = run(runner.run("hostname"))
    assert result.rc == -1


def test_run_command_timeout_kills_remote_process(settings, monkeypatch):
    """Таймаут обязан убить процесс: иначе канал висит и sshd упирается в MaxSessions."""
    runner = SSHRunner(settings)
    hang = FakeProcess(hang=True)
    patch_connect(monkeypatch, FakeConn(hang))
    with pytest.raises(CommandTimeout):
        run(runner.run("hostname", timeout=0.05))
    assert hang.killed is True


def test_connect_failure_raises_ssh_unavailable(settings, monkeypatch):
    runner = SSHRunner(settings)
    patch_connect(monkeypatch, OSError("network unreachable"))
    with pytest.raises(SSHUnavailable):
        run(runner.connect())


def test_run_retries_after_connection_drop(settings, monkeypatch):
    runner = SSHRunner(settings)
    first = FakeConn(exc=ConnectionResetError("reset"))
    second = FakeConn(proc(0, "ok", ""))
    calls = patch_connect(monkeypatch, first, second)

    result = run(runner.run("hostname"))
    assert result.stdout == "ok"
    assert len(calls) == 2
    assert first.closed is True


def test_connection_is_reused(settings, monkeypatch):
    runner = SSHRunner(settings)
    conn = FakeConn(proc(0, "x", ""))
    calls = patch_connect(monkeypatch, conn)
    run(runner.connect())
    run(runner.connect())
    assert len(calls) == 1
    assert runner.is_connected is True


# --- known_hosts -------------------------------------------------------------


def test_connect_kwargs(settings, monkeypatch):
    runner = SSHRunner(settings)
    calls = patch_connect(monkeypatch, FakeConn(proc()))
    run(runner.connect())
    kwargs = calls[0]
    assert kwargs["host"] == "10.0.0.10" and kwargs["port"] == 22
    assert kwargs["username"] == "tgmon"
    assert kwargs["client_keys"] == ["/etc/server-bot/id_ed25519"]
    assert kwargs["preferred_auth"] == "publickey"
    assert kwargs["known_hosts"] == "/etc/server-bot/known_hosts"


def test_empty_known_hosts_uses_default_not_disabled(make_settings, monkeypatch):
    settings = make_settings(mon_ssh_known_hosts=None)
    runner = SSHRunner(settings)
    calls = patch_connect(monkeypatch, FakeConn(proc()))
    run(runner.connect())
    passed = calls[0]["known_hosts"]
    assert passed is not None, "known_hosts=None отключает проверку ключа хоста"

    from asyncssh.connection import SSHClientConnectionOptions

    assert SSHClientConnectionOptions(host="h", known_hosts=()).known_hosts == []
    assert SSHClientConnectionOptions(host="h", known_hosts=None).known_hosts is None
