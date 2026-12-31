"""The administrator's commands, the order of waiting messages, totals, reasons of refusals, systemd."""
import io
import logging
import os
import socket
import sqlite3
import subprocess
import sys

import pytest
from helpers import frame, head_of
from test_program import Program, ROOT

from sentinel_notify import __main__ as program_module
from sentinel_notify import store as store_module
from sentinel_notify.store import Store


@pytest.fixture
def program(tmp_path):
    p = Program(tmp_path)
    yield p
    if getattr(p, "process", None) and p.process.poll() is None:
        p.process.kill()


async def test_urgent_messages_go_first(env):
    source = env.source()
    phone = await env.pair(source)
    kinds = [False, False, True, False, True]
    built = [env.build(source, phone, urgent=u) for u in kinds]
    await env.send(source, *built)
    ids = [head_of(m)["id"] for m in built]
    expected = [ids[2], ids[4], ids[0], ids[1], ids[3]]
    listed = await env.call(phone, "GET", "/v1/messages")
    assert [head_of(m)["id"] for m in listed["messages"]] == expected
    async with env.ws(phone) as ws:
        assert (await frame(ws))["t"] == "state"
        assert [head_of(await frame(ws))["id"] for _ in ids] == expected
        late = [env.build(source, phone, urgent=False), env.build(source, phone, urgent=True)]
        await env.send(source, *late)
        assert [head_of(await frame(ws))["id"] for _ in late] == [head_of(m)["id"] for m in late[::-1]]


async def test_totals_hold_numbers_only(env, monkeypatch):
    monkeypatch.setattr(store_module, "MAX_WAITING", 3)
    source = env.source()
    phone = await env.pair(source)
    await env.send(source, *[env.build(source, phone, ttl=60, urgent=False) for _ in range(5)])
    env.offset = 61
    env.service.tick()
    assert env.store.counters() == {"accepted": 5, "dropped": 2, "expired": 3}


async def test_the_log_says_why_requests_were_refused(env, caplog):
    source = env.source()
    env.service.keys.limit = 1
    await env.call(None, "GET", "/v1/devices", status=401)
    await env.call(source, "GET", "/v1/devices")
    await env.call(source, "GET", "/v1/devices", status=429)
    with caplog.at_level(logging.WARNING, "sentinel_notify"):
        assert env.service.report_refused()
        assert not env.service.report_refused()
    sid = source.key.split("_")[1]
    assert "1 requests without a valid key were refused (wrong or missing key: 1)" in caplog.text
    assert f"over the limit of their key were refused: {sid}: 1" in caplog.text
    assert source.key not in caplog.text
    assert env.store.counters()["refused"] == 2


def test_migrations_bring_an_older_database_up(tmp_path, monkeypatch):
    path = str(tmp_path / "n.db")
    Store(path).close()
    monkeypatch.setattr(store_module, "SCHEMA_VERSION", 5)
    with pytest.raises(RuntimeError, match="version 3"):
        Store(path)
    monkeypatch.setattr(store_module, "MIGRATIONS", {3: ["CREATE TABLE a (x)"], 4: ["CREATE TABLE b (x)", "WRONG"]})
    with pytest.raises(sqlite3.OperationalError):
        Store(path)
    check = sqlite3.connect(path)
    assert check.execute("PRAGMA user_version").fetchone()[0] == 3       # all or nothing
    assert not check.execute("SELECT 1 FROM sqlite_master WHERE name = 'a'").fetchone()
    check.close()
    monkeypatch.setattr(store_module, "MIGRATIONS", {3: ["CREATE TABLE a (x)"], 4: ["CREATE TABLE b (x)"]})
    store = Store(path)
    assert store.one("PRAGMA user_version")[0] == 5
    store.close()


def test_revoke_and_remove_ask_first(program):
    program.run("source", "add", "Home")
    refused = program.run("source", "revoke", "Home")
    assert refused.returncode == 1 and "--yes" in refused.stderr
    assert "Home" in program.run("source", "list").stdout
    assert program.run("device", "list").stdout == "no phones\n"
    assert program.run("device", "remove", "0" * 16, "--yes").returncode == 1


@pytest.mark.parametrize("answer,gone", [("y", True), ("ano", True), ("", False), ("n", False)])
def test_the_question(monkeypatch, answer, gone):
    class Terminal(io.StringIO):
        def isatty(self):
            return True
    monkeypatch.setattr(sys, "stdin", Terminal(answer + "\n"))
    if gone:
        program_module.confirm(False, "revoke_ask", "Home", 2)
    else:
        with pytest.raises(SystemExit):
            program_module.confirm(False, "revoke_ask", "Home", 2)


async def test_rotate_keeps_the_phones(env, monkeypatch, capsys):
    source = env.source("Home")
    phone = await env.pair(source)
    old = source.key
    monkeypatch.setattr(program_module, "journal", lambda text: None)
    program_module.source(program_module.parser().parse_args(["source", "rotate", "Home"]), env.store)
    new = capsys.readouterr().out.strip()
    assert new != old and new.split("_")[1] == old.split("_")[1]
    await env.call(old, "GET", "/v1/devices", status=401)
    listed = await env.call(new, "GET", "/v1/devices")
    assert [d["id"] for d in listed["devices"]] == [phone.device]


async def test_the_administrator_lists_and_removes_a_phone(env, monkeypatch, capsys):
    source = env.source("Home")
    phone = await env.pair(source, name="Old phone")
    await env.send(source, env.build(source, phone))
    written = []
    monkeypatch.setattr(program_module, "journal", written.append)
    monkeypatch.setenv("LC_ALL", "C")

    def run(*args):
        program_module.device(program_module.parser().parse_args(["device", *args]), env.store)
        return capsys.readouterr().out
    assert f"Home\t{phone.device}\tOld phone\tactive\t" in run("list")
    run("remove", phone.device, "--yes")
    assert written == [f"device removed by the administrator: device {phone.device}"]
    assert env.waiting() == 0
    await env.call(phone, "GET", "/v1/device", status=401)


def test_status(program):
    program.run("source", "add", "Home")
    out = program.run("status").stdout
    assert "Sources: 1, phones: 0, waiting messages: 0" in out and "Never reported: Home" in out
    assert "0 messages accepted" in out
    assert "Zdroje: 1" in program.run("status", lang="cs_CZ.UTF-8").stdout


def test_backup_and_restore(program, tmp_path):
    program.run("source", "add", "Home")
    copy = str(tmp_path / "copy.db")
    made = program.run("backup", copy)
    assert made.returncode == 0, made.stderr
    assert os.stat(copy).st_mode & 0o777 == 0o600
    again = program.run("backup", copy)
    assert again.returncode == 1 and os.path.getsize(copy) > 0
    program.run("source", "add", "Later")
    assert program.run("restore", copy).returncode == 1             # not confirmed
    broken = tmp_path / "broken.db"
    broken.write_bytes(b"not a database" * 100)
    r = program.run("restore", str(broken), "--yes")
    assert r.returncode == 1 and "not a usable backup" in r.stderr
    assert "Later" in program.run("source", "list").stdout
    restored = program.run("restore", copy, "--yes")
    assert restored.returncode == 0, restored.stderr
    listed = program.run("source", "list").stdout
    assert "Home" in listed and "Later" not in listed
    for f in program.data.iterdir():
        assert f.stat().st_uid == program.uid


def test_restore_refuses_while_the_service_runs(program, tmp_path):
    program.start()
    copy = str(tmp_path / "copy.db")
    assert program.run("backup", copy).returncode == 0              # a backup may be made meanwhile
    r = program.run("restore", copy, "--yes")
    assert r.returncode == 1 and "stop it first" in r.stderr


def test_the_wrapper_keeps_the_directory_of_the_caller(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_NOTIFY_CALLER_DIR", str(tmp_path))
    assert program_module.caller_path("a.db") == str(tmp_path / "a.db")
    assert program_module.caller_path("/x/a.db") == "/x/a.db"
    with open(os.path.join(ROOT, "service", "sentinel-notify")) as f:
        assert 'SENTINEL_NOTIFY_CALLER_DIR="$PWD"' in f.read()


def test_systemd_is_told_when_ready_and_alive(program, tmp_path):
    address = str(tmp_path / "notify.sock")
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.bind(address)
        os.chmod(address, 0o777)
        s.settimeout(10)
        cmd, options = program.command("serve")
        options["env"].update(NOTIFY_SOCKET=address, WATCHDOG_USEC="200000")
        process = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **options)
        try:
            seen = [s.recv(64) for _ in range(4)]
        finally:
            process.kill()
            process.wait()
    assert b"READY=1" in seen and seen.count(b"WATCHDOG=1") >= 2


def test_nothing_is_sent_outside_of_systemd(monkeypatch):
    monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
    program_module.systemd_notify("READY=1")


def test_the_unit_waits_for_the_ready_message():
    with open(os.path.join(ROOT, "service", "sentinel-notify.service")) as f:
        unit = f.read()
    assert "Type=notify" in unit and "WatchdogSec=" in unit
