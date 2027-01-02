"""The administrator's tools: limits of sources, keys, lists, status, backups, and what the unit and CI must keep."""
import asyncio
import json
import logging
import os
import sqlite3
import subprocess
import sys
import time

import aiohttp
import pytest
from helpers import Env, close_code, frame, until
from test_program import ROOT, Program

from sentinel_notify import __main__ as program_module
from sentinel_notify.config import Config, ConfigError, load
from sentinel_notify.store import Conflict, Full, Store


def read(*path):
    with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
        return f.read()


def option(env, source, **values):
    env.store.set_options(source.key.split("_")[1], **values)


@pytest.fixture
def program(tmp_path):
    p = Program(tmp_path)
    yield p
    if getattr(p, "process", None) and p.process.poll() is None:
        p.process.kill()


# ── the unit, the proxy example, CI ─────────────────────────────
def test_unit_keeps_its_name_and_does_not_loop():
    unit = read("service", "sentinel-notify.service")
    for line in ("SyslogIdentifier=sentinel-notify", "RestartPreventExitStatus=78", "StartLimitIntervalSec=300",
                 "StartLimitBurst=5"):
        assert line in unit.split("\n")
    assert unit.index("StartLimitBurst") < unit.index("[Service]")


def test_audit_lines_of_the_command_use_the_name_of_the_unit(monkeypatch):
    names = []
    monkeypatch.setattr(program_module.syslog, "openlog", names.append)
    monkeypatch.setattr(program_module.syslog, "syslog", lambda *a: None)
    program_module.journal("x")
    assert names == ["sentinel-notify"]


def test_ci_runs_every_branch_the_locks_and_ruff():
    ci = read(".gitea", "workflows", "check.yml")
    assert "branches:" not in ci and "schedule:" in ci and "ruff check" in ci and "pip-audit" in ci
    for version in ("311", "312", "313", "314"):
        assert version in ci


def test_nginx_example_can_keep_source_requests_to_sentinel():
    nginx = read("service", "nginx.example.conf")
    assert nginx.count("{") == nginx.count("}")
    assert "geo $notify_sentinel" in nginx and "if ($notify_foreign_source)" in nginx


# ── configuration ───────────────────────────────────────────────
def test_new_settings_and_their_bounds(tmp_path):
    path = tmp_path / "n.conf"
    path.write_text("[notify]\npairing_ttl = 60\nmax_sources = 2\nauto_backups = 0\n")
    cfg = load(str(path))
    assert (cfg.pairing_ttl, cfg.max_sources, cfg.auto_backups, cfg.source_queue_mb) == (60, 2, 0, 200)
    for wrong in ("pairing_ttl = 601", "pairing_ttl = 10", "max_connections = 0", "metrics_port = 70000"):
        path.write_text("[notify]\n" + wrong)
        with pytest.raises(ConfigError, match=wrong.split()[0]):
            load(str(path))


def test_wrong_configuration_ends_with_78(program, tmp_path):
    (tmp_path / "notify.conf").write_text("[notify]\nprot = 1\n")
    assert program.run("serve").returncode == 78
    r = program.run("check-config", "--json")
    assert r.returncode == 78 and json.loads(r.stdout)["ok"] is False


def test_unreadable_configuration_asks_for_sudo(monkeypatch, capsys):
    def denied(path):
        error = ConfigError("/etc/x.conf: Permission denied")
        error.denied = True
        raise error
    monkeypatch.setattr(program_module, "load", denied)
    monkeypatch.setattr(sys, "argv", ["x", "check-config"])
    monkeypatch.setenv("LC_ALL", "C")
    with pytest.raises(SystemExit):
        program_module.main()
    assert "sudo" in capsys.readouterr().err


def test_check_config_lists_proxies_and_sees_a_closed_unit(tmp_path, monkeypatch):
    monkeypatch.setattr(program_module, "UNIT_DIRS", (str(tmp_path),))
    cfg = Config(listen="192.0.2.20")
    assert not program_module.unit_closed(cfg)                      # no unit, nothing to say
    (tmp_path / "sentinel-notify.service").write_text(read("service", "sentinel-notify.service"))
    assert program_module.unit_closed(cfg) and not program_module.unit_closed(Config())
    (tmp_path / "sentinel-notify.service.d").mkdir()
    (tmp_path / "sentinel-notify.service.d" / "override.conf").write_text("[Service]\nIPAddressAllow=192.0.2.10\n")
    assert not program_module.unit_closed(cfg)


def test_check_config_json(program):
    out = json.loads(program.run("check-config", "--json").stdout)
    assert out["ok"] and out["trusted_proxies"] == ["127.0.0.1/32", "::1/128"] and out["warnings"] == []
    assert "Trusted proxies: 127.0.0.1/32" in program.run("check-config").stdout


# ── sources: limits, keys, pause ────────────────────────────────
def test_most_sources(tmp_path):
    store = Store(str(tmp_path / "n.db"))
    store.add_source("a", 1, most=1)
    with pytest.raises(Full):
        store.add_source("b", 1, most=1)
    with pytest.raises(Conflict):
        store.add_source("a", 1)


async def test_key_with_a_validity(env, caplog):
    key = env.store.add_source("x", int(env.now()), days=2)
    await env.call(key, "GET", "/v1/devices")
    env.offset = 3 * 86400
    assert await env.call(key, "GET", "/v1/devices", status=401) == "unauthorized"
    await env.call(key, "GET", "/v1/devices", status=401)
    assert caplog.text.count("its key has expired") == 1      # not one line for every request
    ident, fresh = env.store.rotate_key("x", int(env.now()))
    await env.call(fresh, "GET", "/v1/devices")
    env.store.set_expiry(ident, 0, int(env.now()))
    env.offset = 30 * 86400
    await env.call(fresh, "GET", "/v1/devices")


async def test_paused_source_sends_nothing_but_lives(env):
    source = env.source()
    phone = await env.pair(source)
    option(env, source, paused=1)
    message = env.build(source, phone)
    assert await env.call(source, "POST", "/v1/messages", {"messages": [message]}, status=429) == "slow_down"
    assert env.retry_after == "300"
    await env.call(source, "POST", "/v1/pairings", {}, status=429)
    await env.call(source, "POST", "/v1/alive", {"next": 60})
    option(env, source, paused=0)
    assert (await env.send(source, message))[0]["ok"]


async def test_second_key_does_only_its_scope(env):
    source = env.source()
    ident = source.key.split("_")[1]
    monitor = env.store.add_key(ident, ["stats"])
    await env.call(monitor, "GET", "/v1/stats")
    for method, path in (("GET", "/v1/devices"), ("POST", "/v1/messages"), ("POST", "/v1/pairings")):
        assert await env.call(monitor, method, path, {} if method == "POST" else None, status=401) == "unauthorized"
    env.store.remove_key(ident)
    await env.call(monitor, "GET", "/v1/stats", status=401)
    await env.call(source, "GET", "/v1/devices")


def test_revoke_and_rotate_end_the_second_key(tmp_path):
    store = Store(str(tmp_path / "n.db"))
    ident = store.add_source("a", 1).split("_")[1]
    key = store.add_key(ident, ["stats"])
    store.rotate_key("a")
    assert store.authenticate(key, 2) is None


async def test_own_limits_of_a_source(env):
    key = env.store.add_source("x", int(env.now()), max_phones=1, max_waiting=2)
    from fake_source import Source
    source = Source(env.url, key, name="x")
    phone = await env.pair(source)
    await env.call(source, "POST", "/v1/pairings", {}, status=409)
    for _ in range(4):
        await env.send(source, env.build(source, phone))
    assert env.waiting(phone) == 2


async def test_quota_of_waiting_bytes(env):
    source = env.source()
    phone = await env.pair(source)
    env.service.config.source_queue_mb = 1
    batch = [env.build(source, phone, text="x" * 14000) for _ in range(50)]
    results = await env.send(source, *batch) + await env.send(source, *[env.build(source, phone, text="x" * 14000)
                                                                       for _ in range(30)])
    assert results[0]["ok"] and results[-1] == {**results[-1], "ok": False, "error": "full"}
    assert env.store.queued_bytes(source.key.split("_")[1]) <= 2 ** 20 * 9 // 10
    assert (await env.send(source, env.build(source, phone, urgent=True)))[0]["ok"]


# ── pairing ─────────────────────────────────────────────────────
async def test_shorter_code_and_cancelled_pairing(env, caplog):
    env.service.config.pairing_ttl = 60
    source, other = env.source(), env.source("two")
    opened = await env.call(source, "POST", "/v1/pairings", {})
    assert opened["expires"] <= env.now() + 61
    path = "/v1/pairings/" + opened["pairing"]
    await env.call(other, "DELETE", path, status=404)
    await env.call(source, "DELETE", path)
    await env.call(source, "DELETE", path, status=404)
    body = {"code": opened["code"], "public_key": "A" * 43, "name": "p"}
    await env.call(None, "POST", "/v1/pair", body, status=404)
    caplog.set_level(logging.WARNING)
    assert env.service.report_refused()
    assert "1 attempts to pair" in caplog.text and env.store.counters()["pairing_refused"] == 1


# ── where a key comes from ──────────────────────────────────────
async def test_new_network_of_a_key_is_logged_without_the_address(tmp_path, caplog):
    import ipaddress
    caplog.set_level(logging.INFO)
    async with Env(tmp_path, trusted=[ipaddress.ip_network("127.0.0.1/32")]) as env:
        source = env.source()
        ident = source.key.split("_")[1]
        for address in ("192.0.2.1", "192.0.2.2", "198.51.100.1", "192.0.2.1"):
            await env.call(source, "GET", "/v1/devices", headers={"X-Forwarded-For": address})
        lines = [r.getMessage() for r in caplog.records if "not seen before" in r.getMessage()]
        assert lines == [f"source {ident}: its key was used from a network not seen before"] * 2
        assert env.store.options(ident)["address"] == "198.51.100.1"
        assert "192.0.2" not in caplog.text


async def test_refusals_from_elsewhere_are_listed(env):
    import ipaddress
    source = env.source()
    ident = source.key.split("_")[1]
    env.store.set_networks(ident, [ipaddress.ip_network("192.0.2.0/24")])
    await env.call(source, "GET", "/v1/devices", status=401)
    env.service.report_refused()
    options = env.store.options(ident)
    assert options["elsewhere_n"] == 1 and options["elsewhere_at"]


# ── connections, shutdown, a locked database ────────────────────
async def test_most_connections(env):
    source = env.source()
    first, second = await env.pair(source), await env.pair(source, "two")
    env.service.config.max_connections = 1
    async with env.ws(first) as ws:
        await frame(ws)
        with pytest.raises(aiohttp.WSServerHandshakeError) as e:
            await env.ws(second)
        assert e.value.status == 429
        async with env.ws(first) as again:       # the same phone replaces its own connection
            await frame(again)


async def test_shutdown_refuses_posts_and_tells_phones_to_wait(env):
    source = env.source()
    phone = await env.pair(source)
    async with env.ws(phone) as ws:
        await frame(ws)
        await env.service.close_all(None)
        message = await ws.receive(timeout=3)
        assert message.data == 1001 and 5 <= int(message.extra.removeprefix("retry=")) <= 60
    assert await env.call(source, "POST", "/v1/alive", {"next": 60}, status=503) == "unavailable"
    assert env.retry_after == "30"


async def test_a_database_held_by_another_process(env):
    source = env.source()
    phone = await env.pair(source)
    env.store.db.execute("PRAGMA busy_timeout = 10")
    other = sqlite3.connect(env.path, isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    try:
        sending = asyncio.create_task(env.send(source, env.build(source, phone)))
        await asyncio.sleep(0.5)
        other.execute("COMMIT")
        assert (await sending)[0]["ok"]          # tried again instead of an error
        other.execute("BEGIN IMMEDIATE")
        assert await env.call(source, "POST", "/v1/alive", {"next": 60}, status=429) == "slow_down"
    finally:
        other.close()


async def test_full_disk_says_when_to_come_back(env):
    env.service.disk = lambda: False
    await env.call(None, "GET", "/v1/health", status=500)
    assert env.retry_after == "60"


# ── counters, backups, metrics ──────────────────────────────────
async def test_urgent_losses_are_counted_apart(env):
    source = env.source()
    phone = await env.pair(source)
    await env.send(source, env.build(source, phone, urgent=True), env.build(source, phone))
    env.offset = 8 * 86400
    env.service.tick()
    assert (env.store.counters()["expired"], env.store.counters()["expired_urgent"]) == (2, 1)


async def test_daily_backup_without_messages_and_rotated(env, tmp_path):
    source = env.source()
    phone = await env.pair(source)
    await env.send(source, env.build(source, phone))
    env.service.config = Config(data_dir=str(tmp_path), auto_backups=2)
    for day in range(3):
        env.offset = day * 86400
        await env.service.backup_if_due()
        await env.service.backup_if_due()        # once a day only
    names = sorted(os.listdir(tmp_path / "backups"))
    assert len(names) == 2 and env.store.last_backup()
    copy = sqlite3.connect(tmp_path / "backups" / names[-1])
    assert copy.execute("SELECT count(*) FROM devices").fetchone()[0] == 1
    assert copy.execute("SELECT count(*) FROM messages").fetchone()[0] == 0
    copy.close()
    assert env.waiting(phone) == 1


async def test_metrics_are_sums_only(env):
    source = env.source("Secret~name")
    await env.pair(source, "Other~name")
    text = env.service.numbers()
    assert "sentinel_notify_phones 1\n" in text and "sentinel_notify_sources 1\n" in text
    assert "~" not in text and source.key.split("_")[1] not in text


async def test_a_connected_phone_stays_seen(env):
    phone = await env.pair(env.source())
    async with env.ws(phone) as ws:
        await frame(ws)
        env.offset = 7200
        env.service.tick()
        assert env.store.one("SELECT at FROM seen")[0] >= env.now() - 5
        await env.service.close_all(None)
        await close_code(ws)
    await until(lambda: not env.service.connections)


# ── the command ─────────────────────────────────────────────────
def test_status_for_a_monitor(program):
    assert program.start() == b'{"ok": true}'
    assert program.run("status", "--check").returncode == 0
    program.run("source", "add", "Home", "--expires", "3")
    r = program.run("status", "--check", "--json")
    out = json.loads(r.stdout)
    assert r.returncode == 1 and out["keys_ending"] == ["Home"] and out["integrity"] and out["schema"] == 3
    assert "integrity: ok" in program.run("status").stdout
    program.stop()
    (program.data / "notify.db").write_bytes(b"not a database " * 100)
    for extra in ("notify.db-wal", "notify.db-shm"):
        if (program.data / extra).exists():
            (program.data / extra).unlink()
    assert program.run("status", "--check").returncode == 2
    r = program.run("serve")
    assert r.returncode == 78 and "restore" in r.stderr


def test_source_and_device_commands(program):
    program.start()
    added = program.run("source", "add", "Home")
    assert "source from" in added.stderr
    assert "source from" not in program.run("source", "add", "Office", "--from", "192.0.2.0/24").stderr
    assert "anywhere" in program.run("source", "from", "Home").stdout
    assert program.run("source", "pause", "Home").returncode == 0
    assert "(paused)" in program.run("source", "list").stdout
    program.run("source", "resume", "Home")
    assert "until" in program.run("source", "expires", "Home", "30").stdout
    assert program.run("source", "key", "Home", "--scope", "nothing").returncode == 1
    assert program.run("source", "key", "Home", "--scope", "stats").stdout.startswith("src_")
    assert program.run("source", "key", "Home", "--remove").returncode == 0
    listed = json.loads(program.run("source", "list", "--json").stdout)
    assert {s["name"]: bool(s["expires"]) for s in listed} == {"Home": True, "Office": False}
    assert json.loads(program.run("device", "list", "--json", "--source", "Home").stdout) == []
    assert program.run("device", "list", "--source", "none").returncode == 1
    assert "nothing is being paired" in program.run("device", "list", "--pending").stdout
    assert program.run("device", "remove").returncode == 1
    assert "no phone" in program.run("device", "remove", "--unseen", "90d").stdout


def test_remove_unseen_and_list_pending(program):
    program.start()
    program.run("source", "add", "Home")
    program.stop()
    store = Store(str(program.data / "notify.db"))
    ident, now = store.find_source("Home"), int(time.time())
    old = store.pair(store.open_pairing(ident, now)["code"], b"k" * 32, "Old", now)["device"]
    store.db.execute("UPDATE devices SET created = ?, state = 'active' WHERE id = ?", (now - 100 * 86400, old))
    new = store.pair(store.open_pairing(ident, now)["code"], b"k" * 32, "New", now)["device"]
    store.open_pairing(ident, now)
    store.close()
    pending = json.loads(program.run("device", "list", "--pending", "--json").stdout)
    assert sorted(p["kind"] for p in pending) == ["code", "unconfirmed"]
    assert program.run("device", "remove", "--unseen", "90d").returncode == 1        # not confirmed
    assert old in program.run("device", "remove", "--unseen", "90d", "--yes").stdout
    left = [d["id"] for d in json.loads(program.run("device", "list", "--json").stdout)]
    assert left == [new]


def test_backup_reminds_and_restore_compares(program, tmp_path):
    program.start()
    program.run("source", "add", "Home")
    copy = str(tmp_path / "copy.db")
    if os.getuid() == 0:
        os.chmod(tmp_path, 0o711)
    assert "gpg --symmetric" in program.run("backup", copy).stdout
    assert "last backup: never" not in program.run("status").stdout
    program.run("source", "add", "Later")
    program.stop()
    r = program.run("restore", copy)
    assert r.returncode == 1 and "1 sources" in r.stderr and "2 sources" in r.stderr and "Later" in r.stderr
    assert program.run("restore", copy, "--yes").returncode == 0
    assert "Later" not in program.run("source", "list").stdout


def test_second_process_is_told_what_to_do(program):
    program.start()
    r = program.run("serve")
    assert r.returncode == 1 and "systemctl status" in r.stderr
    assert program.run("restore", str(program.data / "notify.db"), "--yes").returncode == 1


def test_pair_check(program):
    program.start()
    key = program.run("source", "add", "Home").stdout.strip()
    tool = os.path.join(ROOT, "tools", "pair-check")

    def run(k):
        return subprocess.run([sys.executable, "-B", tool, program.url], env={**os.environ, "SENTINEL_NOTIFY_KEY": k},
                              capture_output=True, text=True, timeout=60)
    good = run(key)
    assert good.returncode == 0, good.stderr
    assert good.stdout.count("ok:") == 4 and key.split("_")[2] not in good.stdout + good.stderr
    assert json.loads(program.run("device", "list", "--json").stdout) == []
    bad = run(key[:-4] + "AAAA")
    assert bad.returncode == 1 and "401" in bad.stderr


