"""Unauthenticated requests, what the answers tell, disk space, health, the listening address, silent sources, full queues."""
import asyncio
import logging
import shutil

import pytest
from helpers import LOOPBACK, Env, frame, head_of

from sentinel_notify import __main__ as program
from sentinel_notify import app as service_module
from sentinel_notify.config import ConfigError, load
from sentinel_notify.store import MAX_WAITING


# ── unauthenticated requests ────────────────────────────────────
async def test_wrong_keys_do_not_pile_up(env, monkeypatch):
    monkeypatch.setattr(service_module, "WRONG_KEY_DELAY", 0.5)
    monkeypatch.setattr(service_module, "MAX_WAITING_WRONG", 3)
    env.service.addresses.limit = 100

    async def wrong():
        async with env.http.get(env.url + "/v1/devices") as r:
            return r.status
    codes = await asyncio.gather(*(wrong() for _ in range(10)))
    assert sorted(codes) == [401] * 3 + [429] * 7
    assert await wrong() == 401                    # free again
    assert await env.call(env.source(), "GET", "/v1/devices")


async def test_slow_pairing_bodies_are_capped(env, monkeypatch):
    monkeypatch.setattr(service_module, "MAX_PAIRING_NOW", 2)
    monkeypatch.setattr(service_module, "BODY_TIMEOUT", 1)

    async def slow():
        _reader, writer = await asyncio.open_connection("127.0.0.1", env.port)
        writer.write(b"POST /v1/pair HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{")
        await writer.drain()
        return writer
    writers = [await slow(), await slow()]
    await asyncio.sleep(0.1)
    assert await env.call(None, "POST", "/v1/pair", {}, status=429) == "slow_down"
    await asyncio.sleep(1.2)
    assert await env.call(None, "POST", "/v1/pair", {}, status=400) == "bad_request"
    for w in writers:
        w.close()


# ── what the answers and the journal tell ───────────────────────
async def test_no_versions_are_told(env):
    for path in ("/v1/health", "/v1/devices", "/nothing"):
        async with env.http.get(env.url + path) as r:
            assert r.headers["Server"] == "sentinel-notify"
    reader, writer = await asyncio.open_connection("127.0.0.1", env.port)
    writer.write(b"GET / HTTP/1.1\r\nBad Header\r\n\r\n")
    answer = (await reader.read(2000)).lower()
    writer.close()
    assert b"python" not in answer and b"aiohttp" not in answer


async def test_the_journal_holds_no_codes(env, caplog):
    caplog.set_level(logging.DEBUG)
    source = env.source()
    opened = await env.call(source, "POST", "/v1/pairings")
    await env.call(None, "POST", "/v1/pair", {"code": opened["code"], "name": "p", "public_key": "A" * 43})
    assert opened["code"] not in caplog.text and source.key.split("_", 2)[2] not in caplog.text


# ── disk ────────────────────────────────────────────────────────
def _free(monkeypatch, free):
    monkeypatch.setattr(shutil, "disk_usage", lambda path: shutil._ntuple_diskusage(2 ** 31, 2 ** 31 - free, free))


async def test_no_new_messages_on_a_nearly_full_disk(env, monkeypatch):
    source = env.source()
    phone = await env.pair(source)
    first = env.build(source, phone)
    await env.send(source, first)
    _free(monkeypatch, 10 * 2 ** 20)
    env.offset = 61
    assert await env.call(source, "POST", "/v1/messages", {"messages": [env.build(source, phone)]},
                          status=500) == "internal"
    assert await env.call(None, "GET", "/v1/health", status=500) == "internal"
    await env.call(phone, "POST", "/v1/ack", {"id": head_of(first)["id"]})      # what frees space still works
    _free(monkeypatch, 2 ** 30)
    env.offset = 122
    await env.call(None, "GET", "/v1/health")
    await env.send(source, env.build(source, phone))


async def test_health_tells_a_database_that_cannot_be_written(env):
    await env.call(None, "GET", "/v1/health")
    env.store.db.execute("PRAGMA query_only = ON")
    env.offset = 61
    assert await env.call(None, "GET", "/v1/health", status=500) == "internal"
    env.store.db.execute("PRAGMA query_only = OFF")
    env.offset = 122
    await env.call(None, "GET", "/v1/health")


# ── the listening address ───────────────────────────────────────
def _config(tmp_path, text):
    path = tmp_path / "notify.conf"
    path.write_text("[notify]\n" + text)
    return str(path)


@pytest.mark.parametrize("address", ["1.1.1.1", "2606:4700:4700::1111"])
def test_a_public_address_is_refused(tmp_path, address):
    with pytest.raises(ConfigError, match="listen"):
        load(_config(tmp_path, f"listen = {address}\n"))


@pytest.mark.parametrize("text, warned", [
    ("", False), ("listen = ::1\n", False), ("listen = 0.0.0.0\n", True), ("listen = 10.0.0.5\n", True),
    ("listen = 10.0.0.5\ntrusted_proxies = 10.0.0.9\n", False),
    ("listen = 0.0.0.0\ntrusted_proxies = 10.0.0.9\n", True)])
def test_check_config_warns(tmp_path, monkeypatch, capsys, text, warned):
    monkeypatch.setattr("sys.argv", ["n", "--config", _config(tmp_path, text), "check-config"])
    program.main()
    assert bool(capsys.readouterr().err) is warned


# ── a source that never reported ────────────────────────────────
async def test_a_source_that_never_reported_is_silent_after_an_hour(env):
    source = env.source()
    phone = await env.pair(source)
    env.offset = 3000
    env.service.tick()
    assert (await env.call(phone, "GET", "/v1/device"))["source"] == "ok"
    env.offset = 3700
    env.service.tick()
    state = await env.call(phone, "GET", "/v1/device")
    assert state["source"] == "silent" and state["since"] <= env.now() - 3600
    await env.call(source, "POST", "/v1/alive", {"next": 300})
    assert (await env.call(phone, "GET", "/v1/device"))["source"] == "ok"


# ── a queue full of urgent messages ─────────────────────────────
async def test_urgent_messages_are_not_pushed_out_by_others(env):
    source = env.source()
    phone = await env.pair(source)
    env.service.keys.limit = 1000
    urgent = [env.build(source, phone, urgent=True) for _ in range(MAX_WAITING)]
    for i in range(0, MAX_WAITING, 50):
        await env.send(source, *urgent[i:i + 50])
    plain = env.build(source, phone)
    assert [r["ok"] for r in await env.send(source, plain)] == [True]      # the source sees no difference
    assert env.waiting(phone) == MAX_WAITING
    assert not env.store.one("SELECT 1 FROM messages WHERE id = ?", head_of(plain)["id"])
