"""Keys, pairing, devices, foreign devices."""
import asyncio
import hashlib
import hmac
import sqlite3

import pytest
import wire
from helpers import Env, close_code, frame

from sentinel_notify import store as store_module
from sentinel_notify import app as service_module

PUBLIC = wire.b64(bytes(wire.PrivateKey.generate().public_key))


def pair_body(code, kw=None):
    return {"code": code, "public_key": PUBLIC, "name": "Phone", **(kw or {})}


async def test_whole_way(env):
    source = env.source()
    phone = await env.pair(source, confirm=False)
    device, = (await env.call(source, "GET", "/v1/devices"))["devices"]
    assert set(device) == {"id", "name", "public_key", "state", "pairing"}
    assert device["state"] == "pending" and device["name"] == "Phone"
    assert device["public_key"] == wire.b64(bytes(phone.private.public_key))
    assert (await phone.status(env.http))["state"] == "pending"
    async with env.ws(phone) as ws:
        first = await frame(ws)
        assert first["t"] == "state" and first["device"] == "pending" and first["source"] == "ok"
        await env.call(source, "POST", f"/v1/devices/{phone.device}/confirm", {})
        assert (await frame(ws))["device"] == "active"
    await env.call(source, "POST", f"/v1/devices/{phone.device}/confirm", {})      # twice does no harm
    status = await phone.status(env.http)
    assert status["state"] == "active" and status["name"] == "Phone" and status["source"] == "ok"


async def test_code_works_once_and_ten_minutes(env):
    source = env.source()
    p = await env.call(source, "POST", "/v1/pairings")
    assert set(p) == {"pairing", "code", "expires"} and len(wire.unb64(p["code"])) == 16
    assert abs(p["expires"] - env.now() - 600) < 3
    await env.call(None, "POST", "/v1/pair", pair_body(p["code"]))
    assert await env.call(None, "POST", "/v1/pair", pair_body(p["code"]), status=404) == "not_found"
    late = await env.call(source, "POST", "/v1/pairings")
    env.offset = 601
    assert await env.call(None, "POST", "/v1/pair", pair_body(late["code"]), status=404) == "not_found"


async def test_device_names_its_pairing(env):
    source = env.source()
    pairings = [await env.call(source, "POST", "/v1/pairings") for _ in range(3)]
    expected = {}
    for p in reversed(pairings):
        expected[(await env.call(None, "POST", "/v1/pair", pair_body(p["code"])))["device"]] = p["pairing"]
    devices = (await env.call(source, "GET", "/v1/devices"))["devices"]
    assert {d["id"]: d["pairing"] for d in devices} == expected


async def test_same_code_twice_at_once(env, monkeypatch):
    monkeypatch.setattr(service_module, "MAX_PAIRING_ADDRESS", 5)      # the code is what is tried here
    p = await env.call(env.source(), "POST", "/v1/pairings")

    async def one():
        async with env.http.post(env.url + "/v1/pair", json=pair_body(p["code"])) as r:
            return r.status
    assert sorted(await asyncio.gather(*[one() for _ in range(5)])) == [200, 404, 404, 404, 404]


async def test_five_open_pairings(env):
    source, other = env.source(), env.source("two")
    for _ in range(5):
        p = await env.call(source, "POST", "/v1/pairings")
    assert await env.call(source, "POST", "/v1/pairings", status=409) == "conflict"
    await env.call(other, "POST", "/v1/pairings")
    await env.call(None, "POST", "/v1/pair", pair_body(p["code"]))      # a used one makes room
    await env.call(source, "POST", "/v1/pairings")
    env.offset = 601
    await env.call(source, "POST", "/v1/pairings")


async def test_fifty_devices(env):
    source = env.source()
    ident = source.key.split("_")[1]
    now = int(env.now())
    codes = [env.store.open_pairing(ident, now)["code"] for _ in range(2)]
    for _ in range(49):
        env.store.pair(env.store.open_pairing(ident, now)["code"], bytes(32), "x", now)
    await env.call(None, "POST", "/v1/pair", pair_body(codes[0]))
    assert await env.call(None, "POST", "/v1/pair", pair_body(codes[1]), status=409) == "conflict"
    assert await env.call(source, "POST", "/v1/pairings", status=409) == "conflict"
    env.offset = 1801                                                  # all of them were only pending
    await env.call(source, "POST", "/v1/pairings")


@pytest.mark.parametrize("change", [
    {"public_key": ""}, {"public_key": PUBLIC + "="}, {"public_key": PUBLIC[:-2]}, {"public_key": 5}, {"public_key": None},
    {"name": ""}, {"name": "x" * 65}, {"name": "a\nb"}, {"name": 5}, {"name": "\ud800"}, {"code": None}, {"code": ["x"]},
    {"code": "\ud800"}, {"code": "č" * 22}])
async def test_bad_pair_request(env, change):
    p = await env.call(env.source(), "POST", "/v1/pairings")
    assert await env.call(None, "POST", "/v1/pair", pair_body(p["code"], change), status=400) == "bad_request"
    await env.call(None, "POST", "/v1/pair", pair_body(p["code"]))      # the code was not used up


async def test_pending_device_ends_after_30_minutes(env):
    source = env.source()
    phone = await env.pair(source, confirm=False)
    kept = await env.pair(source, "Kept")
    async with env.ws(phone) as ws:
        await frame(ws)
        env.offset = 1801
        assert await env.call(source, "POST", f"/v1/devices/{phone.device}/confirm", {}, status=404) == "not_found"
        assert [d["id"] for d in (await env.call(source, "GET", "/v1/devices"))["devices"]] == [kept.device]
        assert await env.call(phone, "GET", "/v1/device", status=401) == "unauthorized"
        env.service.tick()
        assert await close_code(ws) == 4001
    assert env.store.one("SELECT count(*) FROM devices")[0] == 1


async def test_foreign_device_looks_like_none(env):
    source, other = env.source(), env.source("two")
    phone = await env.pair(source)
    assert (await env.call(other, "GET", "/v1/devices"))["devices"] == []
    for ident in (phone.device, "0" * 16, "nonsense", "%00", "%ED%A0%80"):
        assert await env.call(other, "POST", f"/v1/devices/{ident}/confirm", {}, status=404) == "not_found"
        assert await env.call(other, "DELETE", f"/v1/devices/{ident}", status=404) == "not_found"
    foreign = env.build(other, phone)
    missing = {**foreign, "device": "0" * 16, "head": foreign["head"].replace(phone.device, "0" * 16)}
    answers = await env.send(other, foreign, missing)
    assert [(r["ok"], r["error"]) for r in answers] == [(False, "not_found")] * 2
    assert env.waiting() == 0


async def test_delete_by_source(env):
    source = env.source()
    phone = await env.pair(source)
    async with env.ws(phone) as ws:
        await frame(ws)
        await env.send(source, env.build(source, phone))
        await env.call(source, "DELETE", f"/v1/devices/{phone.device}")
        assert await close_code(ws) == 4001
    assert env.store.one("SELECT count(*) FROM messages")[0] == 0
    assert await env.call(phone, "GET", "/v1/device", status=401) == "unauthorized"
    assert (await env.send(source, env.build(source, phone)))[0]["error"] == "not_found"


async def test_phone_disconnects_itself(env):
    source = env.source()
    phone = await env.pair(source)
    async with env.ws(phone) as ws:
        await frame(ws)
        await phone.unpair(env.http)
        assert await close_code(ws) == 4001
    assert (await env.call(source, "GET", "/v1/devices"))["devices"] == []


async def test_wrong_keys(env):
    env.service.addresses.limit = 1000
    source = env.source()
    phone = await env.pair(source)
    kind, ident, secret = source.key.split("_", 2)
    flipped = secret[:-1] + ("A" if secret[-1] != "A" else "Q")
    for key in (f"{kind}_{ident}_{flipped}", f"{kind}_{'0' * 16}_{secret}", f"dev_{ident}_{secret}", secret, "x", f"{source.key}x",
                f"{kind}_{ident}_", f"{kind}_{ident.upper()}_{secret}", f"{kind}_{ident}_{secret[:-1]}č"):
        assert await env.call(None, "GET", "/v1/devices", status=401,
                              headers={"Authorization": f"Bearer {key}"}) == "unauthorized"
    for header in (f"Basic {source.key}", source.key, "Bearer", ""):
        await env.call(None, "GET", "/v1/devices", status=401, headers={"Authorization": header})
    assert await env.call(None, "GET", f"/v1/devices?key={source.key}", status=401) == "unauthorized"
    # A valid key of the other kind
    for method, path in (("GET", "/v1/devices"), ("POST", "/v1/pairings"), ("POST", "/v1/messages"),
                         ("POST", "/v1/alive"), ("DELETE", f"/v1/devices/{phone.device}")):
        await env.call(phone, method, path, status=401)
    for method, path in (("GET", "/v1/device"), ("GET", "/v1/ws"), ("GET", "/v1/messages"), ("POST", "/v1/ack"),
                         ("DELETE", "/v1/device")):
        await env.call(source, method, path, status=401)


async def test_comparison_is_constant_time_and_always_done(env, monkeypatch):
    calls = []

    def compare(a, b):
        calls.append((a, b))
        return hmac.compare_digest(a, b)
    monkeypatch.setattr(store_module, "hmac", type("H", (), {"compare_digest": staticmethod(compare)}))
    key = env.store.add_source("x", 1)
    _, ident, secret = key.split("_", 2)
    assert env.store.authenticate(key, 1)
    assert env.store.authenticate(f"src_{ident}_{'A' * 43}", 1) is None
    assert env.store.authenticate(f"src_{'0' * 16}_{secret}", 1) is None
    assert len(calls) == 3 and all(len(a) == len(b) == 32 for a, b in calls)


async def test_database_holds_no_key(tmp_path):
    async with Env(tmp_path) as env:
        source = env.source()
        p = await env.call(source, "POST", "/v1/pairings")
        phone = await env.pair(source)
        async with env.ws(phone) as ws:
            await frame(ws)
            await env.send(source, env.build(source, phone, title="Readable title"))
            await frame(ws)
        env.store.db.execute("PRAGMA wal_checkpoint")
        files = b"".join(f.read_bytes() for f in tmp_path.iterdir())
        assert b"SQLite format 3" in files and phone.device.encode() in files
        for secret in (source.key.split("_", 2)[2], phone.key.split("_", 2)[2], p["code"]):
            assert secret.encode() not in files and wire.unb64(secret) not in files
        assert b"Readable title" not in files and bytes(phone.private) not in files
        assert hashlib.sha256(source.key.split("_", 2)[2].encode()).digest() in files


async def test_revoked_from_another_process(env):
    """The administrator's command writes to the same file while the service runs."""
    source, other = env.source(), env.source("two")
    phone, stays = await env.pair(source), await env.pair(other)
    async with env.ws(phone) as ws, env.ws(stays) as ws2:
        await frame(ws)
        await frame(ws2)
        env.service.tick()
        second = store_module.Store(env.path)
        assert second.revoke_source("one") and not second.revoke_source("one")
        second.close()
        assert await env.call(source, "GET", "/v1/devices", status=401) == "unauthorized"
        env.service.tick()
        assert await close_code(ws) == 4001
        await env.send(other, env.build(other, stays))
        assert (await frame(ws2))["t"] == "msg"
    assert sqlite3.connect(env.path).execute("SELECT count(*) FROM devices").fetchone()[0] == 1
