"""Limits, addresses behind a proxy, malformed input, logs."""
import asyncio
import gzip
import ipaddress
import json
import logging
import random

import pytest
from helpers import LOOPBACK, Env, close_code, frame, head_of

from sentinel_notify import app as service_module
from sentinel_notify.limits import Limiter, client_address
from sentinel_notify.logs import SafeFormatter

PROXIES = [ipaddress.ip_network(n) for n in ("127.0.0.1/32", "::1/128", "192.0.2.0/24")]


def test_limiter():
    now = [0.0]
    limiter = Limiter(3, lambda: now[0], entries=2)
    assert [limiter.hit("a") for _ in range(4)] == [0, 0, 0, 60]
    now[0] = 59.5
    assert limiter.hit("a") == 1
    now[0] = 60
    assert limiter.hit("a") == 0
    limiter.hit("b")
    limiter.hit("c")
    assert list(limiter.hits) == ["b", "c"]
    now[0] = 200
    limiter.prune()
    assert not limiter.hits


@pytest.mark.parametrize("peer, forwarded, expected", [
    ("203.0.113.5", ["198.51.100.1"], "203.0.113.5"),                    # not a proxy: the header means nothing
    ("127.0.0.1", ["198.51.100.1"], "198.51.100.1"),
    ("127.0.0.1", ["203.0.113.9, 198.51.100.1"], "198.51.100.1"),           # the left part was written by the client
    ("127.0.0.1", ["203.0.113.9", "198.51.100.1, 192.0.2.7"], "198.51.100.1"),
    ("127.0.0.1", ["198.51.100.1, nonsense"], "127.0.0.1"),
    ("127.0.0.1", ["198.51.100.1, nonsense, 192.0.2.7"], "192.0.2.7"),
    ("127.0.0.1", [], "127.0.0.1"),
    ("127.0.0.1", ["192.0.2.1"], "192.0.2.1"),
    ("::ffff:127.0.0.1", ["::ffff:198.51.100.1"], "198.51.100.1"),
    ("::1", ["2001:db8:1:2:3:4:5:6"], "2001:db8:1:2::/64"),
    (None, ["198.51.100.1"], "unknown")])
def test_client_address(peer, forwarded, expected):
    assert client_address(peer, forwarded, PROXIES) == expected


async def test_requests_of_a_key(env):
    source, other = env.source(), env.source("two")
    for _ in range(120):
        await env.call(source, "GET", "/v1/devices")
    assert await env.call(source, "GET", "/v1/devices", status=429) == "slow_down"
    assert 1 <= int(env.retry_after) <= 60
    await env.call(other, "GET", "/v1/devices")
    env.offset = 61
    await env.call(source, "GET", "/v1/devices")


async def test_requests_without_a_key(tmp_path):
    async with Env(tmp_path, LOOPBACK) as env:
        source = env.source()

        def came_from(address):
            return {"X-Forwarded-For": f"203.0.113.8, {address}"}
        for i in range(10):
            path, method = (("/v1/devices", "GET"), ("/v1/pair", "POST"), ("/nothing", "GET"))[i % 3]
            await env.call(None, method, path, {} if method == "POST" else None, headers=came_from("198.51.100.1"),
                           status=400 if method == "POST" else 401)
        for method, path in (("GET", "/v1/devices"), ("POST", "/v1/pair"), ("GET", "/v1/ws")):
            assert await env.call("src_x", method, path, headers=came_from("198.51.100.1"), status=429) == "slow_down"
            assert int(env.retry_after) >= 1
        await env.call(None, "GET", "/v1/devices", headers=came_from("198.51.100.2"), status=401)
        await env.call(source, "GET", "/v1/devices", headers=came_from("198.51.100.1"))      # a valid key is not affected
        await env.call(None, "GET", "/v1/health", headers=came_from("198.51.100.1"))


async def test_forwarded_address_is_ignored_without_a_trusted_proxy(env):
    for i in range(10):
        await env.call(None, "GET", "/v1/devices", headers={"X-Forwarded-For": f"198.51.100.{i}"}, status=401)
    await env.call(None, "GET", "/v1/devices", headers={"X-Forwarded-For": "198.51.100.99"}, status=429)


async def test_wrong_key_is_answered_slowly(env, monkeypatch):
    monkeypatch.setattr(service_module, "WRONG_KEY_DELAY", 0.5)
    loop = asyncio.get_running_loop()
    start = loop.time()
    await env.call("src_x", "GET", "/v1/devices", status=401)
    assert loop.time() - start >= 0.5


async def test_health_and_unknown_addresses(env):
    async with env.http.get(env.url + "/v1/health") as r:
        assert r.status == 200 and await r.json() == {"ok": True}
    source = env.source()
    for method, path in (("GET", "/"), ("GET", "/v1"), ("PUT", "/v1/devices"), ("GET", "/v1/pairings"), ("GET", "/v1/devices/"),
                         ("POST", "/v1/health"), ("GET", "/v1/../v1/x")):
        assert await env.call(source, method, path, status=404) == "not_found"


async def test_body_sizes(env):
    source = env.source()
    phone = await env.pair(source)
    fill = "x" * 8192
    for path, who in (("/v1/pair", None), ("/v1/alive", source), ("/v1/ack", phone)):
        assert await env.call(who, "POST", path, {"next": 60, "fill": fill}, status=413) == "too_large"
    await env.call(source, "POST", "/v1/alive", {"next": 60, "fill": fill[:8000]})
    big = json.dumps({"messages": [], "fill": "x" * (2 * 1024 * 1024)})
    assert await env.call(source, "POST", "/v1/messages", data=big, status=413) == "too_large"
    await env.call(source, "POST", "/v1/messages", data=big.replace("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "", 1))

    async def chunks():      # without Content-Length
        for _ in range(40):
            yield b"x" * 65536
    assert await env.call(source, "POST", "/v1/messages", data=chunks(), status=413) == "too_large"
    bomb = gzip.compress(b" " * (30 * 1024 * 1024))
    async with env.http.post(env.url + "/v1/messages", data=bomb,
                             headers={"Authorization": f"Bearer {source.key}", "Content-Encoding": "gzip"}) as r:
        assert r.status in (400, 413)
    await env.call(source, "GET", "/v1/devices")


async def test_malformed_bodies(env, caplog):
    source = env.source()
    phone = await env.pair(source)
    env.service.keys.limit = env.service.addresses.limit = 100000
    rnd = random.Random(1)
    good = json.dumps({"messages": [env.build(source, phone)], "code": "x", "id": "y", "next": 60, "name": "n",
                       "public_key": "k"}).encode()
    bodies = [b"", b"null", b"[]", b"5", b'"x"', b"{", b"\xff\xfe", b"\x00" * 10, b"[" * 5000, b'{"a":' * 1500, b'{"next":NaN}',
              b'{"messages":[NaN]}', b'{"next":' + b"9" * 5000 + b"}", b'{"messages":"x"}', "{}".encode("utf-16")]
    for _ in range(300):
        b = bytearray(good)
        for _ in range(rnd.randint(1, 8)):
            i = rnd.randrange(len(b))
            action = rnd.randrange(3)
            if action == 0:
                b[i] = rnd.randrange(256)
            elif action == 1:
                del b[i:i + rnd.randint(1, 50)]
            else:
                b[i:i] = rnd.choice([b'"', b"{", b"[", b"\\ud800", b"null", b"1e999", b"\\u0000", b"-1", b"true"])
        bodies.append(bytes(b))
    for body in bodies:
        for who, path in ((source, "/v1/messages"), (source, "/v1/alive"), (phone, "/v1/ack"), (None, "/v1/pair")):
            headers = {"Authorization": f"Bearer {who.key}"} if who else {}
            async with env.http.post(env.url + path, data=body, headers=headers) as r:
                assert r.status in (200, 400, 404, 413), (path, r.status, body[:200])
                await r.json()
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


async def test_random_values_in_every_field(env, caplog):
    source = env.source()
    phone = await env.pair(source)
    env.service.keys.limit = 100000
    good = env.build(source, phone)
    values = [None, True, -1, 0, 1.5, 2 ** 70, "", "x", "\x00", "\ud800", "é" * 40, [], [[]], {}, {"a": 1}, "9" * 5000]
    for field in ("device", "head", "box"):
        for v in values:
            answer, = await env.send(source, {**good, field: v})
            assert answer["ok"] is (field == "box" and v == "9" * 5000), (field, v)      # a box cannot be checked here
    for field in head_of(good):
        for v in values:
            answer, = await env.send(source, {**good, "head": json.dumps({**head_of(good), field: v})})
            assert answer["ok"] is (field == "urgent" and v is True), (field, v, answer)
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


async def test_malformed_frames(env):
    source = env.source()
    phone = await env.pair(source)
    async with env.ws(phone) as ws:
        await frame(ws)
        for bad in ("", "x", "[]", "{}", '{"t":"ack"}', '{"t":"ack","id":5}', '{"t":"other"}', "[" * 5000):
            await ws.send_str(bad)
        await ws.send_bytes(b"\x00\xff")
        await env.send(source, env.build(source, phone))
        m = await frame(ws)                              # the connection still works
        await ws.send_json({"t": "ack", "id": phone.receive(m["head"], m["box"])})
        await ws.send_str("x" * 9000)
        assert await close_code(ws) == 1009
    assert env.waiting() == 0


async def test_flood_of_useless_frames_ends_the_connection(env):
    source = env.source()
    phone = await env.pair(source)
    async with env.ws(phone) as ws:
        await frame(ws)
        for _ in range(130):
            await ws.send_json({"t": "ack", "id": "0" * 32})
        assert await close_code(ws) == 1008


async def test_five_hundred_acks_are_no_flood(env):
    source = env.source()
    phone = await env.pair(source)
    for _ in range(10):
        await env.send(source, *[env.build(source, phone) for _ in range(50)])
    async with env.ws(phone) as ws:
        await frame(ws)
        for _ in range(500):
            m = await frame(ws)
            await ws.send_json({"t": "ack", "id": phone.receive(m["head"], m["box"])})
        await env.call(source, "GET", "/v1/devices")
        await asyncio.sleep(0.3)
        assert not ws.closed and env.waiting() == 0


async def test_plain_request_to_the_websocket_address(env):
    phone = await env.pair(env.source())
    assert await env.call(phone, "GET", "/v1/ws", status=400) == "bad_request"


async def test_error_inside_the_service_says_nothing(env, monkeypatch, caplog):
    source = env.source()

    def broken(*a):
        raise ValueError(f"secret {source.key}")
    monkeypatch.setattr(env.store, "devices", broken)
    assert await env.call(source, "GET", "/v1/devices", status=500) == "internal"
    record, = [r for r in caplog.records if r.levelno == logging.ERROR]
    line = SafeFormatter().format(record)
    assert "ValueError at test_limits.py" in line and "app.py" in line and source.key not in line and "secret" not in line


def test_messages_of_libraries_are_written_without_values():
    record = logging.LogRecord("aiohttp.server", logging.ERROR, "", 0, "Error handling request from %s", ("SECRET",), None)
    assert SafeFormatter().format(record) == "ERROR aiohttp.server: Error handling request from %s"
    record = logging.LogRecord("asyncio", logging.ERROR, "", 0, "Task exception\nfuture: SECRET", (), None)
    assert "SECRET" not in SafeFormatter().format(record)
