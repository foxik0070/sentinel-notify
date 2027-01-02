"""Attacks by somebody with a valid key, found by the review: none may stop the others or fill the disk."""
import asyncio
import itertools
import json
import logging
import os
import socket
import time
import zlib

import pytest
import wire
from helpers import frame, head_of, until

from sentinel_notify import app as service_module
from sentinel_notify import logs, store

UPGRADE = ("GET /v1/ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
           "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer %s\r\n\r\n")


async def longest_block(stop):
    """The longest time the event loop (and so every other client) had to wait."""
    worst = 0
    while not stop.is_set():
        start = time.monotonic()
        await asyncio.sleep(0.005)
        worst = max(worst, time.monotonic() - start)
    return worst


@pytest.mark.parametrize("unit", [b"\x89\x80\0\0\0\0", b"\x8a\x80\0\0\0\0", b"\x81\x82\0\0\0\0{}", b"\x82\x80\0\0\0\0"],
                         ids=["ping", "pong", "text", "binary"])
async def test_flood_of_frames(env, unit):
    phone = await env.pair(env.source())
    reader, writer = await asyncio.open_connection("127.0.0.1", env.port)
    writer.write((UPGRADE % phone.key).encode())
    await reader.readuntil(b"\r\n\r\n")
    await until(lambda: env.service.connections)
    stop = asyncio.Event()
    watch = asyncio.create_task(longest_block(stop))
    writer.write(unit * 20000)
    data = await asyncio.wait_for(reader.read(), 8)              # to the end of the connection
    stop.set()
    assert b"\x88\x02\x03\xf0" in data                           # a close frame with 1008
    assert await watch < 0.5
    assert not env.service.connections
    writer.close()


async def test_a_few_pings_are_answered(env):
    phone = await env.pair(env.source())
    async with env.http.ws_connect(env.url + "/v1/ws", headers=phone.headers(), autoping=False) as ws:
        await frame(ws)
        await ws.ping(b"abc")
        m = await ws.receive(timeout=2)
        assert m.type.name == "PONG" and m.data == b"abc"


async def test_replaced_messages_leave_nothing(env):
    source = env.source()
    phone = await env.pair(source)
    event = wire.new_id()
    for _ in range(6):
        await env.send(source, *[env.build(source, phone, event=event) for _ in range(50)])
    tables = [r["name"] for r in env.store.all("SELECT name FROM sqlite_master WHERE type = 'table'")]
    assert {t: env.store.one(f"SELECT count(*) FROM {t}")[0] for t in tables if t != "sqlite_sequence"} == {
        "sources": 1, "source_networks": 0, "pairings": 0, "devices": 1, "messages": 1, "counters": 1, "stats": 0, "seen": 0, "source_options": 0,
        "source_nets": 0}


async def test_cleaning_goes_in_portions(env, monkeypatch):
    monkeypatch.setattr(store, "CLEAN_PORTION", 20)
    source = env.source()
    phone = await env.pair(source)
    await env.send(source, *[env.build(source, phone, ttl=60) for _ in range(50)])
    left = []
    env.offset = 61
    while True:
        more = env.service.tick()
        left.append(env.waiting())
        if not more:
            break
    assert left[:3] == [30, 10, 0]


async def test_reader_that_never_reads(env, monkeypatch):
    monkeypatch.setattr(service_module, "READ_TIMEOUT", 1)
    source = env.source()
    phone = await env.pair(source)
    env.service.keys.limit = 1000
    for _ in range(10):
        await env.send(source, *[env.build(source, phone, text="x" * 15000) for _ in range(50)])
    loop, socks = asyncio.get_running_loop(), []
    for _ in range(2):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        s.setblocking(False)
        await loop.sock_connect(s, ("127.0.0.1", env.port))
        await loop.sock_sendall(s, f"GET /v1/messages HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {phone.key}\r\n\r\n".encode())
        socks.append(s)
    await asyncio.sleep(0.3)
    assert await env.call(phone, "GET", "/v1/messages", status=429) == "slow_down" and env.retry_after
    await asyncio.sleep(1.5)
    assert len((await env.call(phone, "GET", "/v1/messages"))["messages"]) == 500
    for s in socks:
        got = b""
        while chunk := await asyncio.wait_for(loop.sock_recv(s, 1 << 20), 2):
            got += chunk
        assert not got.endswith(b"0\r\n\r\n")                    # closed by the service in the middle
        s.close()


async def test_deleted_content_is_gone_from_the_files(env, tmp_path):
    source = env.source()
    phone = await env.pair(source)
    mark = b"MARKER~" * 200
    messages = [env.build(source, phone) for _ in range(20)]
    await env.send(source, *[{**m, "box": wire.b64(mark)} for m in messages])

    def found():
        return sum(f.read_bytes().count(mark[:700]) for f in tmp_path.iterdir())
    assert found()
    await env.call(source, "DELETE", f"/v1/devices/{phone.device}")
    env.offset = 61
    env.service.tick()
    assert not found()


async def test_flood_of_malformed_requests_writes_few_lines(env):
    handler = logs.handler()
    lines = []
    handler.emit = lambda record: lines.append(handler.format(record))
    server_log = logging.getLogger("aiohttp.server")
    server_log.addHandler(handler)
    try:
        for _ in range(60):
            reader, writer = await asyncio.open_connection("127.0.0.1", env.port)
            writer.write(b"GET /v1/health HTTP/1.1\r\nHost: x\r\nBad Header SECRET\r\n\r\n")
            assert b" 400 " in await reader.readline()
            writer.close()
    finally:
        server_log.removeHandler(handler)
    assert 1 <= len(lines) <= 5 and "SECRET" not in "".join(lines)


def test_number_of_left_out_lines_is_written():
    now = [0]
    limit = logs.FewLines(clock=lambda: now[0])
    formatter = logs.SafeFormatter()

    def write():
        record = logging.LogRecord("x", logging.ERROR, "", 0, "bad", (), None)
        return formatter.format(record) if limit.filter(record) else None
    assert [bool(write()) for _ in range(8)] == [True] * 5 + [False] * 3
    now[0] = 61
    assert write() == "ERROR x: bad (3 more not written)"
    assert write() == "ERROR x: bad"


async def test_revoking_a_big_source_goes_in_portions(env):
    source, other = env.source(), env.source("two")
    phones = [await env.pair(source, str(i)) for i in range(3)]
    for p in phones:
        await env.send(source, *[env.build(source, p) for _ in range(5)])
    await env.pair(other)
    longest = []
    original = store.Store.tx

    def counted(self):
        longest.append(self.one("SELECT count(*) FROM messages")[0])
        return original(self)
    env.store.tx = counted.__get__(env.store)
    assert env.store.revoke_source("one")
    assert max(a - b for a, b in itertools.pairwise(longest)) <= 5     # one phone at a time
    for table in ("messages", "pairings"):
        assert env.store.one(f"SELECT count(*) FROM {table}")[0] == 0
    assert [s["name"] for s in env.store.sources()] == ["two"]


async def test_head_is_limited_in_bytes(env):
    source = env.source()
    phone = await env.pair(source)
    m = env.build(source, phone)
    long = json.dumps({**head_of(m), "x": "\U0001f600" * 300}, ensure_ascii=False)
    assert len(long) < 1024 < len(long.encode())
    assert (await env.send(source, {**m, "head": long}))[0]["error"] == "bad_request"


async def test_refused_message_is_counted_once(env):
    source = env.source()
    phone = await env.pair(source)
    m = env.build(source, phone)
    await env.send(source, {**m, "box": wire.b64(os.urandom(1200))})
    for _ in range(3):
        assert await phone.poll(env.http) == 0
    assert phone.refused == ["box"]


async def raw_ws(env, phone):
    """A connection that reads only what the test reads."""
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    sock.setblocking(False)
    await asyncio.get_running_loop().sock_connect(sock, ("127.0.0.1", env.port))
    reader, writer = await asyncio.open_connection(sock=sock, limit=1024)
    writer.write((f"GET /v1/ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                  f"Sec-WebSocket-Key: {'A' * 22}==\r\nAuthorization: Bearer {phone.key}\r\n\r\n").encode())
    await reader.readuntil(b"\r\n\r\n")
    return reader, writer


async def test_packed_bodies_are_never_unpacked(env):
    """1.9 MB of gzip is 1.9 GB of zeros, also for a request whose body nobody reads."""
    pack = zlib.compressobj(9, wbits=31)
    zeros = bytes(1 << 20)
    bomb = b"".join(pack.compress(zeros) for _ in range(300)) + pack.flush()
    source, spent = env.source(), time.process_time()
    for who, method, path in ((None, "GET", "/v1/health"), (None, "POST", "/v1/pair"), (source, "GET", "/v1/devices"),
                              (source, "POST", "/v1/alive")):
        assert await env.call(who, method, path, data=bomb, headers={"Content-Encoding": "gzip"}, status=400) == "bad_request"
    assert time.process_time() - spent < 0.2


async def test_health_has_a_limit_for_an_address(env):
    for _ in range(60):
        await env.call(None, "GET", "/v1/health")
    assert await env.call(None, "GET", "/v1/health", status=429) == "slow_down"
    source = env.source()
    await env.call(source, "GET", "/v1/devices")                 # nobody else pays for it
    assert await env.call(None, "GET", "/v1/devices", status=401) == "unauthorized"


@pytest.mark.parametrize("end", ["replaced", "deleted", "policy", "shutdown"])
async def test_phone_that_never_reads_does_not_keep_the_connection(env, end):
    source = env.source()
    phone = await env.pair(source)
    for _ in range(2):
        await env.send(source, *[env.build(source, phone, text="x" * 11000) for _ in range(50)])
    _reader, writer = await raw_ws(env, phone)
    conn = env.service.connections[phone.device]
    transport = env.runner.server.connections
    await until(lambda: any(p.transport.get_write_buffer_size() > 60000 for p in transport))
    stuck = next(p.transport for p in transport if p.transport.get_write_buffer_size() > 60000)
    begin = time.monotonic()
    if end == "replaced":
        other = await raw_ws(env, phone)
    elif end == "deleted":
        await env.call(source, "DELETE", f"/v1/devices/{phone.device}")
    elif end == "policy":
        env.service.close(conn, 1008)
    else:
        await env.runner.cleanup()
    await until(lambda: stuck.is_closing() and stuck.get_write_buffer_size() == 0, 8)
    assert time.monotonic() - begin < 7
    if end == "replaced":
        assert env.service.connections[phone.device] is not conn
        other[1].close()
    writer.close()


@pytest.mark.parametrize("delete", [False, True])
async def test_unfinished_frame_with_endless_continuations(env, delete):
    source = env.source()
    phone = await env.pair(source)
    _reader, writer = await raw_ws(env, phone)
    writer.write(b"\x01\x80" + bytes(4))
    ended = asyncio.create_task(until(lambda: not env.service.connections, 15))
    sent = 0
    try:
        while not ended.done():
            writer.write((b"\x00\x80" + bytes(4)) * 5000)
            await asyncio.wait_for(writer.drain(), 10)
            sent += 30000
            if delete and sent == 300000:
                await env.call(source, "DELETE", f"/v1/devices/{phone.device}")
            assert sent < 20_000_000
            await asyncio.sleep(0)
    except ConnectionError:
        pass
    await ended
    writer.close()


async def test_revoking_on_the_command_line_empties_the_log(env):
    source = env.source("two")
    phone = await env.pair(source)
    message = env.build(source, phone)
    await env.send(source, message)
    env.offset = 61
    env.service.tick()
    log = env.path + "-wal"
    assert os.path.getsize(log) == 0
    cli = store.Store(env.path)
    cli.revoke_source("two")
    cli.close()
    assert os.path.getsize(log) > 0
    env.offset = 130
    env.service.tick()
    assert os.path.getsize(log) == 0
