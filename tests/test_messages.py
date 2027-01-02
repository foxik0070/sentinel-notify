"""Sending, receiving, confirming, replacing, expiring."""
import asyncio
import json

import pytest
import wire
from helpers import Env, close_code, frame, head_of, until

from sentinel_notify import app as service_module


def changed(message, **kw):
    """The same message with other fields in the head (None removes one)."""
    head = {**head_of(message), **kw}
    return {**message, "head": json.dumps({k: v for k, v in head.items() if v is not None})}


async def paired(env):
    source = env.source()
    return source, await env.pair(source)


async def test_whole_way(env):
    source, phone = await paired(env)
    async with env.ws(phone) as ws:
        assert (await frame(ws))["t"] == "state"
        message = env.build(source, phone, title="Disk je plný", urgent=True)
        assert await env.send(source, message) == [{"id": head_of(message)["id"], "ok": True, "error": None}]
        got = await frame(ws)
        assert got == {"t": "msg", "head": message["head"], "box": message["box"]}
        ident = phone.receive(got["head"], got["box"])
        assert ident == head_of(message)["id"]
        assert next(iter(phone.shown.values()))["content"]["title"] == "Disk je plný"
        assert env.waiting() == 1
        await ws.send_json({"t": "ack", "id": ident})
        await until(lambda: env.waiting() == 0)


async def test_source_learns_nothing_about_the_phone(env):
    """One way only: whatever the phone does, every answer the source can get stays the same."""
    source, phone = await paired(env)
    message, event = env.build(source, phone), wire.new_id()

    async def everything():
        return (await env.call(source, "GET", "/v1/devices"),
                [r["ok"] for r in await env.send(source, message, env.build(source, phone, event=event))])
    before = await everything()
    assert set(before[0]["devices"][0]) == {"id", "name", "public_key", "state", "pairing"}
    async with env.ws(phone) as ws:
        await frame(ws)
        assert await everything() == before                       # connected, nothing taken over
        await phone.poll(env.http)
        assert await everything() == before                       # taken over
    env.offset = 3600
    assert await everything() == before
    for path in ("/v1/receipts", f"/v1/devices/{phone.device}"):
        assert await env.call(source, "GET", path, status=404) == "not_found"


async def test_taken_means_written_to_the_disk(env):
    source, phone = await paired(env)
    steps = []
    env.service.disk()                         # its own write, looked up once in a while
    env.store.db.set_trace_callback(steps.append)
    assert (await env.send(source, env.build(source, phone)))[0]["ok"]
    env.store.db.set_trace_callback(None)
    order = [next(i for i, s in enumerate(steps) if s.startswith(t)) for t in
             ("PRAGMA synchronous = FULL", "BEGIN", "INSERT INTO messages", "COMMIT", "PRAGMA synchronous = NORMAL")]
    assert order == sorted(order)
    assert env.store.one("PRAGMA synchronous")[0] == 1


async def test_full_disk_is_not_taken(env):
    source, phone = await paired(env)
    pages = env.store.one("PRAGMA page_count")[0]
    env.store.one(f"PRAGMA max_page_count = {pages}")
    big = [env.build(source, phone, text="x" * 15000) for _ in range(5)]
    assert await env.call(source, "POST", "/v1/messages", {"messages": big}, status=500) == "internal"
    assert env.waiting() == 0
    env.store.one("PRAGMA max_page_count = 100000")
    assert all(r["ok"] for r in await env.send(source, *big)) and env.waiting() == 5


async def test_missed_messages_come_in_order_after_reconnect(env):
    source, phone = await paired(env)
    sent = [env.build(source, phone, title=str(i)) for i in range(5)]
    await env.send(source, *sent[:3])
    for _ in range(2):                         # not confirmed: they come again
        async with env.ws(phone) as ws:
            await frame(ws)
            assert [(await frame(ws))["head"] for _ in range(3)] == [m["head"] for m in sent[:3]]
    async with env.ws(phone) as ws:
        await frame(ws)
        got = [await frame(ws) for _ in range(3)]
        await env.send(source, *sent[3:])
        got += [await frame(ws) for _ in range(2)]
        assert [g["head"] for g in got] == [m["head"] for m in sent]
        with pytest.raises(asyncio.TimeoutError):
            await frame(ws, timeout=0.2)       # nothing twice on one connection
    assert env.waiting() == 5


async def test_polling(env):
    source, phone = await paired(env)
    assert await env.call(phone, "GET", "/v1/messages") == {"messages": []}
    sent = [env.build(source, phone, title=str(i)) for i in range(3)]
    await env.send(source, *sent)
    assert [m["head"] for m in (await env.call(phone, "GET", "/v1/messages"))["messages"]] == [m["head"] for m in sent]
    assert await phone.poll(env.http) == 3 and len(phone.shown) == 3
    assert await env.call(phone, "GET", "/v1/messages") == {"messages": []}
    ident = head_of(sent[0])["id"]
    assert await env.call(phone, "POST", "/v1/ack", {"id": ident}) == {"ok": True}      # once more does no harm
    for bad in ({}, {"id": None}, {"id": 5}, {"id": ident.upper()}, {"id": ident[:-1]}, {"id": [ident]}):
        assert await env.call(phone, "POST", "/v1/ack", bad, status=400) == "bad_request"


async def test_one_phone_cannot_confirm_for_another(env):
    source, phone = await paired(env)
    other = await env.pair(source, "Other")
    message = env.build(source, phone)
    await env.send(source, message)
    await env.call(other, "POST", "/v1/ack", {"id": head_of(message)["id"]})
    assert (await env.call(other, "GET", "/v1/messages"))["messages"] == []
    assert len((await env.call(phone, "GET", "/v1/messages"))["messages"]) == 1


async def test_repeated_id(env):
    source, phone = await paired(env)
    message = env.build(source, phone)
    for _ in range(2):
        assert (await env.send(source, message, message))[1]["ok"]
    assert env.waiting() == 1
    await phone.poll(env.http)
    assert (await env.send(source, message))[0]["ok"]            # the phone has it already: it comes once more
    assert await phone.poll(env.http) == 1 and env.waiting() == 0
    assert len(phone.shown) == 1 and phone.repeated == 1         # and is not shown again


async def test_new_message_replaces_the_event(env):
    source, phone = await paired(env)
    event = wire.new_id()
    finding = env.build(source, phone, event=event, title="Finding", urgent=True)
    other = env.build(source, phone, title="Other")
    env.offset = 1
    resolved = env.build(source, phone, event=event, kind="resolved", title="Resolved")
    await env.send(source, finding, other)
    await env.send(source, resolved)
    waiting = (await env.call(phone, "GET", "/v1/messages"))["messages"]
    assert [m["head"] for m in waiting] == [other["head"], resolved["head"]]
    # A repeated request with the replaced message must not bring it back
    assert (await env.send(source, finding))[0]["ok"]
    assert env.waiting() == 2
    await phone.poll(env.http)
    # Not even when the newer one is on the phone already
    await env.send(source, finding)
    await phone.poll(env.http)
    assert sorted(s["content"]["title"] for s in phone.shown.values()) == ["Other", "Resolved"]


async def test_older_message_of_an_event_that_arrives_late(env):
    source, phone = await paired(env)
    event = wire.new_id()
    old = env.build(source, phone, event=event)
    env.offset = 5
    new = env.build(source, phone, event=event)
    await env.send(source, new)
    assert (await env.send(source, old))[0]["ok"]
    assert [m["head"] for m in (await env.call(phone, "GET", "/v1/messages"))["messages"]] == [new["head"]]


async def test_replaced_while_the_phone_takes_it_over(env):
    source, phone = await paired(env)
    event = wire.new_id()
    async with env.ws(phone) as ws:
        await frame(ws)
        await env.send(source, env.build(source, phone, event=event, title="1"))
        first = await frame(ws)
        await env.send(source, env.build(source, phone, event=event, title="2"))
        second = await frame(ws)
        for f in (first, second):
            await ws.send_json({"t": "ack", "id": phone.receive(f["head"], f["box"])})
        await until(lambda: env.waiting() == 0)
    assert [s["content"]["title"] for s in phone.shown.values()] == ["2"]


async def test_expiry(env):
    source, phone = await paired(env)
    short, long = env.build(source, phone, ttl=60), env.build(source, phone, ttl=7 * 86400)
    await env.send(source, short, long)
    env.offset = 61
    assert [m["head"] for m in (await env.call(phone, "GET", "/v1/messages"))["messages"]] == [long["head"]]
    env.service.tick()
    assert env.waiting() == 1
    assert phone.receive(short["head"], short["box"]) is None and phone.refused == ["expired"]
    assert (await env.send(source, short))[0] == {"id": head_of(short)["id"], "ok": False, "error": "bad_request"}


async def test_pending_device_gets_nothing(env):
    source = env.source()
    phone = await env.pair(source, confirm=False)
    message = env.build(source, phone)
    assert (await env.send(source, message))[0]["error"] == "conflict"
    assert (await env.call(phone, "GET", "/v1/messages"))["messages"] == []
    await env.call(source, "POST", f"/v1/devices/{phone.device}/confirm", {})
    assert (await env.send(source, message))[0]["ok"]


BAD_HEADS = [{"v": 2}, {"v": True}, {"v": None}, {"id": "x"}, {"id": "A" * 32}, {"id": 5}, {"event": None}, {"event": "0" * 31},
             {"dev": "0" * 16}, {"dev": None}, {"iat": None}, {"iat": "1"}, {"iat": 1.5}, {"exp": True}, {"exp": -1},
             {"exp": 10 ** 30}, {"exp": 1}, {"urgent": 1}, {"urgent": None}, {"id": "\ud800" * 32}]


async def test_bad_heads(env):
    source, phone = await paired(env)
    good = env.build(source, phone)
    iat = head_of(good)["iat"]
    heads = [*BAD_HEADS, {"exp": iat + 7 * 86400 + 1}, {"iat": iat + 400, "exp": iat + 500}, {"exp": iat}]
    messages = [changed(good, **h) for h in heads]
    messages += [{**good, "head": h} for h in ("", "[]", "{", "null", "[" * 1000, '{"v":1}', good["head"] + " " * 1024, 5, None,
                                               good["head"][:-1] + ',"x":"\ud800"}')]
    messages += [{**good, "box": b} for b in ("", "=", "a b", "A", "AB", "é", 5, None)]
    messages += [5, None, [], {}, {"device": good["device"]}, {**good, "device": 5}]
    env.service.keys.limit = 1000
    for m in messages:
        answer, = await env.send(source, m)
        assert not answer["ok"] and answer["error"] == "bad_request", m
    answers = await env.send(source, messages[0], good, messages[1])      # a bad one does not spoil the others
    assert [a["ok"] for a in answers] == [False, True, False]
    assert env.waiting() == 1


async def test_unknown_fields_are_ignored(env):
    source, phone = await paired(env)
    message = {**changed(env.build(source, phone), extra=[1]), "extra": 1}
    assert (await env.send(source, message))[0]["ok"]


async def test_sizes(env):
    source, phone = await paired(env)
    biggest = env.build(source, phone, text="x" * 15100)
    assert (await env.send(source, biggest))[0]["ok"]
    for size, error in ((16384, None), (16385, "too_large"), (100000, "too_large")):
        m = changed({**biggest, "box": wire.b64(bytes([1]) * size)}, id=wire.new_id(), event=wire.new_id())
        assert (await env.send(source, m))[0]["error"] == error
    many = [env.build(source, phone) for _ in range(51)]
    assert await env.call(source, "POST", "/v1/messages", {"messages": many}, status=413) == "too_large"
    assert all(r["ok"] for r in await env.send(source, *many[:50]))
    assert await env.send(source) == []
    full = [env.build(source, phone, text="x" * 15100) for _ in range(50)]          # 50 of the largest fit in the body
    assert all(r["ok"] for r in await env.send(source, *full))
    for bad in ({}, {"messages": {}}, {"messages": None}):
        assert await env.call(source, "POST", "/v1/messages", bad, status=400) == "bad_request"


async def test_full_queue(env):
    source, phone = await paired(env)
    env.service.keys.limit = 1000

    async def send(count, **kw):
        messages = [env.build(source, phone, **kw) for _ in range(count)]
        for i in range(0, count, 50):
            assert all(r["ok"] and r["error"] is None for r in await env.send(source, *messages[i:i + 50]))
        return messages

    async def waiting():
        return [m["head"] for m in (await env.call(phone, "GET", "/v1/messages"))["messages"]]
    urgent, plain = await send(2, urgent=True), await send(498)
    extra = await send(1)                                        # the source sees no difference
    heads = [m["head"] for m in urgent + plain + extra]
    assert await waiting() == heads[:2] + heads[3:]              # the oldest plain one made room
    more = await send(498, urgent=True)
    assert await waiting() == [m["head"] for m in urgent + more]
    last = await send(1, urgent=True)                            # only urgent ones: the oldest makes room, once
    assert await waiting() == [m["head"] for m in urgent[1:] + more + last]
    await send(1)                                                # not urgent: not taken in, the urgent ones stay
    assert await waiting() == [m["head"] for m in urgent[1:] + more + last]


async def test_new_connection_closes_the_old_one(env):
    source, phone = await paired(env)
    async with env.ws(phone) as first:
        await frame(first)
        async with env.ws(phone) as second:
            await frame(second)
            assert await close_code(first) == 4000
            await env.send(source, env.build(source, phone))
            assert (await frame(second))["t"] == "msg"
            assert len(env.service.connections) == 1
    await until(lambda: not env.service.connections)


async def test_many_connections_of_one_phone_at_once(env):
    source, phone = await paired(env)
    all_ws = await asyncio.gather(*[env.http.ws_connect(env.url + "/v1/ws", headers=phone.headers()) for _ in range(20)])
    await env.send(source, env.build(source, phone))

    async def read(ws):
        messages = 0
        try:
            while (m := await ws.receive(timeout=1)).type.name == "TEXT":
                messages += json.loads(m.data)["t"] == "msg"
        except asyncio.TimeoutError:
            return 0, messages
        return int(ws.close_code), messages
    results = await asyncio.gather(*[read(ws) for ws in all_ws])
    assert sorted(code for code, _ in results) == [0] + [4000] * 19 and sum(n for _, n in results) == 1
    assert len(env.service.connections) == 1
    for ws in all_ws:
        await ws.close()


async def test_fifty_phones_and_concurrent_sending(env):
    source, other = env.source(), env.source("two")
    env.service.addresses.limit = env.service.keys.limit = 10000
    phones = [(s, await env.pair(s, f"{s.name} {i}")) for s in (source, other) for i in range(25)]
    listening = [asyncio.create_task(p.listen(env.http)) for _, p in phones]
    await until(lambda: len(env.service.connections) == 50)
    await asyncio.gather(*[env.send(s, *[env.build(x, p, title=x.name) for x, p in phones if x is s])
                           for s in (source, other) for _ in range(4)])
    await until(lambda: all(len(p.shown) == 4 for _, p in phones), timeout=20)
    for s, p in phones:
        assert {n["content"]["title"] for n in p.shown.values()} == {s.name} and not p.refused
    await until(lambda: env.waiting() == 0)
    for task in listening:
        task.cancel()


async def test_restart_with_waiting_messages(tmp_path):
    env = Env(tmp_path)
    await env.start()
    source, phone = await paired(env)
    sent = [env.build(source, phone, title=str(i)) for i in range(3)]
    await env.send(source, sent[0])
    async with env.ws(phone) as ws:
        await frame(ws)
        await frame(ws)
        await env.send(source, sent[1])
        stopping = asyncio.create_task(env.runner.cleanup())
        await frame(ws)
        assert await close_code(ws) == 1001              # the service says it is leaving
        await stopping
    await env.http.close()
    env.store.close()
    async with env:                                      # once more on the same port and file
        listening = asyncio.create_task(phone.listen(env.http))
        await until(lambda: len(phone.shown) == 2)
        await env.send(source, sent[2])
        await until(lambda: len(phone.shown) == 3)
        await until(lambda: env.waiting() == 0)
        assert phone.repeated == 0
        listening.cancel()


async def test_phone_reconnects_and_learns_it_was_deleted(env):
    source, phone = await paired(env)
    listening = asyncio.create_task(phone.listen(env.http))
    await until(lambda: env.service.connections)
    env.service.close(next(iter(env.service.connections.values())), 1001)
    await until(lambda: not env.service.connections)
    await until(lambda: env.service.connections, timeout=5)
    await env.call(source, "DELETE", f"/v1/devices/{phone.device}")
    assert await asyncio.wait_for(listening, 5) == "gone" and not phone.paired
    assert await phone.listen(env.http) == "unauthorized"


async def test_silent_source(env):
    source, phone = await paired(env)
    async with env.ws(phone) as ws:
        assert (await frame(ws))["source"] == "ok"
        env.offset = 3000
        env.service.tick()                                 # not reported yet, added within the hour: not silent
        env.offset = 0
        await env.call(source, "POST", "/v1/alive", {"next": 60})
        reported = int(env.now())
        env.offset = 89
        env.service.tick()
        assert (await phone.status(env.http))["source"] == "ok"
        env.offset = 93
        env.service.tick()
        state = await frame(ws)
        assert state["source"] == "silent" and abs(state["since"] - reported) <= 1 and state["device"] == "active"
        assert (await phone.status(env.http))["source"] == "silent"
        await env.call(source, "POST", "/v1/alive", {"next": 60})
        state = await frame(ws)
        assert state["source"] == "ok" and abs(state["since"] - env.now()) <= 2
        await env.call(source, "POST", "/v1/alive", {"next": 60})
        with pytest.raises(asyncio.TimeoutError):
            await frame(ws, timeout=0.2)                   # nothing new, nothing sent
    for bad in ({}, {"next": 0}, {"next": "60"}, {"next": 86401}, {"next": True}, {"next": 60.5}):
        assert await env.call(source, "POST", "/v1/alive", bad, status=400) == "bad_request"


async def test_downtime_of_the_service_is_not_silence_of_the_source(env):
    source, _ = await paired(env)
    await env.call(source, "POST", "/v1/alive", {"next": 60})
    env.offset = 1000
    env.service.started = int(env.now())
    env.service.tick()
    assert not env.store.sources()[0]["silent"]
    env.offset = 1000 + 92
    env.service.tick()
    assert env.store.sources()[0]["silent"]


async def test_unanswered_ping_closes_the_connection(env, monkeypatch):
    assert service_module.HEARTBEAT == 240
    monkeypatch.setattr(service_module, "HEARTBEAT", 0.4)
    _, phone = await paired(env)
    async with env.http.ws_connect(env.url + "/v1/ws", headers=phone.headers(), autoping=False) as ws:
        await frame(ws)
        assert (await ws.receive(timeout=2)).type.name == "PING"
        await until(lambda: not env.service.connections, timeout=3)
    async with env.ws(phone) as ws:                        # one that answers stays
        await frame(ws)
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(ws.receive(), 1.5)
        assert env.service.connections
