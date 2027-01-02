"""A running service on a free local port, with a clock the test can move, and both ends of the protocol."""
import asyncio
import ipaddress
import json
import time

import aiohttp
import wire
from aiohttp import web
from fake_phone import Phone
from fake_source import Source

from sentinel_notify.__main__ import SERVER, listening_socket
from sentinel_notify.app import Service
from sentinel_notify.config import Config
from sentinel_notify.store import Store

LOOPBACK = [ipaddress.ip_network("127.0.0.1/32")]


class Env:
    def __init__(self, tmp_path, trusted=()):
        self.path = str(tmp_path / "notify.db")
        self.offset = 0
        self.trusted = list(trusted)
        self.port = 0

    def now(self):
        return time.time() + self.offset

    async def start(self):
        self.store = Store(self.path)
        self.service = Service(self.store, self.trusted, clock=self.now, mono=lambda: time.monotonic() + self.offset)
        self.runner = web.AppRunner(self.service.app(), **{**SERVER, "shutdown_timeout": 1})
        await self.runner.setup()
        site = web.SockSite(self.runner, listening_socket(Config(port=self.port)))
        await site.start()
        self.port = self.runner.addresses[0][1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.http = aiohttp.ClientSession()
        return self

    async def stop(self):
        await self.http.close()
        await self.runner.cleanup()
        self.store.close()

    async def __aenter__(self):
        return await self.start()

    async def __aexit__(self, *exc):
        await self.stop()

    def source(self, name="one"):
        return Source(self.url, self.store.add_source(name, int(self.now())), name=name)

    async def call(self, who, method, path, body=None, *, status=200, headers=None, data=None):
        """who: a key, a Source, a Phone or None. Checks the status, returns the answer."""
        key = getattr(who, "key", who)
        h = {"Authorization": f"Bearer {key}"} if key else {}
        async with self.http.request(method, self.url + path, json=body, data=data, headers={**h, **(headers or {})}) as r:
            answer = await r.json()
            assert r.status == status, (r.status, answer)
            self.retry_after = r.headers.get("Retry-After")
            if status != 200:
                assert set(answer) == {"error"}
                return answer["error"]
            return answer

    async def pair(self, source, name="Phone", confirm=True):
        p = await asyncio.to_thread(source.open_pairing)
        phone = await Phone.pair(self.http, p["qr"], name, clock=self.now)
        if confirm:
            d = next(d for d in await asyncio.to_thread(source.devices) if d["id"] == phone.device)
            assert source.fingerprint(d["public_key"]) == phone.fingerprint
            await asyncio.to_thread(source.confirm, d["id"], d["public_key"])
        return phone

    def build(self, source, phone, **kw):
        source.phones.setdefault(phone.device, wire.b64(bytes(phone.private.public_key)))
        return source.build(phone.device, now=self.now(), **kw)

    async def send(self, source, *messages):
        return (await self.call(source, "POST", "/v1/messages", {"messages": list(messages)}))["results"]

    def waiting(self, phone=None):
        """How many messages wait: looked up in the database, the service tells it to nobody."""
        return self.store.one("SELECT count(*) FROM messages WHERE device = ? OR ? IS NULL",
                              *[phone and phone.device] * 2)[0]

    def ws(self, phone):
        return self.http.ws_connect(self.url + "/v1/ws", headers=phone.headers(), autoping=True)


def head_of(message):
    return json.loads(message["head"])


async def frame(ws, timeout=3):
    return await ws.receive_json(timeout=timeout)


async def close_code(ws, timeout=3):
    while True:
        m = await ws.receive(timeout=timeout)
        if m.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.CLOSING):
            return ws.close_code


async def until(check, timeout=3):
    end = time.monotonic() + timeout
    while not check():
        assert time.monotonic() < end, "did not happen in time"
        await asyncio.sleep(0.01)


__all__ = ["LOOPBACK", "Env", "close_code", "frame", "head_of", "until"]
