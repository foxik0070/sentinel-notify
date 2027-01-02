#!/usr/bin/env python3
"""A phone (what the Sentinel App does) for tests: pairs, receives, makes every check of PROTOCOL.md, confirms.

    fake_phone.py --state phone.json pair 'sentinel-notify:1?u=...' [--name Phone]     prints the fingerprint
    fake_phone.py --state phone.json listen          permanent connection, reconnects, prints what it would show
    fake_phone.py --state phone.json poll | status | unpair

As a library: Phone.pair(session, qr, name), then listen(session) or poll(session). Needs PyNaCl and aiohttp.
Not for production: the state file holds the private key in plain text.
"""
import argparse
import asyncio
import json
import os
import random
import sys
import time

import aiohttp

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wire

REPLACED, GONE = 4000, 4001


class ApiError(Exception):
    def __init__(self, status, error, retry_after=None):
        super().__init__(f"{status} {error}")
        self.status, self.error, self.retry_after = status, error, retry_after


class Phone:
    def __init__(self, url, sign_public, private, instance="", clock=time.time):
        self.url, self.sign_public, self.private, self.instance = url, sign_public, private, instance
        self.clock = clock
        self.device = self.key = None
        self.seen = {}            # message id -> exp; kept until then
        self.shown = {}           # event -> {"iat", "content"}: the notifications on the screen
        self.refused = []         # reasons, one for every message; the app shows their number in the settings
        self.refused_ids = {}     # what was counted already: it comes again until it expires
        self.repeated = 0         # good messages that came again (the service did not learn that we have it)
        self.state = None         # the last {"t":"state"} frame
        self.paired = False

    @property
    def fingerprint(self):
        return wire.fingerprint(self.sign_public, bytes(self.private.public_key))

    @classmethod
    async def pair(cls, session, qr, name="Phone", private=None, clock=time.time):
        q = wire.parse_qr(qr)
        local = q["url"].startswith(("http://127.0.0.1:", "http://[::1]:"))
        if not q["url"].startswith("https://") and not local:
            raise ValueError("the service must use https")
        phone = cls(q["url"], q["sign_public"], private or wire.PrivateKey.generate(), q["name"], clock)
        answer = await phone.call(session, "POST", "/v1/pair",
                                  {"code": q["code"], "public_key": wire.b64(bytes(phone.private.public_key)),
                                   "name": name})
        phone.device, phone.key, phone.paired = answer["device"], answer["key"], True
        return phone

    def headers(self):
        return {"Authorization": f"Bearer {self.key}"} if self.key else {}

    async def call(self, session, method, path, body=None):
        async with session.request(method, self.url + path, json=body, headers=self.headers()) as r:
            try:
                answer = await r.json(content_type=None)
            except ValueError:
                answer = {}
            if r.status != 200:
                raise ApiError(r.status, answer.get("error"), r.headers.get("Retry-After"))
            return answer

    def receive(self, head, box):
        """Checks a message and shows it. Returns its id for the ack, or None when it was refused."""
        now = self.clock()
        self.seen = {i: s for i, s in self.seen.items() if s > now}
        try:
            h, content = wire.open_message(self.private, self.sign_public, self.device, head, box, now)
        except wire.Refused as e:
            try:
                ident = str(json.loads(head)["id"])
            except (ValueError, KeyError, TypeError):
                ident = str(head)
            if ident not in self.refused_ids:
                self.refused_ids[ident] = True
                self.refused.append(e.reason)
            return None
        if h["id"] in self.seen:       # not shown again, only confirmed again: the first ack did not arrive
            self.repeated += 1
        else:
            self.seen[h["id"]] = h["exp"]
            old = self.shown.get(h["event"])
            if old is None or old["iat"] <= h["iat"]:
                self.shown[h["event"]] = {"iat": h["iat"], "content": content}
                self.on_show(h, content)
        return h["id"]

    def on_show(self, head, content):
        pass

    def on_state(self, frame):
        pass

    def connect(self, session):
        return session.ws_connect(self.url + "/v1/ws", headers=self.headers(), max_msg_size=64 * 1024)

    async def handle(self, ws):
        """Serves one connection until it closes; returns the close code."""
        async for msg in ws:
            if msg.type != aiohttp.WSMsgType.TEXT:
                continue
            frame = json.loads(msg.data)
            if frame.get("t") == "msg":
                ident = self.receive(frame.get("head"), frame.get("box"))
                if ident:
                    await ws.send_json({"t": "ack", "id": ident})
            elif frame.get("t") == "state":
                self.state = frame
                self.on_state(frame)
        return ws.close_code

    async def listen(self, session, on_change=lambda: None):
        """Permanent connection. Ends only when the pairing is gone ('gone', 'unauthorized') or somebody with the
        same key took the connection over ('replaced'): the app waits at least 5 minutes or until it is opened."""
        delay = 1
        while True:
            try:
                async with self.connect(session) as ws:
                    delay = 1
                    code = await self.handle(ws)
                on_change()
                if code == GONE:
                    self.paired = False
                    return "gone"
                if code == REPLACED:
                    return "replaced"
            except aiohttp.WSServerHandshakeError as e:
                if e.status == 401:
                    return "unauthorized"
            except (aiohttp.ClientError, OSError):
                pass
            await asyncio.sleep(delay * random.uniform(0.5, 1.5))
            delay = min(delay * 2, 60)

    async def poll(self, session):
        """The same without a permanent connection. Returns the number of confirmed messages."""
        done = 0
        for m in (await self.call(session, "GET", "/v1/messages"))["messages"]:
            ident = self.receive(m.get("head"), m.get("box"))
            if ident:
                await self.call(session, "POST", "/v1/ack", {"id": ident})
                done += 1
        return done

    async def status(self, session):
        return await self.call(session, "GET", "/v1/device")

    async def unpair(self, session):
        await self.call(session, "DELETE", "/v1/device")
        self.paired = False

    def save(self, path):
        data = {"url": self.url, "sign_public": wire.b64(self.sign_public), "private": wire.b64(bytes(self.private)),
                "instance": self.instance, "device": self.device, "key": self.key, "seen": self.seen,
                "shown": self.shown, "refused": self.refused, "refused_ids": self.refused_ids, "repeated": self.repeated, "paired": self.paired}
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(data, f, indent=1, ensure_ascii=False)

    @classmethod
    def load(cls, path):
        with open(path) as f:
            d = json.load(f)
        p = cls(d["url"], wire.unb64(d["sign_public"]), wire.PrivateKey(wire.unb64(d["private"])), d["instance"])
        for field in ("device", "key", "seen", "shown", "refused", "refused_ids", "repeated", "paired"):
            setattr(p, field, d[field])
        return p


async def run(a):
    async with aiohttp.ClientSession() as session:
        if a.cmd == "pair":
            phone = await Phone.pair(session, a.qr, a.name)
            print(f"{phone.device} {phone.instance}: {phone.fingerprint}")
            phone.save(a.state)
            return
        phone = Phone.load(a.state)
        if not phone.paired:
            sys.exit("not paired")
        phone.on_show = lambda h, c: (print(json.dumps({"event": h["event"], "urgent": h.get("urgent"), **c},
                                                       ensure_ascii=False), flush=True), phone.save(a.state))
        phone.on_state = lambda f: print(json.dumps(f), flush=True)
        try:
            if a.cmd == "listen":
                print("ended:", await phone.listen(session, lambda: phone.save(a.state)))
            elif a.cmd == "poll":
                print("confirmed:", await phone.poll(session))
            elif a.cmd == "status":
                print(json.dumps(await phone.status(session), ensure_ascii=False))
                print("refused messages:", len(phone.refused))
            elif a.cmd == "unpair":
                await phone.unpair(session)
        finally:
            phone.save(a.state)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--state", required=True)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("pair")
    c.add_argument("qr")
    c.add_argument("--name", default="Phone")
    for name in ("listen", "poll", "status", "unpair"):
        sub.add_parser(name)
    try:
        asyncio.run(run(p.parse_args()))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
