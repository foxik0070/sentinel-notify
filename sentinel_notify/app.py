"""The HTTP and WebSocket side of PROTOCOL.md."""
import asyncio
import ipaddress
import json
import logging
import os
import random
import re
import shutil
import sqlite3
import time
from collections import Counter
from base64 import urlsafe_b64decode, urlsafe_b64encode

from aiohttp import WSMsgType, web, web_response

from .config import Config
from .limits import Limiter, client_address, client_ip, within
from .logs import audit
from .store import (CLOCK_SKEW, DELAYS, HOUR, MIN_FREE, STATS_KEEP, Conflict, Full, NotFound,
                    copy_database)

log = logging.getLogger("sentinel_notify")
# The Server header: without the versions of Python and aiohttp. Set here and not per response, so that it also
# covers the answers aiohttp itself gives to a broken request.
web_response.SERVER_SOFTWARE = "sentinel-notify"

SMALL_BODY = 8 * 1024
BIG_BODY = 2 * 1024 * 1024
BODY_TIMEOUT = 30
READ_TIMEOUT = 120         # for a phone that reads all waiting messages at once
MAX_READERS = 2
MAX_BATCH = 50
MAX_HEAD = 1024
MAX_BOX = 16 * 1024
MAX_AGE = 7 * 86400
KEY_LIMIT, ADDRESS_LIMIT, HEALTH_LIMIT = 120, 10, 60
WRONG_KEY_DELAY = 1.0
# Requests without a valid key that are being held at once, over all addresses: many addresses could otherwise pile
# up sleeping handlers, or slow bodies of pairings.
MAX_WAITING_WRONG = 32
MAX_PAIRING_NOW = 16
# Of one address, and a pairing is a few hundred bytes: a few slow bodies must not take all the places for long.
MAX_PAIRING_ADDRESS = 2
PAIRING_TIMEOUT = 5
DISK_EVERY = 10
HEARTBEAT = 240
WS_BYTES = 1024 * 1024     # from a phone in a minute; 500 confirmations are 30 KB
CLOSE_TIMEOUT = 4
TICK = 10
TRUNCATE_EVERY = 60
SEEN_EVERY = 3600          # a phone that stays connected is noted as seen
LOCKED_TRIES = 3           # when another process holds the database
PAUSED_RETRY = 300
BACKUP_DELAY = 60

REPLACED, GONE = 4000, 4001
GOING_AWAY, POLICY, FAILED = 1001, 1008, 1011

HEX32 = re.compile(r"[0-9a-f]{32}", re.ASCII)
B64 = re.compile(r"[A-Za-z0-9_-]*", re.ASCII)
STATUS = {"bad_request": 400, "unauthorized": 401, "not_found": 404, "conflict": 409, "too_large": 413, "slow_down": 429, "internal": 500, "unavailable": 503}


class ApiError(Exception):
    def __init__(self, word, retry_after=None):
        super().__init__(word)
        self.word, self.retry_after = word, retry_after


def answer(data, status=200, headers=None):
    return web.json_response(data, status=status, headers={"Cache-Control": "no-store", **(headers or {})})


def ok():
    return answer({"ok": True})


def b64(data):
    return urlsafe_b64encode(data).decode().rstrip("=")


def unb64(text):
    """bytes, or None when the text is not base64url without padding in its only correct form."""
    if not isinstance(text, str) or len(text) % 4 == 1 or not B64.fullmatch(text):
        return None
    data = urlsafe_b64decode(text + "=" * (-len(text) % 4))
    return data if b64(data) == text else None


def is_int(value):
    return type(value) is int and 0 <= value < 2 ** 53


def parse_object(text):
    try:
        value = json.loads(text)
    except (ValueError, RecursionError):
        value = None
    if not isinstance(value, dict):
        raise ApiError("bad_request")
    return value


def dump(value):
    return json.dumps(value, separators=(",", ":"))


def msg_frame(row):
    return dump({"t": "msg", "head": row["head"], "box": b64(row["box"])})


class Connection:
    def __init__(self, ws):
        self.ws = ws
        self.wake = asyncio.Event()
        self.state_due = True
        self.code = None          # the close code, once the connection is to end
        self.receiver = None
        self.reason = b""         # the text of the close frame


def locked(error):
    return "locked" in str(error) or "busy" in str(error)


class Metered:
    """Stands before the protocol of aiohttp and counts the bytes of a phone. The reader of aiohttp says nothing about a
    frame that never ends, so endless empty parts of one would cost a whole core and no limit would see them."""

    def __init__(self, transport, mono, too_much):
        self.inner, self.mono, self.too_much = transport.get_protocol(), mono, too_much
        self.begin, self.bytes = mono(), 0
        transport.set_protocol(self)

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def data_received(self, data):
        if self.mono() - self.begin >= 60:
            self.begin, self.bytes = self.mono(), 0
        self.bytes += len(data)
        if self.bytes > WS_BYTES:
            self.too_much()          # and what still comes is thrown away
        else:
            self.inner.data_received(data)


class Service:
    def __init__(self, store, trusted_proxies, clock=time.time, mono=time.monotonic, config=None):
        self.store, self.trusted = store, trusted_proxies
        self.config = config or Config(auto_backups=0)      # no folder of its own without a configuration
        self.stopping, self.opening = False, 0
        self.bad_pairings = 0
        self.noted = set()             # (source, address) already written down by this process
        self.expired_said = set()      # sources whose expired key was said already, forgotten every SEEN_EVERY
        self.seen_noted = mono()
        self.clock = lambda: int(clock())
        self.started = self.clock()
        self.keys = Limiter(KEY_LIMIT, mono)
        self.addresses = Limiter(ADDRESS_LIMIT, mono)
        self.healths = Limiter(HEALTH_LIMIT, mono)
        self.connections = {}          # device id -> Connection
        self.sending = {}              # source id -> lock: one big body at a time
        self.reading = {}              # device id -> running GET /v1/messages
        self.refused = 0
        self.reasons = Counter()       # why requests were refused since the last line in the log
        self.over_limit = Counter()    # source or device id -> requests of its valid key over the limit
        self.not_allowed = Counter()   # source id -> its key came from an address it is not allowed from
        self.guessing = self.pairing = 0
        self.pairing_from = Counter()  # address -> pairing bodies being read
        self.disk_good, self.disk_checked = True, float("-inf")
        self.truncated = mono()
        self.mono = mono

    def app(self):
        app = web.Application(middlewares=[self.errors])
        app.router.add_get("/v1/health", self.health, allow_head=False)
        for method, path, who, handler in (
                ("POST", "/v1/pair", "anybody", self.pair),
                ("POST", "/v1/pairings", "src", self.pairings),
                ("DELETE", "/v1/pairings/{id}", "src", self.cancel_pairing),
                ("GET", "/v1/devices", "src", self.devices),
                ("POST", "/v1/devices/{id}/confirm", "src", self.confirm),
                ("DELETE", "/v1/devices/{id}", "src", self.delete_device),
                ("POST", "/v1/messages", "src", self.send),
                ("POST", "/v1/alive", "src", self.alive),
                ("GET", "/v1/stats", "src", self.statistics),
                ("GET", "/v1/ws", "dev", self.ws),
                ("GET", "/v1/messages", "dev", self.messages),
                ("POST", "/v1/ack", "dev", self.ack),
                ("GET", "/v1/device", "dev", self.own_device),
                ("DELETE", "/v1/device", "dev", self.disconnect),
                ("*", "/{path:.*}", "any key", self.nothing_here)):
            scope = None
            if who == "src":       # what a second key of a source needs for it
                scope = {"/v1/stats": "stats", "/v1/messages": "send", "/v1/alive": "send"}.get(path, "pair")
            app.router.add_route(method, path, self.only(who, handler, scope))
        app.cleanup_ctx.append(self.housekeeping)
        app.cleanup_ctx.append(self.backups)
        app.cleanup_ctx.append(self.metrics)
        app.on_shutdown.append(self.close_all)
        return app

    @web.middleware
    async def errors(self, request, handler):
        try:
            if "Content-Encoding" in request.headers:
                raise ApiError("bad_request")
            if self.stopping and request.method == "POST":      # refused whole, rather than cut in the middle
                raise ApiError("unavailable", 30)
            return await handler(request)
        except ApiError as e:
            headers = {"Retry-After": str(e.retry_after)} if e.retry_after else None
            return answer({"error": e.word}, STATUS[e.word], headers)
        except NotFound:
            return answer({"error": "not_found"}, 404)
        except Conflict:
            return answer({"error": "conflict"}, 409)
        except web.HTTPException:
            return answer({"error": "bad_request"}, 400)
        except (asyncio.CancelledError, ConnectionError):
            raise
        except sqlite3.OperationalError as e:
            if not locked(e):
                log.exception("request failed")
                return answer({"error": "internal"}, 500)
            return answer({"error": "slow_down"}, 429, {"Retry-After": "5"})
        except Exception:
            log.exception("request failed")
            return answer({"error": "internal"}, 500)

    def only(self, who, handler, scope=None):
        async def checked(request):
            row = await self.identify(request, who)
            if scope and row["scope"] is not None and scope not in row["scope"]:
                raise ApiError("unauthorized")
            return await handler(request, row)
        return checked

    def address(self, request):
        return client_address(request.remote, request.headers.getall("X-Forwarded-For", []), self.trusted)

    def allowed(self, request, source):
        """A source may be bound to addresses: its key, when it leaks, is then of no use elsewhere."""
        networks = self.store.networks(source)
        if not networks:
            return True
        address = client_ip(request.remote, request.headers.getall("X-Forwarded-For", []), self.trusted)
        if address is not None and within(address, networks):
            return True
        log.warning("source %s: its key was used from an address it is not allowed from", source)
        self.not_allowed[source] += 1
        return False

    async def identify(self, request, who):
        """The row of the source or the device the key belongs to; None without a key where `who` is anybody.
        A request with a valid key never pays for others from the same address."""
        header = request.headers.getall("Authorization", [])
        found = None
        if len(header) == 1 and header[0][:7].lower() == "bearer ":
            found = self.store.authenticate(header[0][7:].strip(), self.clock())
        if found and found[0] == "expired":
            if found[1]["id"] not in self.expired_said:
                self.expired_said.add(found[1]["id"])
                log.warning("source %s: its key has expired", found[1]["id"])
            found = None
        if found and found[0] == "src" and not self.allowed(request, found[1]["id"]):
            found = None      # like a wrong key, so the answer does not say that the key is good
        if found:
            kind, row = found
            wait = self.keys.hit(row["id"])
            if wait:
                self.over_limit[row["id"]] += 1
                raise ApiError("slow_down", wait)
            if who in ("src", "dev") and kind != who:
                raise ApiError("unauthorized")
            if kind == "src" and row["scope"] is None:
                self.seen_from(request, row["id"])
            return row
        wait = self.addresses.hit(self.address(request))
        if wait:
            self.refused += 1
            self.reasons["address limit"] += 1
            raise ApiError("slow_down", wait)
        if who == "anybody":
            return None
        self.refused += 1
        self.reasons["wrong or missing key"] += 1
        if self.guessing >= MAX_WAITING_WRONG:
            raise ApiError("slow_down", 1)
        self.guessing += 1
        try:
            await asyncio.sleep(WRONG_KEY_DELAY)
        finally:
            self.guessing -= 1
        raise ApiError("unauthorized")

    def seen_from(self, request, source):
        """Notes where the key of a source comes from; says when it is a network it has not come from before."""
        address = client_ip(request.remote, request.headers.getall("X-Forwarded-For", []), self.trusted)
        if address is None or address.is_loopback or (source, address) in self.noted:
            return
        if len(self.noted) >= 1000:
            self.noted.clear()
        net = ipaddress.ip_network((int(address), 24 if address.version == 4 else 64), strict=False)
        try:
            if self.store.note_address(source, str(address), str(net)):
                audit("source %s: its key was used from a network not seen before", source)
            self.noted.add((source, address))
        except sqlite3.Error:
            log.exception("the address of a source was not stored")

    @staticmethod
    async def body(request, limit=SMALL_BODY, timeout=None):
        if (request.content_length or 0) > limit:
            raise ApiError("too_large")

        async def read():
            data = bytearray()
            async for chunk in request.content.iter_any():
                data += chunk
                if len(data) > limit:
                    raise ApiError("too_large")
            return data
        try:
            data = await asyncio.wait_for(read(), timeout or BODY_TIMEOUT)
        except (asyncio.TimeoutError, web.RequestPayloadError):
            raise ApiError("bad_request") from None
        return parse_object(data)

    async def health(self, request):
        wait = self.healths.hit(self.address(request))
        if wait:
            raise ApiError("slow_down", wait)
        if not self.disk():
            raise ApiError("internal", 60)
        return ok()

    def disk(self):
        """Whether new data can still be written; looked up at most every 10 s."""
        if self.mono() - self.disk_checked >= DISK_EVERY:
            self.disk_checked, self.disk_good = self.mono(), self.store.writable()
            if not self.disk_good:
                log.warning("the database cannot be written or the disk is nearly full")
        return self.disk_good

    async def nothing_here(self, request, row):
        raise ApiError("not_found")

    # Source
    def not_paused(self, source):
        if self.store.options(source)["paused"]:
            raise ApiError("slow_down", PAUSED_RETRY)

    async def cancel_pairing(self, request, source):
        ident = request.match_info["id"]
        if not re.fullmatch("[0-9a-f]{16}", ident) or not self.store.delete_pairing(source["id"], ident):
            raise ApiError("not_found")
        audit("pairing cancelled: source %s, pairing %s", source["id"], ident)
        return ok()

    async def pairings(self, request, source):
        self.not_paused(source["id"])
        opened = self.store.open_pairing(source["id"], self.clock(), self.config.pairing_ttl)
        audit("pairing opened: source %s, pairing %s", source["id"], opened["pairing"])
        return answer(opened)

    async def devices(self, request, source):
        """Only what pairing needs; what the phone does is told only as the numbers of statistics()."""
        rows = self.store.devices(source["id"], self.clock())
        return answer({"devices": [{
            "id": d["id"], "name": d["name"], "public_key": b64(d["public_key"]), "state": d["state"],
            "pairing": d["pairing"]} for d in rows]})

    def own(self, request, source):
        device = self.store.device(request.match_info["id"], self.clock(), source["id"])
        if device is None:
            raise ApiError("not_found")
        return device["id"]

    async def confirm(self, request, source):
        device = self.own(request, source)
        self.store.confirm(device)
        audit("device confirmed: source %s, device %s", source["id"], device)
        self.state_changed(device)
        return ok()

    async def delete_device(self, request, source):
        device = self.own(request, source)
        self.store.delete_device(device)
        audit("device removed by its source: source %s, device %s", source["id"], device)
        self.drop(device)
        return ok()

    async def send(self, request, source):
        source = source["id"]
        self.not_paused(source)
        if not self.disk():        # nothing is taken, the source sends it again; reading and confirming still work
            raise ApiError("internal", 60)
        async with self.sending.setdefault(source, asyncio.Lock()):
            messages = (await self.body(request, BIG_BODY)).get("messages")
            if not isinstance(messages, list):
                raise ApiError("bad_request")
            if len(messages) > MAX_BATCH:
                raise ApiError("too_large")
            for attempt in range(1, LOCKED_TRIES + 1):
                try:
                    new, results = self.take(source, messages)
                    break
                except sqlite3.OperationalError as e:      # nothing was stored, the whole transaction goes again
                    if not locked(e) or attempt == LOCKED_TRIES:
                        raise
                    await asyncio.sleep(1)
        for device in new:
            if device in self.connections:
                self.connections[device].wake.set()
        return answer({"results": results})

    def take(self, source, messages):
        """Stores what is good of one request, all in one transaction."""
        now, new, results, used = self.clock(), set(), [], {}
        # The key may have been revoked while the body was coming.
        if self.store.one("SELECT 1 FROM sources WHERE id = ?", source) is None:
            raise ApiError("unauthorized")
        limits = {"quota": self.config.source_queue_mb * 2 ** 20, "used": used,
                  "most": self.store.options(source)["max_waiting"]}
        with self.store.tx(durable=True):
            for m in messages:
                ident = error = None
                try:
                    device, head, head_text, box = self.check_message(m, now)
                    ident = head["id"]
                    self.accept(source, device, head, head_text, box, now, new, limits)
                except ApiError as e:
                    error = e.word
                except Full:
                    error = "full"
                results.append({"id": ident or claimed_id(m), "ok": error is None, "error": error})
        return new, results

    @staticmethod
    def check_message(m, now):
        if not isinstance(m, dict) or not isinstance(m.get("device"), str):
            raise ApiError("bad_request")
        head_text, box = m.get("head"), m.get("box")
        if not isinstance(head_text, str) or not isinstance(box, str):
            raise ApiError("bad_request")
        try:
            if len(head_text.encode()) > MAX_HEAD:
                raise ApiError("bad_request")
        except UnicodeEncodeError:
            raise ApiError("bad_request") from None
        if len(box) > MAX_BOX * 4 // 3 + 2:
            raise ApiError("too_large")
        box, head = unb64(box), parse_object(head_text)
        good = (box and type(head.get("v")) is int and head["v"] == 1 and head.get("dev") == m["device"]
                and all(isinstance(head.get(k), str) and HEX32.fullmatch(head[k]) for k in ("id", "event"))
                and is_int(head.get("iat")) and is_int(head.get("exp")) and isinstance(head.get("urgent"), bool)
                and head["iat"] <= now + CLOCK_SKEW and now < head["exp"]
                and head["iat"] < head["exp"] <= head["iat"] + MAX_AGE)
        if not good:
            raise ApiError("bad_request")
        if len(box) > MAX_BOX:
            raise ApiError("too_large")
        return m["device"], head, head_text, box

    def accept(self, source, device, head, head_text, box, now, new, limits):
        try:
            row = self.store.device(device, now, source)
        except UnicodeEncodeError:
            row = None
        if row is None:
            raise ApiError("not_found")
        if row["state"] != "active":
            raise ApiError("conflict")
        if self.store.add_message(device, head, head_text, box, now, **limits):
            new.add(device)

    async def alive(self, request, source):
        source = source["id"]
        seconds = (await self.body(request)).get("next")
        if not is_int(seconds) or not 10 <= seconds <= 86400:
            raise ApiError("bad_request")
        if self.store.one("SELECT 1 FROM sources WHERE id = ?", source) is None:
            raise ApiError("unauthorized")
        if self.store.alive(source, seconds, self.clock()):
            self.source_changed(source)
        return ok()

    async def statistics(self, request, source):
        """Counts and times of the source's own phones; nothing about a single message."""
        now = self.clock()
        phones, rows = self.store.statistics(source["id"], now)
        day = now - now % HOUR - 86400
        windows, hours = {}, {}
        for r in rows:
            for key in {"", r["device"]}:
                for span in ("week", "day") if r["hour"] > day else ("week",):
                    total = windows.setdefault((key, span), [Counter(), 0])
                    total[0][r["what"]] += r["n"]
                    total[1] = max(total[1], r["worst"])
            if r["what"] != "refused":
                hours.setdefault(r["hour"], [0, 0])[r["what"] in ("expired", "dropped")] += r["n"]
        out = [{"id": p["id"], "connected": p["id"] in self.connections, "seen": p["seen"], "waiting": p["waiting"],
                **{span: summary(*windows.get((p["id"], span), (Counter(), 0))) for span in ("day", "week")}}
               for p in phones]
        return answer({"now": now, "kept_days": STATS_KEEP // 86400, "phones": out,
                       "total": {"connected": sum(p["connected"] for p in out), "waiting": sum(p["waiting"] for p in out),
                                 **{span: summary(*windows.get(("", span), (Counter(), 0))) for span in ("day", "week")}},
                       "hours": [[hour, *n] for hour, n in sorted(hours.items())]})

    # Phone
    async def pair(self, request, _):
        address = self.address(request)
        if self.pairing >= MAX_PAIRING_NOW or self.pairing_from[address] >= MAX_PAIRING_ADDRESS:
            raise ApiError("slow_down", 5)
        self.pairing += 1
        self.pairing_from[address] += 1
        try:
            data = await self.body(request, timeout=PAIRING_TIMEOUT)
        finally:
            self.pairing -= 1
            self.pairing_from[address] -= 1
            if not self.pairing_from[address]:
                del self.pairing_from[address]
        code, name, key = data.get("code"), data.get("name"), unb64(data.get("public_key"))
        if (not isinstance(code, str) or len(code) > 64 or not code.isascii() or key is None or len(key) != 32
                or not isinstance(name, str) or not 1 <= len(name) <= 64 or not name.isprintable()):
            raise ApiError("bad_request")
        try:
            paired = self.store.pair(code, key, name, self.clock())
        except NotFound:
            self.bad_pairings += 1
            raise
        row = self.store.one("SELECT source, pairing FROM devices WHERE id = ?", paired["device"])
        audit("device paired: source %s, device %s, pairing %s", row["source"], paired["device"], row["pairing"])
        return answer(paired)

    async def own_device(self, request, device):
        return answer({"state": device["state"], "name": device["name"], **self.store.source_state(device["source"])})

    async def disconnect(self, request, device):
        source, device = device["source"], device["id"]
        self.store.delete_device(device)
        audit("device removed by the phone: source %s, device %s", source, device)
        self.drop(device)
        return ok()

    async def messages(self, request, device):
        """Written one by one: 500 waiting messages would be 11 MB in memory."""
        device = device["id"]
        if self.reading.get(device, 0) >= MAX_READERS:
            raise ApiError("slow_down", 5)
        self.reading[device] = self.reading.get(device, 0) + 1
        response = web.StreamResponse(headers={"Content-Type": "application/json", "Cache-Control": "no-store"})
        self.saw(device)
        try:
            await response.prepare(request)
            await asyncio.wait_for(self.write_messages(device, response), READ_TIMEOUT)
        except asyncio.TimeoutError:
            if request.transport:
                request.transport.abort()
        finally:
            self.reading[device] -= 1
            if not self.reading[device]:
                del self.reading[device]
        return response

    async def write_messages(self, device, response):
        sent, separator = {}, '{"messages":['
        while True:
            row = self.store.next_message(device, sent, self.clock())
            if row is None:
                break
            await response.write((separator + dump({"head": row["head"], "box": b64(row["box"])})).encode())
            separator = ","
        await response.write(b"]}" if sent else b'{"messages":[]}')
        await response.write_eof()

    def take_ack(self, device, data):
        """The phone has the message. Nobody else is told. Returns False when it does not wait any more."""
        ident = data.get("id")
        if not isinstance(ident, str) or not HEX32.fullmatch(ident):
            raise ApiError("bad_request")
        return self.store.ack(device, ident, self.clock())

    async def ack(self, request, device):
        data = await self.body(request)
        if self.store.device(device["id"], self.clock()) is None:
            raise ApiError("unauthorized")
        self.take_ack(device["id"], data)
        return ok()

    async def ws(self, request, device):
        ident = device["id"]
        ws = web.WebSocketResponse(heartbeat=HEARTBEAT, autoping=False, max_msg_size=SMALL_BODY, compress=False, timeout=3)
        if not ws.can_prepare(request).ok:
            raise ApiError("bad_request")
        # A phone that connects again replaces its connection and is not counted.
        if ident not in self.connections and len(self.connections) + self.opening >= self.config.max_connections:
            raise ApiError("slow_down", 60)
        self.opening += 1
        try:
            await ws.prepare(request)
        finally:
            self.opening -= 1
        transport = request.transport
        if transport is None:
            return ws
        conn = Connection(ws)
        Metered(transport, self.mono, lambda: self.close(conn, POLICY))
        conn.receiver = asyncio.create_task(self.receive_loop(device, conn))
        sender = asyncio.create_task(self.send_loop(ident, conn))
        old, self.connections[ident] = self.connections.get(ident), conn
        if old:
            self.close(old, REPLACED)
        if self.store.device(ident, self.clock()) is None:      # deleted during the handshake
            self.drop(ident)
        self.saw(ident)
        try:
            await asyncio.wait({conn.receiver})
        finally:
            conn.receiver.cancel()
            sender.cancel()
            if self.connections.get(ident) is conn:
                del self.connections[ident]
            self.saw(ident)
            try:
                if conn.code:       # waits for the answer of the phone, so the code is not lost
                    await asyncio.wait_for(ws.close(code=conn.code, message=conn.reason), CLOSE_TIMEOUT)
            except asyncio.TimeoutError:
                pass
            finally:
                if transport.get_write_buffer_size():       # it does not read; without this it would stay open for good
                    transport.abort()
        return ws

    def saw(self, device):
        """Only a statistic: a failure to write it must not cost the connection."""
        try:
            self.store.saw(device, self.clock())
        except sqlite3.Error:
            log.exception("the time of a connection was not stored")

    async def receive_loop(self, device, conn):
        try:
            async for msg in conn.ws:
                try:
                    if msg.type in (WSMsgType.PING, WSMsgType.PONG):
                        # Not left to aiohttp: it would answer any number of them without letting anybody else run.
                        # An answer to our own ping comes once in 4 minutes.
                        if self.keys.hit(device["id"]):
                            self.over_limit[device["id"]] += 1
                            return self.close(conn, POLICY)
                        if msg.type is WSMsgType.PING:
                            await conn.ws.pong(msg.data)
                        continue
                    if msg.type is not WSMsgType.TEXT:
                        raise ApiError("bad_request")
                    frame = parse_object(msg.data)
                    if frame.get("t") != "ack":
                        raise ApiError("bad_request")
                    if not self.take_ack(device["id"], frame):
                        raise ApiError("not_found")
                except ApiError:
                    # A useful frame deletes a waiting message, so only the others need a limit.
                    if self.keys.hit(device["id"]):
                        self.over_limit[device["id"]] += 1
                        return self.close(conn, POLICY)      # a cancelled loop would still go through what has come
        except ConnectionError:
            pass
        except Exception:
            log.exception("receiving failed")
            self.close(conn, FAILED)

    async def send_loop(self, ident, conn):
        """The only place that writes to a connection. Reads from the database one by one, so a slow phone costs no
        memory and nothing is lost between the waiting messages and the new ones."""
        sent = {}
        try:
            while conn.code is None:
                conn.wake.clear()
                if conn.state_due:
                    conn.state_due = False
                    device = self.store.device(ident, self.clock())
                    if device is None:
                        self.drop(ident)
                        return
                    await conn.ws.send_str(dump({"t": "state", "device": device["state"], **self.store.source_state(device["source"])}))
                    continue
                row = self.store.next_message(ident, sent, self.clock())
                if row:
                    await conn.ws.send_str(msg_frame(row))
                    continue
                await conn.wake.wait()
        except ConnectionError:
            pass
        except Exception:
            log.exception("sending failed")
            self.close(conn, FAILED)

    # Connections
    @staticmethod
    def close(conn, code):
        """The handler of the connection sends the code: it must not read at the same time."""
        if conn.code is None:
            conn.code = code
            conn.receiver.cancel()

    def drop(self, device):
        """The device no longer exists."""
        conn = self.connections.pop(device, None)
        if conn:
            self.close(conn, GONE)

    def state_changed(self, device):
        conn = self.connections.get(device)
        if conn:
            conn.state_due = True
            conn.wake.set()

    def source_changed(self, source):
        if self.connections:
            for d in self.store.devices(source, self.clock()):
                self.state_changed(d["id"])

    async def close_all(self, app):
        self.stopping = True
        for conn in list(self.connections.values()):
            # Seconds to wait before connecting again, so the phones do not all come back at once.
            conn.reason = b"retry=%d" % random.randint(5, 60)
            self.close(conn, GOING_AWAY)

    # Housekeeping
    def tick(self):
        """Returns True when there is more to clean."""
        now = self.clock()
        gone, more = self.store.clean(now)
        for device in gone:
            self.drop(device)
        for source in self.store.newly_silent(self.started, now):
            self.source_changed(source)
        if self.store.external_change():      # a source was revoked by the administrator's command
            self.noted.clear()
            for device in list(self.connections):
                if self.store.device(device, now) is None:
                    self.drop(device)
        if self.mono() - self.seen_noted >= SEEN_EVERY:
            self.seen_noted = self.mono()
            self.expired_said.clear()
            for device in list(self.connections):
                self.saw(device)
        self.keys.prune()
        self.addresses.prune()
        self.healths.prune()
        self.sending = {s: lock for s, lock in self.sending.items() if lock.locked()}
        if self.mono() - self.truncated >= TRUNCATE_EVERY and not more:
            self.truncated = self.mono()
            self.store.truncate_wal()
        return more

    def report_refused(self):
        """One line for those without a valid key and one for valid keys over their limit, and the total into the
        database. Returns False when there was nothing to say."""
        total = self.refused + sum(self.over_limit.values())
        if not total and not self.bad_pairings:
            return False
        if self.refused:
            log.warning("%d requests without a valid key were refused (%s)", self.refused,
                        ", ".join(f"{why}: {n}" for why, n in self.reasons.most_common()))
        if self.over_limit:
            log.warning("requests over the limit of their key were refused: %s",
                        ", ".join(f"{ident}: {n}" for ident, n in self.over_limit.most_common(5)))
        bad, self.bad_pairings = self.bad_pairings, 0
        if bad:
            log.warning("%d attempts to pair with a wrong, used or expired code were refused", bad)
        by_key, elsewhere = self.over_limit + self.not_allowed, dict(self.not_allowed)
        self.refused = 0
        self.reasons.clear()
        self.over_limit.clear()
        self.not_allowed.clear()
        with self.store.tx():
            self.store.count("refused", total)
            self.store.count("pairing_refused", bad)
            for ident, n in elsewhere.items():
                self.store.elsewhere(ident, self.clock(), n)
            for ident, n in by_key.items():
                self.store.refused(ident, self.clock(), n)
        return True

    # Backups and numbers for a monitor
    async def backup_if_due(self):
        """One copy a day, without the waiting messages, into data_dir/backups; the newest `auto_backups` stay."""
        database = self.config.database
        folder = os.path.join(self.config.data_dir, "backups")
        os.makedirs(folder, mode=0o700, exist_ok=True)
        now = self.clock()
        name = time.strftime("auto-%Y%m%d.db", time.localtime(now))
        if os.path.exists(os.path.join(folder, name)):
            return
        # The copy holds everything at first; it must not take the room of new messages.
        if shutil.disk_usage(folder).free < 2 * os.path.getsize(database) + MIN_FREE:
            log.warning("not enough free space for the automatic backup")
            return
        part = os.path.join(folder, name + ".part")
        try:
            await asyncio.to_thread(copy_database, database, part, False)
            os.replace(part, os.path.join(folder, name))
        finally:
            if os.path.exists(part):
                os.remove(part)
        self.store.mark_backup(now)
        kept = sorted(n for n in os.listdir(folder) if re.fullmatch(r"auto-[0-9]{8}[.]db", n))
        for old in kept[:-self.config.auto_backups]:
            os.remove(os.path.join(folder, old))

    async def backups(self, app):
        async def loop():
            await asyncio.sleep(BACKUP_DELAY)
            while True:
                try:
                    await self.backup_if_due()
                except Exception:
                    log.exception("the automatic backup failed")
                await asyncio.sleep(HOUR)
        task = asyncio.create_task(loop()) if self.config.auto_backups else None
        yield
        if task:
            task.cancel()

    def numbers(self):
        """Sums only: no names and no ids."""
        totals = self.store.counters()
        one = lambda sql: self.store.one(sql)[0]
        out = {"sources": one("SELECT count(*) FROM sources"),
               "sources_silent": one("SELECT count(*) FROM sources WHERE silent"),
               "phones": one("SELECT count(*) FROM devices WHERE state = 'active'"),
               "phones_connected": len(self.connections),
               "messages_waiting": one("SELECT count(*) FROM messages"),
               "disk_free_bytes": shutil.disk_usage(self.store.directory).free}
        for name in ("accepted", "dropped", "expired", "expired_urgent", "refused", "pairing_refused"):
            out[name + "_total"] = totals.get(name, 0)
        return "".join(f"sentinel_notify_{k} {v}\n" for k, v in out.items())

    async def metrics(self, app):
        """Prometheus text on its own port of the loopback only; off unless metrics_port is set."""
        runner = None
        if self.config.metrics_port:
            async def get(request):
                return web.Response(text=self.numbers())
            server = web.Application()
            server.router.add_get("/metrics", get)
            runner = web.AppRunner(server, access_log=None)
            await runner.setup()
            await web.TCPSite(runner, "127.0.0.1", self.config.metrics_port).start()
        yield
        if runner:
            await runner.cleanup()

    async def housekeeping(self, app):
        async def loop():
            minute = 0
            while True:
                more = False
                try:
                    more = self.tick()
                except Exception:
                    log.exception("housekeeping failed")
                if more:
                    await asyncio.sleep(0.2)
                    continue
                minute += TICK
                if minute >= 60:
                    try:
                        if self.report_refused():
                            minute = 0
                    except Exception:
                        log.exception("housekeeping failed")
                await asyncio.sleep(TICK)
        task = asyncio.create_task(loop())
        yield
        task.cancel()


def summary(numbers, worst):
    """One phone or all of them in one window. The median is the upper bound of the delay it falls under."""
    buckets = sorted((int(what[1:]), n) for what, n in numbers.items() if what[0] == "d" and what[1:].isdigit())
    timed, median, seen = sum(n for _, n in buckets), None, 0
    for i, n in buckets:
        seen += n
        if seen * 2 >= timed:
            median = min(DELAYS[i], worst)
            break
    return {"delivered": timed + numbers["d"], "expired": numbers["expired"], "dropped": numbers["dropped"],
            "refused": numbers["refused"], "median": median, "worst": worst if timed else None}


def claimed_id(m):
    """The id for the answer about a bad message, when it can be read at all."""
    try:
        ident = json.loads(m["head"])["id"]
    except (ValueError, RecursionError, KeyError, TypeError):
        return None
    return ident if isinstance(ident, str) and HEX32.fullmatch(ident) else None
