"""All data in one SQLite file. Of keys and pairing codes only SHA-256 is stored.

The calls are short and run directly in the event loop. The administrator's command opens the same file from another
process; the service notices by `external_change()`.
"""
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import shutil
import sqlite3
import time
from base64 import urlsafe_b64encode
from collections import Counter
from contextlib import contextmanager

PAIRING_TTL = 600
PENDING_TTL = 1800
MAX_PAIRINGS = 5
MAX_DEVICES = 50
MAX_WAITING = 500
CLEAN_PORTION = 500
CLOCK_SKEW = 300          # how far ahead the clock of a source may be
FIRST_ALIVE = 3600        # a source that has not reported for this long since it was added is silent
MIN_FREE = 100 * 2 ** 20  # below this no new messages are taken
HOUR = 3600
STATS_KEEP = 8 * 86400    # hourly numbers older than this are deleted
# Upper bounds of the delivery delay in seconds: only the number of messages under each one is kept.
DELAYS = (1, 2, 5, 10, 30, 60, 120, 300, 600, 1800, 3600, 6 * 3600, 86400, 7 * 86400)

SCHEMA = """
CREATE TABLE sources (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, hash BLOB NOT NULL, created INTEGER NOT NULL,
    alive_at INTEGER, alive_next INTEGER, silent INTEGER NOT NULL DEFAULT 0, since INTEGER NOT NULL);
CREATE TABLE pairings (
    id TEXT PRIMARY KEY, source TEXT NOT NULL REFERENCES sources ON DELETE CASCADE, hash BLOB NOT NULL UNIQUE,
    expires INTEGER NOT NULL);
CREATE TABLE devices (
    id TEXT PRIMARY KEY, source TEXT NOT NULL REFERENCES sources ON DELETE CASCADE, pairing TEXT NOT NULL,
    hash BLOB NOT NULL, name TEXT NOT NULL, public_key BLOB NOT NULL, state TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE messages (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, device TEXT NOT NULL REFERENCES devices ON DELETE CASCADE, id TEXT NOT NULL,
    event TEXT NOT NULL, iat INTEGER NOT NULL, exp INTEGER NOT NULL, urgent INTEGER NOT NULL, head TEXT NOT NULL,
    box BLOB NOT NULL, UNIQUE (device, id), UNIQUE (device, event));
CREATE INDEX pairings_source ON pairings (source);
CREATE INDEX devices_source ON devices (source);
CREATE INDEX messages_queue ON messages (device, seq);
CREATE INDEX messages_exp ON messages (exp);
PRAGMA user_version = 3;
"""
SCHEMA_VERSION = 3
# Added later and only added: the version stays, so the database opens in the older program too.
NETWORKS = ("CREATE TABLE IF NOT EXISTS source_networks ("
            "source TEXT PRIMARY KEY REFERENCES sources ON DELETE CASCADE, networks TEXT NOT NULL)")
ADDITIONS = (NETWORKS,
             # Totals for the administrator: no identities, only numbers.
             "CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL)",
             "CREATE INDEX IF NOT EXISTS messages_urgent ON messages (device, urgent, seq)",
             # Statistics for the source: numbers for a phone and an hour, nothing about single messages. `what` is
             # "d<n>" (delivered within DELAYS[n]), "d" (delivered, delay unknown), "expired", "dropped" or "refused";
             # `device` is '' for requests made with the key of the source.
             "CREATE TABLE IF NOT EXISTS stats (source TEXT NOT NULL REFERENCES sources ON DELETE CASCADE, "
             "device TEXT NOT NULL, hour INTEGER NOT NULL, what TEXT NOT NULL, n INTEGER NOT NULL, "
             "worst INTEGER NOT NULL, PRIMARY KEY (source, device, hour, what))",
             "CREATE INDEX IF NOT EXISTS stats_hour ON stats (hour)",
             "CREATE TABLE IF NOT EXISTS seen (device TEXT PRIMARY KEY REFERENCES devices ON DELETE CASCADE, "
             "at INTEGER NOT NULL)")
# A change an older program cannot live with: raise SCHEMA_VERSION and put here, under the old version, the statements
# that bring the database up by one. The older program then refuses to start.
MIGRATIONS = {}

KEY = re.compile(r"(src|dev)_([0-9a-f]{16})_([A-Za-z0-9_-]{43})", re.ASCII)
NO_HASH = bytes(32)


class Conflict(Exception):
    pass


class NotFound(Exception):
    pass


def digest(secret):
    return hashlib.sha256(secret.encode()).digest()


def new_secret(size=32):
    return urlsafe_b64encode(secrets.token_bytes(size)).decode().rstrip("=")


class Store:
    def __init__(self, path):
        self.directory = os.path.dirname(os.path.abspath(path))
        self.db = sqlite3.connect(path, isolation_level=None, timeout=5)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode = WAL")
        self.db.execute("PRAGMA synchronous = NORMAL")
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.execute("PRAGMA secure_delete = ON")
        with self.tx():
            version = self.one("PRAGMA user_version")[0]
            if version == 0:
                for statement in SCHEMA.split(";\n"):
                    self.db.execute(statement)
            else:
                self._migrate(version)
            for statement in ADDITIONS:
                self.db.execute(statement)
            # When the service took a waiting message; an older program leaves it empty.
            if "taken" not in [r["name"] for r in self.all("PRAGMA table_info(messages)")]:
                self.db.execute("ALTER TABLE messages ADD COLUMN taken INTEGER")
        self._version = self.one("PRAGMA data_version")[0]
        self._written = -1

    def _migrate(self, version):
        """Inside tx(): a failure leaves the database as it was."""
        found = version
        while version != SCHEMA_VERSION and version in MIGRATIONS:
            for statement in MIGRATIONS[version]:
                self.db.execute(statement)
            version += 1
            self.db.execute(f"PRAGMA user_version = {int(version)}")
        if version != SCHEMA_VERSION:
            raise RuntimeError(f"the database has version {found}, this program knows {SCHEMA_VERSION}")

    def count(self, name, number=1):
        """Inside tx()."""
        if number:
            self.db.execute("INSERT INTO counters (name, value) VALUES (?, ?) "
                            "ON CONFLICT (name) DO UPDATE SET value = value + excluded.value", (name, number))

    def counters(self):
        return {r["name"]: r["value"] for r in self.all("SELECT name, value FROM counters")}

    def record(self, source, device, what, now, n=1, worst=0):
        """Inside tx()."""
        self.db.execute("INSERT INTO stats VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (source, device, hour, what) "
                        "DO UPDATE SET n = n + excluded.n, worst = max(worst, excluded.worst)",
                        (source, device, now - now % HOUR, what, n, worst))

    def refused(self, ident, now, n):
        """Inside tx(). `ident` is the id of a source or of a phone whose requests were refused."""
        device = self.one("SELECT source FROM devices WHERE id = ?", ident)
        if device:
            self.record(device["source"], ident, "refused", now, n)
        elif self.one("SELECT 1 FROM sources WHERE id = ?", ident):
            self.record(ident, "", "refused", now, n)

    def saw(self, device, now):
        """The phone is connected or has just read its messages."""
        with self.tx():
            self.db.execute("INSERT INTO seen SELECT id, ? FROM devices WHERE id = ? "
                            "ON CONFLICT (device) DO UPDATE SET at = excluded.at", (now, device))

    def statistics(self, source, now):
        """(active phones with their last connection and waiting messages, rows of the last 7 days) of one source."""
        phones = self.all("SELECT id, (SELECT at FROM seen WHERE device = devices.id) AS seen, "
                          "(SELECT count(*) FROM messages WHERE device = devices.id AND exp > ?) AS waiting "
                          "FROM devices WHERE source = ? AND state = 'active' ORDER BY created, id", now, source)
        rows = self.all("SELECT device, hour, what, n, worst FROM stats WHERE source = ? AND hour > ? ORDER BY hour",
                        source, now - now % HOUR - 7 * 86400)
        return phones, rows

    def truncate_wal(self):
        """What was deleted stays readable in the write-ahead log until the log is emptied. Does nothing when nothing was
        written; another reader (a backup) is not waited for."""
        if self._written == self.db.total_changes:
            return
        self.db.execute("PRAGMA busy_timeout = 0")
        try:
            if self.one("PRAGMA wal_checkpoint(TRUNCATE)")[0] == 0:
                self._written = self.db.total_changes
        except sqlite3.OperationalError:
            pass
        finally:
            self.db.execute("PRAGMA busy_timeout = 5000")

    def writable(self):
        """A real write, and room for more: pages freed inside the database count as room."""
        try:
            free = shutil.disk_usage(self.directory).free
            free += self.one("PRAGMA freelist_count")[0] * self.one("PRAGMA page_size")[0]
            if free < MIN_FREE:
                return False
            with self.tx():
                self.db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        except (OSError, sqlite3.Error):
            return False
        return True

    def close(self):
        self.db.close()

    @contextmanager
    def tx(self, durable=False):
        """durable: after the end it is on the disk even when the power fails. It waits for the disk, so it is used only
        where somebody is told that the data is safe."""
        if durable:
            self.db.execute("PRAGMA synchronous = FULL")
        try:
            self.db.execute("BEGIN IMMEDIATE")
            yield
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise
        finally:
            if durable:
                self.db.execute("PRAGMA synchronous = NORMAL")

    def one(self, sql, *args):
        return self.db.execute(sql, args).fetchone()

    def all(self, sql, *args):
        return self.db.execute(sql, args).fetchall()

    def external_change(self):
        """True when another process wrote to the database since the last call."""
        old, self._version = self._version, self.one("PRAGMA data_version")[0]
        if old != self._version:
            self._written = -1        # the log now holds what the other one deleted
        return old != self._version

    # Keys
    def authenticate(self, key, now):
        """Returns ("src" | "dev", row) or None. The comparison takes the same time for an unknown id."""
        m = KEY.fullmatch(key)
        if m is None:
            return None
        kind, ident, secret = m.groups()
        row = self.one(f"SELECT * FROM {'sources' if kind == 'src' else 'devices'} WHERE id = ?", ident)
        same = hmac.compare_digest(digest(secret), row["hash"] if row else NO_HASH)
        if not same or row is None or (kind == "dev" and self._stale(row, now)):
            return None
        return kind, row

    @staticmethod
    def _stale(device, now):
        return device["state"] == "pending" and device["created"] + PENDING_TTL <= now

    # Sources (the administrator's command)
    def add_source(self, name, now, networks=()):
        ident, secret = secrets.token_hex(8), new_secret()
        try:
            with self.tx():
                self.db.execute("INSERT INTO sources (id, name, hash, created, since) VALUES (?, ?, ?, ?, ?)",
                                (ident, name, digest(secret), now, now))
                self._write_networks(ident, networks)
        except sqlite3.IntegrityError:
            raise Conflict from None
        return f"src_{ident}_{secret}"

    def _write_networks(self, source, networks):
        self.db.execute("DELETE FROM source_networks WHERE source = ?", (source,))
        if networks:
            self.db.execute("INSERT INTO source_networks VALUES (?, ?)", (source, ",".join(map(str, networks))))

    def set_networks(self, source, networks):
        """The networks the key of the source works from; none = from anywhere."""
        with self.tx():
            self._write_networks(source, networks)

    def networks(self, source):
        row = self.one("SELECT networks FROM source_networks WHERE source = ?", source)
        return [ipaddress.ip_network(n) for n in row["networks"].split(",")] if row else []

    def rotate_key(self, name):
        """A new key for the source; its phones and waiting messages stay. Open pairings were made with the old key and
        end with it. Returns (id, key), or None."""
        source = self.find_source(name)
        if source is None:
            return None
        secret = new_secret()
        with self.tx(durable=True):
            self.db.execute("UPDATE sources SET hash = ? WHERE id = ?", (digest(secret), source))
            self.db.execute("DELETE FROM pairings WHERE source = ?", (source,))
        return source, f"src_{source}_{secret}"

    def all_devices(self):
        return self.all("SELECT d.id, d.name, d.state, d.created, s.name AS source, "
                        "(SELECT count(*) FROM messages WHERE device = d.id) AS waiting "
                        "FROM devices d JOIN sources s ON s.id = d.source ORDER BY s.name, d.created, d.id")

    def find_source(self, name):
        """The id of the source with this name or id, or None."""
        row = self.one("SELECT id FROM sources WHERE name = ? OR id = ?", name, name)
        return row and row["id"]

    def sources(self):
        return self.all("SELECT *, (SELECT count(*) FROM devices WHERE source = sources.id) AS devices, "
                        "(SELECT networks FROM source_networks WHERE source = sources.id) AS networks "
                        "FROM sources ORDER BY name")

    def rename_source(self, name, new):
        """A new name for the source; its key and phones stay. Returns its id, or None."""
        source = self.find_source(name)
        if source is None:
            return None
        try:
            with self.tx():
                self.db.execute("UPDATE sources SET name = ? WHERE id = ?", (new, source))
        except sqlite3.IntegrityError:
            raise Conflict from None
        return source

    def revoke_source(self, name):
        """Stops the key at once, then deletes in portions: the running service waits for every transaction."""
        source = self.find_source(name)
        if source is None:
            return None
        with self.tx():
            self.db.execute("UPDATE sources SET hash = ? WHERE id = ?", (NO_HASH, source))
            self.db.execute("DELETE FROM pairings WHERE source = ?", (source,))
        for d in self.all("SELECT id FROM devices WHERE source = ?", source):
            self.delete_device(d["id"])
            time.sleep(0.01)
        with self.tx():
            self.db.execute("DELETE FROM sources WHERE id = ?", (source,))
        return source

    # Sign of life
    def alive(self, source, seconds, now):
        """Returns True when the source was silent until now."""
        with self.tx():
            silent = self.one("SELECT silent FROM sources WHERE id = ?", source)["silent"]
            self.db.execute("UPDATE sources SET alive_at = ?, alive_next = ?, silent = 0, "
                            "since = CASE silent WHEN 1 THEN ? ELSE since END WHERE id = ?", (now, seconds, now, source))
        return bool(silent)

    def newly_silent(self, started, now):
        """Marks the sources whose sign of life is late by more than a half. Time before `started` does not count:
        while the service was down, nobody could report."""
        late = [r["id"] for r in self.all(
            "SELECT id FROM sources WHERE silent = 0 AND (max(alive_at, ?) + alive_next * 1.5 < ? "
            "OR alive_at IS NULL AND max(created, ?) + ? < ?)", started, now, started, FIRST_ALIVE, now)]
        if late:
            with self.tx():
                self.db.executemany("UPDATE sources SET silent = 1, since = coalesce(alive_at, created) WHERE id = ?", [(i,) for i in late])
        return late

    # Pairing
    def open_pairing(self, source, now):
        code, ident = new_secret(16), secrets.token_hex(8)
        with self.tx():
            self.db.execute("DELETE FROM pairings WHERE expires <= ?", (now,))
            if (self.one("SELECT count(*) FROM pairings WHERE source = ?", source)[0] >= MAX_PAIRINGS
                    or self._devices_full(source, now)):
                raise Conflict
            self.db.execute("INSERT INTO pairings (id, source, hash, expires) VALUES (?, ?, ?, ?)",
                            (ident, source, digest(code), now + PAIRING_TTL))
        return {"pairing": ident, "code": code, "expires": now + PAIRING_TTL}

    def _devices_full(self, source, now):
        return self.one("SELECT count(*) FROM devices WHERE source = ? AND (state = 'active' OR created > ?)",
                        source, now - PENDING_TTL)[0] >= MAX_DEVICES

    def pair(self, code, public_key, name, now):
        ident, secret = secrets.token_hex(8), new_secret()
        with self.tx():
            # Looked up by its hash, so the time of the lookup says nothing about the code.
            pairing = self.one("SELECT * FROM pairings WHERE hash = ? AND expires > ?", digest(code), now)
            if pairing is None:
                raise NotFound
            if self._devices_full(pairing["source"], now):
                raise Conflict
            self.db.execute("DELETE FROM pairings WHERE id = ?", (pairing["id"],))
            self.db.execute("INSERT INTO devices (id, source, pairing, hash, name, public_key, state, created) "
                            "VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)",
                            (ident, pairing["source"], pairing["id"], digest(secret), name, public_key, now))
        return {"device": ident, "key": f"dev_{ident}_{secret}"}

    # Devices
    def device(self, ident, now, source=None):
        """The device, or None when it does not exist, has expired or belongs to another source."""
        row = self.one("SELECT * FROM devices WHERE id = ?", ident)
        if row is None or self._stale(row, now) or (source is not None and row["source"] != source):
            return None
        return row

    def devices(self, source, now):
        return self.all("SELECT * FROM devices WHERE source = ? AND (state = 'active' OR created > ?) ORDER BY created, id",
                        source, now - PENDING_TTL)

    def confirm(self, device):
        with self.tx():
            self.db.execute("UPDATE devices SET state = 'active' WHERE id = ?", (device,))

    def delete_device(self, device):
        with self.tx():
            self.db.execute("DELETE FROM stats WHERE device = ?", (device,))
            self.db.execute("DELETE FROM devices WHERE id = ?", (device,))

    def source_state(self, source):
        row = self.one("SELECT silent, since FROM sources WHERE id = ?", source)
        return {"source": "silent" if row["silent"] else "ok", "since": row["since"]}

    # Messages
    def add_message(self, device, head, head_text, box, now):
        """Inside tx(). Returns True when the message was stored, False when it was not: it waits already, a newer one of
        the same event does, or it is not urgent and only urgent ones fill the queue."""
        ident, event = head["id"], head["event"]
        if self.one("SELECT 1 FROM messages WHERE device = ? AND (id = ? OR (event = ? AND iat > ?))",
                    device, ident, event, head["iat"]):
            return False
        self.db.execute("DELETE FROM messages WHERE device = ? AND event = ?", (device, event))
        # A full queue makes room before the new one comes in: what the source is told to be stored really is.
        over = self.one("SELECT count(*) FROM messages WHERE device = ?", device)[0] + 1 - MAX_WAITING
        if over > 0:
            source = self.one("SELECT source FROM devices WHERE id = ?", device)["source"]
            if not head["urgent"] and not self.one("SELECT 1 FROM messages WHERE device = ? AND urgent = 0", device):
                self.count("dropped")
                self.record(source, device, "dropped", now)
                return False
            old = self.db.execute("DELETE FROM messages WHERE seq IN (SELECT seq FROM messages "
                                  "WHERE device = ? ORDER BY urgent, seq LIMIT ?)", (device, over)).rowcount
            self.count("dropped", old)
            self.record(source, device, "dropped", now, old)
        self.db.execute("INSERT INTO messages (device, id, event, iat, exp, urgent, head, box, taken) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (device, ident, event, head["iat"], head["exp"], int(head["urgent"]), head_text, box, now))
        self.count("accepted")
        return True

    def next_message(self, device, sent, now):
        """The next waiting message: urgent ones first, else in the order they came. `sent` remembers how far the reader
        got in each of the two, start with {}."""
        for urgent in (1, 0):
            row = self.one("SELECT seq, head, box FROM messages WHERE device = ? AND urgent = ? AND seq > ? AND exp > ? "
                           "ORDER BY seq LIMIT 1", device, urgent, sent.get(urgent, 0), now)
            if row:
                sent[urgent] = row["seq"]
                return row
        return None

    def ack(self, device, ident, now):
        """The phone has the message. False when it does not wait any more."""
        with self.tx():
            row = self.one("SELECT m.seq, m.taken, d.source FROM messages m JOIN devices d ON d.id = m.device "
                           "WHERE m.device = ? AND m.id = ?", device, ident)
            if row is None:
                return False
            self.db.execute("DELETE FROM messages WHERE seq = ?", (row["seq"],))
            what, delay = "d", 0
            if row["taken"] is not None:
                delay = max(0, now - row["taken"])
                what = "d%d" % next((i for i, top in enumerate(DELAYS) if delay <= top), len(DELAYS) - 1)
            self.record(row["source"], device, what, now, worst=delay)
            return True

    # Housekeeping
    def clean(self, now):
        """Deletes a portion of what has expired. Returns the deleted pending devices, and whether more may be left."""
        # Looked for first: a write transaction every few seconds with nothing to do would only wear the disk.
        if not self.one("SELECT EXISTS (SELECT 1 FROM messages WHERE exp <= ?) "
                        "OR EXISTS (SELECT 1 FROM pairings WHERE expires <= ?) "
                        "OR EXISTS (SELECT 1 FROM devices WHERE state = 'pending' AND created <= ?) "
                        "OR EXISTS (SELECT 1 FROM stats WHERE hour < ?)",
                        now, now, now - PENDING_TTL, now - STATS_KEEP)[0]:
            return [], False
        with self.tx():
            rows = self.all("SELECT m.seq, m.device, d.source FROM messages m JOIN devices d ON d.id = m.device "
                            "WHERE m.exp <= ? LIMIT ?", now, CLEAN_PORTION)
            self.db.executemany("DELETE FROM messages WHERE seq = ?", [(r["seq"],) for r in rows])
            old = len(rows)
            self.count("expired", old)
            for (source, device), n in Counter((r["source"], r["device"]) for r in rows).items():
                self.record(source, device, "expired", now, n)
            self.db.execute("DELETE FROM stats WHERE hour < ?", (now - STATS_KEEP,))
            self.db.execute("DELETE FROM pairings WHERE expires <= ?", (now,))
            gone = [r["id"] for r in self.all("SELECT id FROM devices WHERE state = 'pending' AND created <= ?",
                                              now - PENDING_TTL)]
            self.db.executemany("DELETE FROM devices WHERE id = ?", [(i,) for i in gone])
            self.db.executemany("DELETE FROM stats WHERE device = ?", [(i,) for i in gone])
        return gone, old == CLEAN_PORTION
