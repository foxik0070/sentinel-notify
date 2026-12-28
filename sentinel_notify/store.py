"""All data in one SQLite file. Of keys and pairing codes only SHA-256 is stored.

The calls are short and run directly in the event loop. The administrator's command opens the same file from another
process; the service notices by `external_change()`.
"""
import hashlib
import hmac
import re
import secrets
import sqlite3
import time
from base64 import urlsafe_b64encode
from contextlib import contextmanager

PAIRING_TTL = 600
PENDING_TTL = 1800
MAX_PAIRINGS = 5
MAX_DEVICES = 50
MAX_WAITING = 500
CLEAN_PORTION = 500
CLOCK_SKEW = 300          # how far ahead the clock of a source may be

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
            elif version != SCHEMA_VERSION:
                raise RuntimeError(f"the database has version {version}, this program knows {SCHEMA_VERSION}")
        self._version = self.one("PRAGMA data_version")[0]
        self._written = -1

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
    def add_source(self, name, now):
        ident, secret = secrets.token_hex(8), new_secret()
        try:
            with self.tx():
                self.db.execute("INSERT INTO sources (id, name, hash, created, since) VALUES (?, ?, ?, ?, ?)",
                                (ident, name, digest(secret), now, now))
        except sqlite3.IntegrityError:
            raise Conflict from None
        return f"src_{ident}_{secret}"

    def sources(self):
        return self.all("SELECT *, (SELECT count(*) FROM devices WHERE source = sources.id) AS devices "
                        "FROM sources ORDER BY name")

    def revoke_source(self, name):
        """Stops the key at once, then deletes in portions: the running service waits for every transaction."""
        row = self.one("SELECT id FROM sources WHERE name = ? OR id = ?", name, name)
        if row is None:
            return False
        source = row["id"]
        with self.tx():
            self.db.execute("UPDATE sources SET hash = ? WHERE id = ?", (NO_HASH, source))
            self.db.execute("DELETE FROM pairings WHERE source = ?", (source,))
        for d in self.all("SELECT id FROM devices WHERE source = ?", source):
            self.delete_device(d["id"])
            time.sleep(0.01)
        with self.tx():
            self.db.execute("DELETE FROM sources WHERE id = ?", (source,))
        return True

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
        late = [r["id"] for r in self.all("SELECT id FROM sources WHERE silent = 0 AND alive_next IS NOT NULL AND "
                                          "max(alive_at, ?) + alive_next * 1.5 < ?", started, now)]
        if late:
            with self.tx():
                self.db.executemany("UPDATE sources SET silent = 1, since = alive_at WHERE id = ?", [(i,) for i in late])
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
            self.db.execute("DELETE FROM devices WHERE id = ?", (device,))

    def source_state(self, source):
        row = self.one("SELECT silent, since FROM sources WHERE id = ?", source)
        return {"source": "silent" if row["silent"] else "ok", "since": row["since"]}

    # Messages
    def add_message(self, device, head, head_text, box):
        """Inside tx(). Returns True when the message was stored, False when it was not needed: it waits already, or a
        newer one of the same event does."""
        ident, event = head["id"], head["event"]
        if self.one("SELECT 1 FROM messages WHERE device = ? AND (id = ? OR (event = ? AND iat > ?))",
                    device, ident, event, head["iat"]):
            return False
        self.db.execute("DELETE FROM messages WHERE device = ? AND event = ?", (device, event))
        # A full queue makes room before the new one comes in: what the source is told to be stored really is.
        over = self.one("SELECT count(*) FROM messages WHERE device = ?", device)[0] + 1 - MAX_WAITING
        if over > 0:
            self.db.execute("DELETE FROM messages WHERE seq IN (SELECT seq FROM messages WHERE device = ? "
                            "ORDER BY urgent, seq LIMIT ?)", (device, over))
        self.db.execute("INSERT INTO messages (device, id, event, iat, exp, urgent, head, box) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (device, ident, event, head["iat"], head["exp"], int(head["urgent"]), head_text, box))
        return True

    def next_message(self, device, after, now):
        return self.one("SELECT seq, head, box FROM messages WHERE device = ? AND seq > ? AND exp > ? ORDER BY seq LIMIT 1",
                        device, after, now)

    def ack(self, device, ident):
        """The phone has the message. False when it does not wait any more."""
        with self.tx():
            return self.db.execute("DELETE FROM messages WHERE device = ? AND id = ?", (device, ident)).rowcount > 0

    # Housekeeping
    def clean(self, now):
        """Deletes a portion of what has expired. Returns the deleted pending devices, and whether more may be left."""
        with self.tx():
            old = self.db.execute("DELETE FROM messages WHERE seq IN (SELECT seq FROM messages WHERE exp <= ? LIMIT ?)",
                                  (now, CLEAN_PORTION)).rowcount
            self.db.execute("DELETE FROM pairings WHERE expires <= ?", (now,))
            gone = [r["id"] for r in self.all("SELECT id FROM devices WHERE state = 'pending' AND created <= ?",
                                              now - PENDING_TTL)]
            self.db.executemany("DELETE FROM devices WHERE id = ?", [(i,) for i in gone])
        return gone, old == CLEAN_PORTION
