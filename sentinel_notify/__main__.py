"""Run: python -m sentinel_notify serve | check-config | status | source add|from|list|rename|rotate|revoke
| device list|remove | backup FILE | restore FILE
(sentinel-notify --help, and --help of every command, lists the rest)."""
import argparse
import asyncio
import fcntl
import ipaddress
import json
import logging
import os
import shlex
import shutil
import socket
import sqlite3
import sys
import syslog
import tempfile
import time

from aiohttp import web

from . import __version__
from .app import Service
from .config import Config, ConfigError, exposed, load
from .logs import setup
from .store import (DAY, MIGRATIONS, PENDING_TTL, SCHEMA_VERSION, SCOPES, Conflict, Full, Store,
                    copy_database)

SOCKET_BUFFER = 64 * 1024
CONFIG_ERROR = 78            # EX_CONFIG: systemd does not start the service again
EXPIRY_WARNING = 14 * DAY
# Where systemd looks for the unit and its drop-ins, the first wins.
UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")

TEXTS = {
    "config": ("configuration error: {}", "chyba v nastavení: {}"),
    "config_ok": ("The configuration is correct: {}:{}, data in {}", "Nastavení je v pořádku: {}:{}, data v {}"),
    "exposed": ("warning: listening on {} without TLS; let only the proxy reach it, and put a proxy on another machine "
                "into trusted_proxies",
                "varování: naslouchá na {} bez TLS; pusťte k ní jen proxy a proxy na jiném stroji uveďte "
                "v trusted_proxies"),
    "no_data": ("the directory {} does not exist; start the service once, it creates it",
                "adresář {} neexistuje; spusťte jednou službu, vytvoří ho"),
    "root_owner": ("the directory {} belongs to root; it must belong to the user of the service",
                   "adresář {} patří rootovi; má patřit uživateli služby"),
    "denied": ("no access to {}; run the command as root (sudo)", "k {} není přístup; spusťte příkaz jako root (sudo)"),
    "database": ("the database cannot be used: {}", "databázi nejde použít: {}"),
    "locked": ("another process holds the database (a restore, another command or a second service); wait until it ends "
               "and run the command again, see systemctl status sentinel-notify",
               "databázi drží jiný proces (obnova, jiný příkaz nebo druhá služba); počkejte, až skončí, a spusťte "
               "příkaz znovu, viz systemctl status sentinel-notify"),
    "damaged": ("the database is damaged: {}\nStop the service and restore a backup: sentinel-notify restore FILE "
                "(the automatic ones are in {})",
                "databáze je poškozená: {}\nZastavte službu a obnovte zálohu: sentinel-notify restore SOUBOR "
                "(automatické jsou v {})"),
    "listen": ("cannot listen on {}:{}: {}", "na {}:{} nejde naslouchat: {}"),
    "bad_name": ("a name has 1 to 64 printable characters", "jméno má 1 až 64 tisknutelných znaků"),
    "exists": ("a source named {} already exists", "zdroj se jménem {} už existuje"),
    "added": ("This is the only time the key is shown. Put it into the settings of the Sentinel.",
              "Klíč se ukazuje jen teď. Vložte ho do nastavení Sentinelu."),
    "none": ("no sources", "žádné zdroje"),
    "header": ("NAME\tID\tCREATED\tPHONES\tLAST SIGN OF LIFE\tALLOWED FROM\tKEY ENDS\tREFUSED ELSEWHERE",
               "JMÉNO\tID\tVYTVOŘEN\tTELEFONY\tPOSLEDNÍ ZNÁMKA ŽIVOTA\tPOVOLENO Z\tKLÍČ PLATÍ DO\tODMÍTNUTO ODJINUD"),
    "anywhere": ("anywhere", "odkudkoli"),
    "bad_net": ("{} is not an address or a network", "{} není adresa ani síť"),
    "allowed": ("The key of {} now works from: {}", "Klíč zdroje {} teď funguje z: {}"),
    "never": ("never", "nikdy"),
    "ago_min": (" ({} min ago)", " (před {} min)"),
    "ago_hours": (" ({} h ago)", " (před {} h)"),
    "ago_days": (" ({} days ago)", " (před {} d)"),
    "renamed": ("The source {} is now called {}.", "Zdroj {} se teď jmenuje {}."),
    "silent": (" (silent)", " (mlčí)"),
    "unknown": ("there is no source {}", "zdroj {} neexistuje"),
    "revoked": ("The source {} was deleted with its phones and waiting messages.",
                "Zdroj {} byl smazán i s telefony a čekajícími zprávami."),
    "revoke_ask": ("Delete the source {}, its {} phones and waiting messages? [y/N] ",
                   "Smazat zdroj {}, jeho telefony ({}) a čekající zprávy? [a/N] "),
    "remove_ask": ("Delete the phone {} of the source {}? It has to be paired again. [y/N] ",
                   "Smazat telefon {} zdroje {}? Bude ho třeba spárovat znovu. [a/N] "),
    "restore_ask": ("Replace all sources, phones and messages with those of {}? [y/N] ",
                    "Nahradit všechny zdroje, telefony a zprávy těmi z {}? [a/N] "),
    "need_yes": ("not confirmed; add --yes to do it without a question",
                 "nepotvrzeno; bez dotazu to provede přepínač --yes"),
    "aborted": ("nothing was changed", "nic se nezměnilo"),
    "rotated": ("The old key of {} no longer works, its phones stay. Put the new key into the settings of the Sentinel; "
                "it is shown only this time.",
                "Starý klíč zdroje {} už neplatí, telefony zůstávají. Nový klíč vložte do nastavení Sentinelu; "
                "ukazuje se jen teď."),
    "no_devices": ("no phones", "žádné telefony"),
    "device_header": ("SOURCE\tID\tNAME\tSTATE\tPAIRED\tWAITING\tLAST SEEN",
                      "ZDROJ\tID\tJMÉNO\tSTAV\tSPÁROVÁN\tČEKÁ\tNAPOSLEDY"),
    "active": ("active", "potvrzený"),
    "pending": ("not confirmed", "nepotvrzený"),
    "no_device": ("there is no phone {}", "telefon {} neexistuje"),
    "removed": ("The phone {} was deleted.", "Telefon {} byl smazán."),
    "status": ("Sentinel Notify {}\nDatabase: {} MB, its log {} MB\nFree disk space: {} MB\n"
               "Sources: {}, phones: {}, waiting messages: {} (at most {} sources)",
               "Sentinel Notify {}\nDatabáze: {} MB, její žurnál {} MB\nVolné místo: {} MB\n"
               "Zdroje: {}, telefony: {}, čekající zprávy: {} (nejvýš {} zdrojů)"),
    "maintenance": ("Database version {}, integrity: {}, last backup: {}",
                    "Verze databáze {}, kontrola: {}, poslední záloha: {}"),
    "sound": ("ok", "v pořádku"),
    "broken": ("DAMAGED", "POŠKOZENÁ"),
    "losses": ("Of the expired messages {} were urgent; {} pairing attempts with a bad code",
               "Z vypršelých zpráv bylo {} naléhavých; {} pokusů o párování se špatným kódem"),
    "ending": ("Keys that end within 14 days or have ended: {}", "Klíče, které do 14 dnů skončí nebo skončily: {}"),
    "unwritable": ("the database cannot be written or the disk is nearly full",
                   "do databáze nejde zapisovat nebo je disk téměř plný"),
    "paused_mark": (" (paused)", " (pozastaven)"),
    "paused": ("The source {} is paused: nothing new is taken from it until: sentinel-notify source resume",
               "Zdroj {} je pozastaven: nic nového se od něj nebere, dokud nespustíte: sentinel-notify source resume"),
    "resumed": ("The source {} sends again.", "Zdroj {} zase posílá."),
    "expires": ("The key of {} works until {}.", "Klíč zdroje {} platí do {}."),
    "endless": ("The key of {} has no end.", "Klíč zdroje {} platí bez omezení."),
    "too_many": ("there are {} sources already, the most allowed (max_sources)",
                 "zdrojů je už {}, víc není povoleno (max_sources)"),
    "bind": ("Bind the key to the address of that Sentinel, so a leaked one is of no use elsewhere: "
             "sentinel-notify source from \"{}\" ADDRESS (or source add --from)",
             "Svažte klíč s adresou toho Sentinelu, uniklý pak jinde nepomůže: "
             "sentinel-notify source from \"{}\" ADRESA (nebo source add --from)"),
    "unbound": ("warning: the key of {} works from anywhere", "varování: klíč zdroje {} funguje odkudkoli"),
    "last_address": ("It was last used from {0}. To allow only that: sentinel-notify source from \"{1}\" {0}",
                     "Naposledy byl použit z {0}. Povolit jen tuto adresu: sentinel-notify source from \"{1}\" {0}"),
    "second_key": ("A second key of {} that may only: {}. It is shown only this time and replaces the one before.",
                   "Druhý klíč zdroje {}, který smí jen: {}. Ukazuje se jen teď a nahrazuje předchozí."),
    "second_gone": ("The second key of {} no longer works.", "Druhý klíč zdroje {} už neplatí."),
    "bad_scope": ("the scope is a list of: {}", "rozsah je seznam z: {}"),
    "bad_age": ("{} is not a number of days (such as 90d)", "{} není počet dnů (například 90d)"),
    "one_of": ("give the id of a phone, or --unseen 90d", "zadejte ID telefonu, nebo --unseen 90d"),
    "unseen_none": ("no phone has been away that long", "žádný telefon nebyl pryč tak dlouho"),
    "unseen_ask": ("Delete these {} phones? They have to be paired again. [y/N] ",
                   "Smazat tyto telefony ({})? Bude je třeba spárovat znovu. [a/N] "),
    "no_pending": ("nothing is being paired", "nic se právě nepáruje"),
    "pending_header": ("SOURCE\tKIND\tID\tNAME\tENDS", "ZDROJ\tCO\tID\tJMÉNO\tKONČÍ"),
    "code": ("open code", "otevřený kód"),
    "unconfirmed": ("phone to confirm", "telefon k potvrzení"),
    "encrypt": ("The copy holds the names of the phones. Encrypt it before it leaves this machine: "
                "gpg --symmetric {0} && rm {0}",
                "Kopie obsahuje jména telefonů. Než opustí tento stroj, zašifrujte ji: gpg --symmetric {0} && rm {0}"),
    "compare": ("The backup is {} days old: {} sources, {} phones, {} waiting messages.\n"
                "Now: {} sources, {} phones, {} waiting messages.",
                "Záloha je stará {} dnů: {} zdrojů, {} telefonů, {} čekajících zpráv.\n"
                "Teď: {} zdrojů, {} telefonů, {} čekajících zpráv."),
    "lost": ("Sources that will be gone: {}", "Zdroje, které zmizí: {}"),
    "now_unreadable": ("The backup is {} days old: {} sources, {} phones, {} waiting messages. The present database "
                       "cannot be read.",
                       "Záloha je stará {} dnů: {} zdrojů, {} telefonů, {} čekajících zpráv. Současnou databázi "
                       "nejde přečíst."),
    "closed_unit": ("warning: listening on {}, but the systemd unit allows only this machine; add IPAddressAllow "
                    "with the address of the proxy (systemctl edit sentinel-notify)",
                    "varování: naslouchá na {}, ale jednotka systemd pouští jen tento stroj; doplňte IPAddressAllow "
                    "s adresou proxy (systemctl edit sentinel-notify)"),
    "proxies": ("Trusted proxies: {}", "Důvěryhodné proxy: {}"),

    "totals": ("Since counting began: {} messages accepted, {} dropped by a full queue, {} expired, {} requests refused",
               "Od začátku počítání: {} zpráv přijato, {} zahozeno plnou frontou, {} vypršelo, {} požadavků odmítnuto"),
    "quiet": ("Silent sources: {}", "Mlčící zdroje: {}"),
    "never_alive": ("Never reported: {}", "Nikdy se neozvaly: {}"),
    "backed_up": ("The database was copied to {}. Keep it for administrators only.",
                  "Databáze je zkopírovaná do {}. Uchovávejte ji jen pro správce."),
    "file": ("cannot use the file {}: {}", "soubor {} nejde použít: {}"),
    "not_backup": ("{} is not a usable backup of this program: {}", "{} není použitelná záloha tohoto programu: {}"),
    "running": ("the service is running; stop it first: systemctl stop sentinel-notify",
                "služba běží; nejdřív ji zastavte: systemctl stop sentinel-notify"),
    "restored": ("The database was restored from {}. Start the service; delete again what was deleted after the backup.",
                 "Databáze je obnovená z {}. Spusťte službu; co bylo smazáno po záloze, smažte znovu."),
}


def t(name, *args):
    language = os.environ.get("LC_ALL") or os.environ.get("LC_MESSAGES") or os.environ.get("LANG") or ""
    return TEXTS[name][language.startswith("cs")].format(*args)


def fail(name, *args, code=1):
    print(f"sentinel-notify: {t(name, *args)}", file=sys.stderr)
    sys.exit(code)


def drop_privileges(cfg):
    """Never works as root: root becomes the owner of the data directory. Files made by root would stop the service."""
    try:
        owner = os.stat(cfg.data_dir)
    except FileNotFoundError:
        fail("no_data", cfg.data_dir)
    except PermissionError:
        fail("denied", cfg.data_dir)
    if os.geteuid() == 0:
        if owner.st_uid == 0:
            fail("root_owner", cfg.data_dir)
        os.setgroups([])
        os.setgid(owner.st_gid)
        os.setuid(owner.st_uid)
    os.umask(0o077)
    if not os.access(cfg.data_dir, os.W_OK | os.X_OK):
        fail("denied", cfg.data_dir)


def database_failed(cfg, e):
    if "locked" in str(e) or "busy" in str(e):
        fail("locked")
    if "malformed" in str(e) or "not a database" in str(e):
        fail("damaged", e, os.path.join(cfg.data_dir, "backups"), code=CONFIG_ERROR)
    fail("database", e)


def open_store(cfg):
    drop_privileges(cfg)
    try:
        return Store(cfg.database)
    except (sqlite3.Error, RuntimeError) as e:
        database_failed(cfg, e)


def when(seconds):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(seconds))


def journal(text):
    """The administrator's changes belong to the log of the service, but are made by another process."""
    syslog.openlog("sentinel-notify")
    syslog.syslog(syslog.LOG_INFO, text)


def age(seconds, now):
    minutes = max(0, int(now - seconds)) // 60
    if minutes < 120:
        return t("ago_min", minutes)
    return t("ago_hours", minutes // 60) if minutes < 48 * 60 else t("ago_days", minutes // (24 * 60))


def table(header, rows):
    """Aligned columns for a person; separated by tabs when the output goes to a program."""
    lines = [header.split("\t"), *([str(cell) for cell in row] for row in rows)]
    if not sys.stdout.isatty():
        for line in lines:
            print(*line, sep="\t")
        return
    widths = [max(len(line[i]) for line in lines) for i in range(len(lines[0]))]
    for line in lines:
        print("  ".join(cell.ljust(width) for cell, width in zip(line, widths)).rstrip())


def networks(values):
    out = []
    for text in ",".join(values).split(","):
        if text.strip():
            try:
                out.append(ipaddress.ip_network(text.strip()))
            except ValueError:
                fail("bad_net", text.strip())
    return out


def confirm(yes, question, *args):
    if yes:
        return
    if not sys.stdin.isatty():
        fail("need_yes")
    try:
        said = input(t(question, *args)).strip().lower()
    except (EOFError, KeyboardInterrupt):
        said = ""
    if said not in ("y", "yes", "a", "ano"):
        fail("aborted")


def days(text):
    number = text[:-1] if text.endswith("d") else text
    if not number.isdigit():
        fail("bad_age", text)
    return int(number)


def device(a, store):
    rows, now = store.all_devices(), int(time.time())
    if a.action == "list":
        source = None
        if a.source:
            source = store.find_source(a.source)
            if source is None:
                fail("unknown", a.source)
            rows = [d for d in rows if d["source_id"] == source]
        if a.pending:
            return pending(store, rows, source, now, a.json)
        if a.json:
            print(json.dumps([{"source": d["source"], "id": d["id"], "name": d["name"], "state": d["state"],
                               "paired": d["created"], "waiting": d["waiting"], "seen": d["seen"]} for d in rows],
                             ensure_ascii=False))
            return
        if not rows:
            print(t("no_devices"))
            return
        table(t("device_header"), [(d["source"], d["id"], d["name"], t(d["state"]), when(d["created"]), d["waiting"],
                                    when(d["seen"]) if d["seen"] else t("never")) for d in rows])
        return
    if (a.id is None) == (a.unseen is None):
        fail("one_of")
    if a.id is not None:
        found = [d for d in rows if d["id"] == a.id]
        if not found:
            fail("no_device", a.id)
        confirm(a.yes, "remove_ask", found[0]["name"], found[0]["source"])
    else:
        # A phone that was never seen counts from its pairing.
        before = now - days(a.unseen) * DAY
        found = [d for d in rows if (d["seen"] or d["created"]) < before]
        if not found:
            print(t("unseen_none"))
            return
        table(t("device_header"), [(d["source"], d["id"], d["name"], t(d["state"]), when(d["created"]), d["waiting"],
                                    when(d["seen"]) if d["seen"] else t("never")) for d in found])
        confirm(a.yes, "unseen_ask", len(found))
    for d in found:
        store.delete_device(d["id"])        # the running service notices and closes its connection
        journal(f"device removed by the administrator: device {d['id']}")
        print(t("removed", d["id"]))


def pending(store, devices, source, now, as_json):
    """Pairings that are under way: codes nobody has used and phones nobody has confirmed."""
    rows = [(p["source"], "code", p["id"], "", p["expires"]) for p in store.open_pairings(now)
            if source in (None, p["source_id"])]
    rows += [(d["source"], "unconfirmed", d["id"], d["name"], d["created"] + PENDING_TTL) for d in devices
             if d["state"] == "pending" and d["created"] + PENDING_TTL > now]
    if as_json:
        print(json.dumps([dict(zip(("source", "kind", "id", "name", "ends"), r)) for r in rows], ensure_ascii=False))
    elif not rows:
        print(t("no_pending"))
    else:
        table(t("pending_header"), [(s, t(kind), i, name, when(end)) for s, kind, i, name, end in rows])


def megabytes(path):
    try:
        return round(os.path.getsize(path) / 2 ** 20, 1)
    except OSError:
        return 0


def status(cfg, store, a):
    now, sources, totals = int(time.time()), store.sources(), store.counters()
    ending = [x["name"] for x in sources
              if (e := store.options(x["id"])["expires"]) is not None and e <= now + EXPIRY_WARNING]
    sound = store.quick_check()
    quiet = [x["name"] for x in sources if x["silent"] and x["alive_at"]]
    never = [x["name"] for x in sources if not x["alive_at"]]
    info = {"version": __version__, "database_mb": megabytes(cfg.database), "log_mb": megabytes(cfg.database + "-wal"),
            "free_mb": shutil.disk_usage(cfg.data_dir).free // 2 ** 20, "sources": len(sources),
            "max_sources": cfg.max_sources, "phones": sum(x["devices"] for x in sources),
            "waiting": store.one("SELECT count(*) FROM messages")[0],
            **{k: totals.get(k, 0) for k in ("accepted", "dropped", "expired", "expired_urgent", "refused",
                                             "pairing_refused")},
            "silent": quiet, "never_reported": never,
            "silent_without_phones": [x["name"] for x in sources if x["silent"] and not x["devices"]],
            "keys_ending": ending, "schema": SCHEMA_VERSION, "integrity": sound,
            "last_backup": store.last_backup(), "writable": store.writable()}
    # For a monitor: 0 all is well, 1 something to look at, 2 nothing new can be stored.
    silent = any(x["silent"] for x in sources)
    level = 2 if not (sound and info["writable"]) else 1 if silent or ending else 0
    if a.json:
        print(json.dumps(info, ensure_ascii=False))
    else:
        print(t("status", __version__, info["database_mb"], info["log_mb"], info["free_mb"], info["sources"],
                info["phones"], info["waiting"], cfg.max_sources))
        print(t("totals", *(info[k] for k in ("accepted", "dropped", "expired", "refused"))))
        print(t("losses", info["expired_urgent"], info["pairing_refused"]))
        last = info["last_backup"]
        print(t("maintenance", SCHEMA_VERSION, t("sound" if sound else "broken"), when(last) if last else t("never")))
        for name, found in (("quiet", quiet), ("never_alive", never), ("ending", ending)):
            if found:
                print(t(name, ", ".join(found)))
        if not info["writable"]:
            print(t("unwritable"))
    if a.check:
        sys.exit(level)


def caller_path(path):
    """A relative path means the directory of the administrator; /usr/bin/sentinel-notify changes into the program."""
    return os.path.join(os.environ.get("SENTINEL_NOTIFY_CALLER_DIR") or os.getcwd(), path)


def backup(cfg, path):
    path = caller_path(path)
    try:       # before the rights of root are given up: the service user could not write where the administrator wants
        out = os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb")
    except OSError as e:
        fail("file", path, e.strerror)
    done = False
    try:
        with out:
            store = open_store(cfg)
            try:
                with tempfile.TemporaryDirectory(dir=cfg.data_dir) as tmp:
                    copy_database(cfg.database, os.path.join(tmp, "copy.db"))
                    with open(os.path.join(tmp, "copy.db"), "rb") as f:
                        shutil.copyfileobj(f, out)
                store.mark_backup(int(time.time()))
            finally:
                store.close()
        done = True
    except (OSError, sqlite3.Error) as e:
        fail("file", path, e)
    finally:
        if not done:
            try:
                os.unlink(path)
            except OSError:
                pass
    print(t("backed_up", path))
    print(t("encrypt", shlex.quote(path)))


def only_one(cfg):
    """Held by the running service and by a restore. None when the other has it."""
    lock = open(os.path.join(cfg.data_dir, "notify.lock"), "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lock.close()
        return None
    return lock


def check_backup(path):
    db = sqlite3.connect(path)
    try:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version != SCHEMA_VERSION and version not in MIGRATIONS:
            raise ValueError(f"version {version}")
        db.execute("SELECT 1 FROM sources, devices, messages LIMIT 1")
        if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise ValueError("damaged")
    finally:
        db.close()


def contents(path):
    """Names of the sources, and the numbers of phones and waiting messages."""
    db = sqlite3.connect(path, timeout=1)
    try:
        return ([r[0] for r in db.execute("SELECT name FROM sources ORDER BY name")],
                db.execute("SELECT count(*) FROM devices").fetchone()[0],
                db.execute("SELECT count(*) FROM messages").fetchone()[0])
    finally:
        db.close()


def compare(backup_copy, database, age_days):
    """What a restore brings and what it takes away; it cannot be undone."""
    names, phones, waiting = contents(backup_copy)
    try:
        if not os.path.exists(database):
            raise sqlite3.Error
        now_names, now_phones, now_waiting = contents(database)
    except sqlite3.Error:
        print(t("now_unreadable", age_days, len(names), phones, waiting), file=sys.stderr)
        return
    print(t("compare", age_days, len(names), phones, waiting, len(now_names), now_phones, now_waiting), file=sys.stderr)
    lost = sorted(set(now_names) - set(names))
    if lost:
        print(t("lost", ", ".join(lost)), file=sys.stderr)


def restore(cfg, path, yes):
    path = caller_path(path)
    try:
        source_file = open(path, "rb")
    except OSError as e:
        fail("file", path, e.strerror)
    with source_file:
        age_days = int(max(0, time.time() - os.fstat(source_file.fileno()).st_mtime) // DAY)
        drop_privileges(cfg)
        lock = only_one(cfg)
        if lock is None:
            fail("running")
        with lock, tempfile.TemporaryDirectory(dir=cfg.data_dir) as tmp:
            copy = os.path.join(tmp, "notify.db")
            try:
                with open(copy, "wb") as f:
                    shutil.copyfileobj(source_file, f)
                check_backup(copy)
                compare(copy, cfg.database, age_days)
                confirm(yes, "restore_ask", path)
                for extra in ("-wal", "-shm"):       # they belong to the database that goes away
                    if os.path.exists(cfg.database + extra):
                        os.remove(cfg.database + extra)
                os.replace(copy, cfg.database)
            except (sqlite3.Error, ValueError) as e:
                fail("not_backup", path, e)
            except OSError as e:
                fail("file", path, e)
    journal("database restored from a backup")
    print(t("restored", path))


def systemd_notify(state):
    """sd_notify without a library; does nothing outside of systemd."""
    address = os.environ.get("NOTIFY_SOCKET")
    if not address:
        return
    if address.startswith("@"):
        address = "\0" + address[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(state.encode(), address)
    except OSError:
        logging.getLogger("sentinel_notify").warning("systemd cannot be told: %s", state)


async def watchdog(app):
    """Pings from the event loop: when it is stuck, systemd restarts the service."""
    usec = os.environ.get("WATCHDOG_USEC", "")

    async def ping():
        while True:
            systemd_notify("WATCHDOG=1")
            await asyncio.sleep(int(usec) / 2e6)
    task = asyncio.create_task(ping()) if usec.isdigit() and int(usec) else None
    yield
    if task:
        task.cancel()


def end_of_key(options, now):
    end = options["expires"]
    return "" if end is None else when(end) + (" !" if end <= now + EXPIRY_WARNING else "")


def found_source(store, name):
    ident = store.find_source(name)
    if ident is None:
        fail("unknown", name)
    return ident


def source(a, store, cfg=Config()):
    if a.action == "add":
        name = a.name.strip()
        if not 1 <= len(name) <= 64 or not name.isprintable():
            fail("bad_name")
        allowed = networks(a.allow)
        try:
            key = store.add_source(name, int(time.time()), allowed, days=a.expires, max_phones=a.max_phones,
                                   max_waiting=a.max_waiting, most=cfg.max_sources)
        except Conflict:
            fail("exists", name)
        except Full:
            fail("too_many", cfg.max_sources)
        journal(f"source added: source {key.split('_')[1]}")
        print(t("added"), file=sys.stderr)
        if not allowed:
            print(t("bind", name), file=sys.stderr)
        print(key)
    elif a.action == "list":
        rows, now = store.sources(), time.time()
        options = {s["id"]: store.options(s["id"]) for s in rows}
        if a.json:
            print(json.dumps([{"name": s["name"], "id": s["id"], "created": s["created"], "phones": s["devices"],
                               "alive_at": s["alive_at"], "silent": bool(s["silent"]),
                               "allowed_from": s["networks"].split(",") if s["networks"] else [],
                               "paused": bool(options[s["id"]]["paused"]), "expires": options[s["id"]]["expires"],
                               "refused_elsewhere": options[s["id"]]["elsewhere_n"],
                               "refused_elsewhere_at": options[s["id"]]["elsewhere_at"]} for s in rows],
                             ensure_ascii=False))
            return
        if not rows:
            print(t("none"))
            return
        shown = []
        for s in rows:
            o = options[s["id"]]
            life = when(s["alive_at"]) if s["alive_at"] else t("never")
            if s["alive_at"] and sys.stdout.isatty():
                life += age(s["alive_at"], now)
            life += (t("silent") if s["silent"] else "") + (t("paused_mark") if o["paused"] else "")
            elsewhere = f"{o['elsewhere_n']}, {when(o['elsewhere_at'])}" if o["elsewhere_n"] else "0"
            shown.append((s["name"], s["id"], when(s["created"]), s["devices"], life, s["networks"] or t("anywhere"),
                          end_of_key(o, now), elsewhere))
        table(t("header"), shown)
    elif a.action in ("pause", "resume"):
        ident = found_source(store, a.name)
        store.set_options(ident, paused=int(a.action == "pause"))
        journal(f"source {a.action}d: source {ident}")
        print(t("paused" if a.action == "pause" else "resumed", a.name))
    elif a.action == "expires":
        ident = found_source(store, a.name)
        store.set_expiry(ident, a.days, int(time.time()))
        journal(f"source key validity changed: source {ident}")
        end = store.options(ident)["expires"]
        print(t("expires", a.name, when(end)) if end else t("endless", a.name))
    elif a.action == "key":
        ident = found_source(store, a.name)
        if a.remove:
            store.remove_key(ident)
            journal(f"second source key removed: source {ident}")
            print(t("second_gone", a.name))
            return
        scope = [x.strip() for x in (a.scope or "").split(",") if x.strip()]
        if not scope or set(scope) - set(SCOPES):
            fail("bad_scope", ", ".join(SCOPES))
        key = store.add_key(ident, scope)
        journal(f"second source key made: source {ident}, scope {','.join(scope)}")
        print(t("second_key", a.name, ", ".join(scope)), file=sys.stderr)
        print(key)
    elif a.action == "rename":
        new = a.new.strip()
        if not 1 <= len(new) <= 64 or not new.isprintable():
            fail("bad_name")
        try:
            ident = store.rename_source(a.name, new)
        except Conflict:
            fail("exists", new)
        if ident is None:
            fail("unknown", a.name)
        journal(f"source renamed: source {ident}")
        print(t("renamed", a.name, new))
    elif a.action == "rotate":
        rotated = store.rotate_key(a.name)
        if rotated is None:
            fail("unknown", a.name)
        ident, key = rotated
        journal(f"source key replaced: source {ident}")
        print(t("rotated", a.name), file=sys.stderr)
        if not store.networks(ident):
            print(t("bind", a.name), file=sys.stderr)
        print(key)
    elif a.action == "from":
        if not a.net:           # only shows how it is
            ident = found_source(store, a.name)
            allowed = store.networks(ident)
            if allowed:
                print(t("allowed", a.name, ",".join(map(str, allowed))))
                return
            print(t("unbound", a.name))
            address = store.options(ident)["address"]
            if address:
                print(t("last_address", address, a.name))
            return
        allowed = [] if a.net == ["any"] else networks(a.net)
        if not allowed and a.net != ["any"]:
            fail("bad_net", " ".join(a.net))
        ident = store.find_source(a.name)
        if ident is None:
            fail("unknown", a.name)
        store.set_networks(ident, allowed)
        journal(f"source addresses changed: source {ident}")
        print(t("allowed", a.name, ",".join(map(str, allowed)) or t("anywhere")))
    else:
        ident = store.find_source(a.name)
        if ident is None:
            fail("unknown", a.name)
        confirm(a.yes, "revoke_ask", a.name, store.one("SELECT count(*) FROM devices WHERE source = ?", ident)[0])
        ident = store.revoke_source(ident)
        if not ident:
            fail("unknown", a.name)
        journal(f"source revoked: source {ident}")
        print(t("revoked", a.name))


# auto_decompress: aiohttp would unpack also a body nobody reads, and 2 MB of gzip may hold 2 GB.
SERVER = {"access_log": None, "shutdown_timeout": 5, "auto_decompress": False}


def listening_socket(cfg):
    """Small fixed buffers: the kernel would give up to tens of MB to every slow connection, counted into the memory
    limit of the service."""
    sock = socket.socket(socket.AF_INET6 if ":" in cfg.listen else socket.AF_INET)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    for option in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        sock.setsockopt(socket.SOL_SOCKET, option, SOCKET_BUFFER)
    try:
        sock.bind((cfg.listen, cfg.port))
    except OSError as e:
        fail("listen", cfg.listen, cfg.port, e.strerror)
    return sock


def serve(cfg, store):
    setup()
    lock = only_one(cfg)       # held until the process ends
    if lock is None:
        fail("locked")
    try:
        sound = store.quick_check()
    except sqlite3.DatabaseError:
        sound = False
    if not sound:
        fail("damaged", "quick_check", os.path.join(cfg.data_dir, "backups"), code=CONFIG_ERROR)
    sock = listening_socket(cfg)
    logging.getLogger("sentinel_notify").info("Sentinel Notify %s on %s:%d", __version__, cfg.listen, cfg.port)
    if exposed(cfg):
        logging.getLogger("sentinel_notify").warning("%s", t("exposed", cfg.listen))
    app = Service(store, cfg.trusted_proxies, config=cfg).app()
    app.cleanup_ctx.append(watchdog)
    # run_app prints once it is listening: that is when the service is ready.
    with lock:
        web.run_app(app, sock=sock, print=lambda *_: systemd_notify("READY=1"), **SERVER)


def int_in(low, high):
    def number(text):
        value = int(text)
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"{low} to {high}")
        return value
    return number


def unit_closed(cfg):
    """True when a unit is installed and it lets only this machine in, although the service listens for another."""
    if ipaddress.ip_address(cfg.listen).is_loopback:
        return False
    unit, drop_ins = None, []
    for folder in UNIT_DIRS:
        path = os.path.join(folder, "sentinel-notify.service")
        unit = unit or (path if os.path.isfile(path) else None)
        if os.path.isdir(path + ".d"):
            drop_ins += [os.path.join(path + ".d", n) for n in os.listdir(path + ".d") if n.endswith(".conf")]
    if unit is None:
        return False
    allowed = []
    for path in [unit, *drop_ins]:
        try:
            with open(path, encoding="utf-8") as f:
                allowed += [word for line in f if line.strip().startswith("IPAddressAllow=")
                            for word in line.split("=", 1)[1].split()]
        except (OSError, UnicodeDecodeError):
            return False
    denied = "IPAddressDeny=any" in open(unit, encoding="utf-8").read()
    return denied and not set(allowed) - {"localhost", "127.0.0.0/8", "::1/128", "127.0.0.1", "::1"}


def check_config(cfg, as_json):
    proxies = [str(n) for n in cfg.trusted_proxies]
    warnings = [t(name, cfg.listen) for name, found in (("exposed", exposed(cfg)), ("closed_unit", unit_closed(cfg)))
                if found]
    if as_json:
        print(json.dumps({"ok": True, "listen": cfg.listen, "port": cfg.port, "data_dir": cfg.data_dir,
                          "trusted_proxies": proxies, "warnings": warnings}, ensure_ascii=False))
        return
    print(t("config_ok", cfg.listen, cfg.port, cfg.data_dir))
    print(t("proxies", ", ".join(proxies) or "-"))
    for warning in warnings:
        print(warning, file=sys.stderr)


def parser():
    p = argparse.ArgumentParser(prog="sentinel-notify", description="Sentinel Notify " + __version__)
    p.add_argument("--config", help="path to the configuration (default /etc/sentinel-notify/notify.conf)")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve", help="run the service")
    sub.add_parser("check-config", help="only check the configuration").add_argument(
        "--json", action="store_true", help="as JSON")
    state = sub.add_parser("status", help="size, free space, waiting messages, totals")
    state.add_argument("--json", action="store_true", help="as JSON")
    state.add_argument("--check", action="store_true",
                       help="exit code for a monitor: 0 well, 1 a silent source or an ending key, 2 cannot store")
    sub.add_parser("backup", help="copy the database into a new file, the service may run").add_argument("file")
    back = sub.add_parser("restore", help="replace the database with a backup, the service stopped")
    back.add_argument("file")
    back.add_argument("--yes", action="store_true", help="do not ask")
    phones = sub.add_parser("device", help="paired phones").add_subparsers(dest="action", required=True)
    show = phones.add_parser("list", help="show the phones")
    show.add_argument("--source", help="only of this source (name or id)")
    show.add_argument("--pending", action="store_true", help="pairings under way")
    show.add_argument("--json", action="store_true", help="as JSON")
    remove = phones.add_parser("remove", help="delete a phone, or all that were away long")
    remove.add_argument("id", nargs="?")
    remove.add_argument("--unseen", metavar="90d", help="all phones not connected for this many days")
    remove.add_argument("--yes", action="store_true", help="do not ask")
    actions = sub.add_parser("source", help="keys of the Sentinels that may send").add_subparsers(dest="action", required=True)
    add = actions.add_parser("add", help="create a source and print its key once")
    add.add_argument("name")
    add.add_argument("--from", dest="allow", action="append", default=[], metavar="NET",
                     help="accept the key only from this address or network (may repeat)")
    add.add_argument("--expires", type=int_in(1, 3650), metavar="DAYS", help="the key stops working after this")
    add.add_argument("--max-phones", type=int_in(1, 50), metavar="N", help="fewer phones than 50")
    add.add_argument("--max-waiting", type=int_in(1, 500), metavar="N", help="a shorter queue than 500 for a phone")
    allow = actions.add_parser("from", help="change the addresses a key works from")
    allow.add_argument("name", help="name or id")
    allow.add_argument("net", nargs="*", help="addresses or networks, or: any; nothing shows how it is")
    actions.add_parser("list", help="show the sources").add_argument("--json", action="store_true", help="as JSON")
    rename = actions.add_parser("rename", help="change the name of a source, keep its key and phones")
    rename.add_argument("name", help="name or id")
    rename.add_argument("new")
    actions.add_parser("rotate", help="replace the key, keep the phones").add_argument("name", help="name or id")
    actions.add_parser("pause", help="take nothing new from a source for now").add_argument("name", help="name or id")
    actions.add_parser("resume", help="end a pause").add_argument("name", help="name or id")
    until = actions.add_parser("expires", help="how long the key of a source still works")
    until.add_argument("name", help="name or id")
    until.add_argument("days", type=int_in(0, 3650), help="days from now; 0 = for good")
    second = actions.add_parser("key", help="a second key with fewer rights, such as for a monitor")
    second.add_argument("name", help="name or id")
    what = second.add_mutually_exclusive_group(required=True)
    what.add_argument("--scope", metavar="LIST", help="what it may: " + ",".join(SCOPES))
    what.add_argument("--remove", action="store_true", help="delete the second key")
    revoke = actions.add_parser("revoke", help="delete a source with its phones and messages")
    revoke.add_argument("name", help="name or id")
    revoke.add_argument("--yes", action="store_true", help="do not ask")
    return p


def main():
    a = parser().parse_args()
    try:
        cfg = load(a.config)
    except ConfigError as e:
        if a.cmd == "check-config" and a.json:
            print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False))
            sys.exit(CONFIG_ERROR)
        if e.denied:
            fail("denied", str(e).split(":", 1)[0])
        fail("config", e, code=CONFIG_ERROR)
    if a.cmd == "check-config":
        return check_config(cfg, a.json)
    if a.cmd == "backup":
        return backup(cfg, a.file)
    if a.cmd == "restore":
        return restore(cfg, a.file, a.yes)
    # A monitor reads the exit code: what cannot even be looked at is as bad as it gets.
    checking = a.cmd == "status" and a.check
    try:
        store = open_store(cfg)
    except SystemExit:
        if checking:
            sys.exit(2)
        raise
    try:
        if a.cmd == "serve":
            serve(cfg, store)
        elif a.cmd == "status":
            status(cfg, store, a)
        elif a.cmd == "device":
            device(a, store)
        else:
            source(a, store, cfg)
    except sqlite3.Error as e:
        if checking:
            print(t("database", e), file=sys.stderr)
            sys.exit(2)
        database_failed(cfg, e)
    finally:
        store.close()


if __name__ == "__main__":
    main()
