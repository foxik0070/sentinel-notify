"""Run: python -m sentinel_notify serve | check-config | status | source add|from|list|rename|rotate|revoke
| device list|remove | backup FILE | restore FILE"""
import argparse
import asyncio
import fcntl
import ipaddress
import json
import logging
import os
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
from .config import ConfigError, exposed, load
from .logs import setup
from .store import MIGRATIONS, SCHEMA_VERSION, Conflict, Store

SOCKET_BUFFER = 64 * 1024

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
    "listen": ("cannot listen on {}:{}: {}", "na {}:{} nejde naslouchat: {}"),
    "bad_name": ("a name has 1 to 64 printable characters", "jméno má 1 až 64 tisknutelných znaků"),
    "exists": ("a source named {} already exists", "zdroj se jménem {} už existuje"),
    "added": ("This is the only time the key is shown. Put it into the settings of the Sentinel.",
              "Klíč se ukazuje jen teď. Vložte ho do nastavení Sentinelu."),
    "none": ("no sources", "žádné zdroje"),
    "header": ("NAME\tID\tCREATED\tPHONES\tLAST SIGN OF LIFE\tALLOWED FROM",
               "JMÉNO\tID\tVYTVOŘEN\tTELEFONY\tPOSLEDNÍ ZNÁMKA ŽIVOTA\tPOVOLENO Z"),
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
    "device_header": ("SOURCE\tID\tNAME\tSTATE\tPAIRED\tWAITING", "ZDROJ\tID\tJMÉNO\tSTAV\tSPÁROVÁN\tČEKÁ"),
    "active": ("active", "potvrzený"),
    "pending": ("not confirmed", "nepotvrzený"),
    "no_device": ("there is no phone {}", "telefon {} neexistuje"),
    "removed": ("The phone {} was deleted.", "Telefon {} byl smazán."),
    "status": ("Sentinel Notify {}\nDatabase: {} MB, its log {} MB\nFree disk space: {} MB\n"
               "Sources: {}, phones: {}, waiting messages: {}",
               "Sentinel Notify {}\nDatabáze: {} MB, její žurnál {} MB\nVolné místo: {} MB\n"
               "Zdroje: {}, telefony: {}, čekající zprávy: {}"),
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


def open_store(cfg):
    drop_privileges(cfg)
    try:
        return Store(cfg.database)
    except (sqlite3.Error, RuntimeError) as e:
        fail("database", e)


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


def device(a, store):
    rows = store.all_devices()
    if a.action == "list":
        if not rows:
            print(t("no_devices"))
            return
        table(t("device_header"), [(d["source"], d["id"], d["name"], t(d["state"]), when(d["created"]), d["waiting"])
                                   for d in rows])
        return
    found = next((d for d in rows if d["id"] == a.id), None)
    if found is None:
        fail("no_device", a.id)
    confirm(a.yes, "remove_ask", found["name"], found["source"])
    store.delete_device(a.id)        # the running service notices and closes its connection
    journal(f"device removed by the administrator: device {a.id}")
    print(t("removed", a.id))


def megabytes(path):
    try:
        return round(os.path.getsize(path) / 2 ** 20, 1)
    except OSError:
        return 0


def status(cfg, store):
    sources = store.sources()
    print(t("status", __version__, megabytes(cfg.database), megabytes(cfg.database + "-wal"),
            shutil.disk_usage(cfg.data_dir).free // 2 ** 20, len(sources), sum(s["devices"] for s in sources),
            store.one("SELECT count(*) FROM messages")[0]))
    totals = store.counters()
    print(t("totals", *(totals.get(k, 0) for k in ("accepted", "dropped", "expired", "refused"))))
    for name, found in (("quiet", [s["name"] for s in sources if s["silent"] and s["alive_at"]]),
                        ("never_alive", [s["name"] for s in sources if not s["alive_at"]])):
        if found:
            print(t(name, ", ".join(found)))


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
                    copy = sqlite3.connect(os.path.join(tmp, "copy.db"))
                    try:
                        store.db.backup(copy)
                    finally:
                        copy.close()
                    with open(os.path.join(tmp, "copy.db"), "rb") as f:
                        shutil.copyfileobj(f, out)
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


def restore(cfg, path, yes):
    path = caller_path(path)
    try:
        source_file = open(path, "rb")
    except OSError as e:
        fail("file", path, e.strerror)
    with source_file:
        confirm(yes, "restore_ask", path)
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


def source(a, store):
    if a.action == "add":
        name = a.name.strip()
        if not 1 <= len(name) <= 64 or not name.isprintable():
            fail("bad_name")
        allowed = networks(a.allow)
        try:
            key = store.add_source(name, int(time.time()), allowed)
        except Conflict:
            fail("exists", name)
        journal(f"source added: source {key.split('_')[1]}")
        print(t("added"), file=sys.stderr)
        print(key)
    elif a.action == "list":
        rows = store.sources()
        if a.json:
            print(json.dumps([{"name": s["name"], "id": s["id"], "created": s["created"], "phones": s["devices"],
                               "alive_at": s["alive_at"], "silent": bool(s["silent"]),
                               "allowed_from": s["networks"].split(",") if s["networks"] else []} for s in rows],
                             ensure_ascii=False))
            return
        if not rows:
            print(t("none"))
            return
        now, shown = time.time(), []
        for s in rows:
            life = when(s["alive_at"]) if s["alive_at"] else t("never")
            if s["alive_at"] and sys.stdout.isatty():
                life += age(s["alive_at"], now)
            shown.append((s["name"], s["id"], when(s["created"]), s["devices"], life + (t("silent") if s["silent"] else ""),
                          s["networks"] or t("anywhere")))
        table(t("header"), shown)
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
        print(key)
    elif a.action == "from":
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
        fail("database", "another process of the service or a restore holds it")
    sock = listening_socket(cfg)
    logging.getLogger("sentinel_notify").info("Sentinel Notify %s on %s:%d", __version__, cfg.listen, cfg.port)
    if exposed(cfg):
        logging.getLogger("sentinel_notify").warning("%s", t("exposed", cfg.listen))
    app = Service(store, cfg.trusted_proxies).app()
    app.cleanup_ctx.append(watchdog)
    # run_app prints once it is listening: that is when the service is ready.
    with lock:
        web.run_app(app, sock=sock, print=lambda *_: systemd_notify("READY=1"), **SERVER)


def parser():
    p = argparse.ArgumentParser(prog="sentinel-notify", description="Sentinel Notify " + __version__)
    p.add_argument("--config", help="path to the configuration (default /etc/sentinel-notify/notify.conf)")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve", help="run the service")
    sub.add_parser("check-config", help="only check the configuration")
    sub.add_parser("status", help="size, free space, waiting messages, totals")
    sub.add_parser("backup", help="copy the database into a new file, the service may run").add_argument("file")
    back = sub.add_parser("restore", help="replace the database with a backup, the service stopped")
    back.add_argument("file")
    back.add_argument("--yes", action="store_true", help="do not ask")
    phones = sub.add_parser("device", help="paired phones").add_subparsers(dest="action", required=True)
    phones.add_parser("list", help="show the phones")
    remove = phones.add_parser("remove", help="delete a phone")
    remove.add_argument("id")
    remove.add_argument("--yes", action="store_true", help="do not ask")
    actions = sub.add_parser("source", help="keys of the Sentinels that may send").add_subparsers(dest="action", required=True)
    add = actions.add_parser("add", help="create a source and print its key once")
    add.add_argument("name")
    add.add_argument("--from", dest="allow", action="append", default=[], metavar="NET",
                     help="accept the key only from this address or network (may repeat)")
    allow = actions.add_parser("from", help="change the addresses a key works from")
    allow.add_argument("name", help="name or id")
    allow.add_argument("net", nargs="+", help="addresses or networks, or: any")
    actions.add_parser("list", help="show the sources").add_argument("--json", action="store_true", help="as JSON")
    rename = actions.add_parser("rename", help="change the name of a source, keep its key and phones")
    rename.add_argument("name", help="name or id")
    rename.add_argument("new")
    actions.add_parser("rotate", help="replace the key, keep the phones").add_argument("name", help="name or id")
    revoke = actions.add_parser("revoke", help="delete a source with its phones and messages")
    revoke.add_argument("name", help="name or id")
    revoke.add_argument("--yes", action="store_true", help="do not ask")
    return p


def main():
    a = parser().parse_args()
    try:
        cfg = load(a.config)
    except ConfigError as e:
        fail("config", e, code=2)
    if a.cmd == "check-config":
        print(t("config_ok", cfg.listen, cfg.port, cfg.data_dir))
        if exposed(cfg):
            print(t("exposed", cfg.listen), file=sys.stderr)
        return
    if a.cmd == "backup":
        return backup(cfg, a.file)
    if a.cmd == "restore":
        return restore(cfg, a.file, a.yes)
    store = open_store(cfg)
    try:
        if a.cmd == "serve":
            serve(cfg, store)
        elif a.cmd == "status":
            status(cfg, store)
        elif a.cmd == "device":
            device(a, store)
        else:
            source(a, store)
    except sqlite3.Error as e:
        fail("database", e)
    finally:
        store.close()


if __name__ == "__main__":
    main()
