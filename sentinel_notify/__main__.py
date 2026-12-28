"""Run: python -m sentinel_notify serve | check-config | source add NAME | source list | source revoke NAME"""
import argparse
import logging
import os
import socket
import sqlite3
import sys
import time

from aiohttp import web

from . import __version__
from .app import Service
from .config import ConfigError, load
from .logs import setup
from .store import Conflict, Store

SOCKET_BUFFER = 64 * 1024

TEXTS = {
    "config": ("configuration error: {}", "chyba v nastavení: {}"),
    "config_ok": ("The configuration is correct: {}:{}, data in {}", "Nastavení je v pořádku: {}:{}, data v {}"),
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
    "header": ("NAME\tID\tCREATED\tPHONES\tLAST SIGN OF LIFE", "JMÉNO\tID\tVYTVOŘEN\tTELEFONY\tPOSLEDNÍ ZNÁMKA ŽIVOTA"),
    "never": ("never", "nikdy"),
    "silent": (" (silent)", " (mlčí)"),
    "unknown": ("there is no source {}", "zdroj {} neexistuje"),
    "revoked": ("The source {} was deleted with its phones and waiting messages.",
                "Zdroj {} byl smazán i s telefony a čekajícími zprávami."),
}


def t(name, *args):
    language = os.environ.get("LC_ALL") or os.environ.get("LC_MESSAGES") or os.environ.get("LANG") or ""
    return TEXTS[name][language.startswith("cs")].format(*args)


def fail(name, *args, code=1):
    print(f"sentinel-notify: {t(name, *args)}", file=sys.stderr)
    sys.exit(code)


def open_store(cfg):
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
    try:
        return Store(cfg.database)
    except (sqlite3.Error, RuntimeError) as e:
        fail("database", e)


def when(seconds):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(seconds))


def source(a, store):
    if a.action == "add":
        name = a.name.strip()
        if not 1 <= len(name) <= 64 or not name.isprintable():
            fail("bad_name")
        try:
            key = store.add_source(name, int(time.time()))
        except Conflict:
            fail("exists", name)
        print(t("added"), file=sys.stderr)
        print(key)
    elif a.action == "list":
        rows = store.sources()
        print(t("header") if rows else t("none"))
        for s in rows:
            life = when(s["alive_at"]) + (t("silent") if s["silent"] else "") if s["alive_at"] else t("never")
            print(s["name"], s["id"], when(s["created"]), s["devices"], life, sep="\t")
    else:
        if not store.revoke_source(a.name):
            fail("unknown", a.name)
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
    sock = listening_socket(cfg)
    logging.getLogger("sentinel_notify").info("Sentinel Notify %s on %s:%d", __version__, cfg.listen, cfg.port)
    web.run_app(Service(store, cfg.trusted_proxies).app(), sock=sock, print=None, **SERVER)


def main():
    p = argparse.ArgumentParser(prog="sentinel-notify", description="Sentinel Notify " + __version__)
    p.add_argument("--config", help="path to the configuration (default /etc/sentinel-notify/notify.conf)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve", help="run the service")
    sub.add_parser("check-config", help="only check the configuration")
    actions = sub.add_parser("source", help="keys of the Sentinels that may send").add_subparsers(dest="action", required=True)
    actions.add_parser("add", help="create a source and print its key once").add_argument("name")
    actions.add_parser("list", help="show the sources")
    actions.add_parser("revoke", help="delete a source with its phones and messages").add_argument("name", help="name or id")
    a = p.parse_args()
    try:
        cfg = load(a.config)
    except ConfigError as e:
        fail("config", e, code=2)
    if a.cmd == "check-config":
        print(t("config_ok", cfg.listen, cfg.port, cfg.data_dir))
        return
    store = open_store(cfg)
    try:
        if a.cmd == "serve":
            serve(cfg, store)
        else:
            source(a, store)
    except sqlite3.Error as e:
        fail("database", e)
    finally:
        store.close()


if __name__ == "__main__":
    main()
