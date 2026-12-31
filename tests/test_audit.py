"""The audit lines of the administration of phones and sources, and the addresses a source key works from."""
import ipaddress
import logging
import os
import re
import sqlite3
import sys

import pytest
from helpers import LOOPBACK, Env

from sentinel_notify import __main__ as program
from sentinel_notify import logs
from sentinel_notify.store import Store

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def lines(caplog):
    return [r.getMessage() for r in caplog.records if getattr(r, "audit", False)]


async def test_pairing_confirming_and_removing_are_written(env, caplog):
    caplog.set_level(logging.INFO)
    source = env.source()
    sid = source.key.split("_")[1]
    first = await env.pair(source, name="Secret~name")
    second = await env.pair(source, confirm=False)
    await env.call(source, "DELETE", f"/v1/devices/{first.device}")
    await env.call(second, "DELETE", "/v1/device")
    out = lines(caplog)
    pairing = re.fullmatch(rf"pairing opened: source {sid}, pairing ([0-9a-f]{{16}})", out[0]).group(1)
    assert out[1:3] == [f"device paired: source {sid}, device {first.device}, pairing {pairing}",
                        f"device confirmed: source {sid}, device {first.device}"]
    assert out[-2:] == [f"device removed by its source: source {sid}, device {first.device}",
                        f"device removed by the phone: source {sid}, device {second.device}"]
    text = "\n".join(out)
    for secret in (source.key.split("_", 2)[2], first.key.split("_", 2)[2], "Secret~name"):
        assert secret not in text


def test_audit_lines_are_never_left_out():
    keep = logs.FewLines()
    record = lambda **kw: logging.makeLogRecord({"name": "sentinel_notify", "msg": "device %s", **kw})
    assert all(keep.filter(record(audit=True)) for _ in range(50))
    assert [keep.filter(record()) for _ in range(7)].count(True) == logs.LINES_A_MINUTE


def command(store, monkeypatch, *args):
    written = []
    monkeypatch.setattr(program.syslog, "openlog", lambda *a: None)
    monkeypatch.setattr(program.syslog, "syslog", lambda priority, text: written.append(text))
    monkeypatch.setenv("LC_ALL", "C")
    program.source(program.parser().parse_args(["source", *args]), store)
    return written


def test_the_administrator_command_writes_to_the_journal(tmp_path, monkeypatch, capsys):
    store = Store(str(tmp_path / "n.db"))
    added = command(store, monkeypatch, "add", "Home")
    key = capsys.readouterr().out.strip()
    sid = key.split("_")[1]
    assert added == [f"source added: source {sid}"]
    assert command(store, monkeypatch, "from", "Home", "192.0.2.0/24") == [f"source addresses changed: source {sid}"]
    assert command(store, monkeypatch, "revoke", "Home", "--yes") == [f"source revoked: source {sid}"]
    store.close()


def test_the_addresses_of_a_source(tmp_path, monkeypatch, capsys):
    store = Store(str(tmp_path / "n.db"))
    command(store, monkeypatch, "add", "Home", "--from", "192.0.2.0/24,2001:db8::1", "--from", "198.51.100.7")
    sid = capsys.readouterr().out.split("_")[1]
    assert [str(n) for n in store.networks(sid)] == ["192.0.2.0/24", "2001:db8::1/128", "198.51.100.7/32"]
    command(store, monkeypatch, "list")
    assert "192.0.2.0/24,2001:db8::1/128,198.51.100.7/32" in capsys.readouterr().out
    command(store, monkeypatch, "from", "Home", "any")
    assert store.networks(sid) == []
    for wrong in (["add", "B", "--from", "example.org"], ["from", "Home", "192.0.2.1/24"], ["from", "nobody", "any"]):
        with pytest.raises(SystemExit):
            command(store, monkeypatch, *wrong)
    assert [s["name"] for s in store.sources()] == ["Home"]
    command(store, monkeypatch, "from", "Home", "192.0.2.1")
    command(store, monkeypatch, "revoke", "Home", "--yes")
    assert store.one("SELECT count(*) FROM source_networks")[0] == 0
    store.close()


def test_a_database_of_the_first_version_still_opens(tmp_path):
    path = str(tmp_path / "n.db")
    store = Store(path)
    key = store.add_source("Home", 1)
    store.db.execute("DROP TABLE source_networks")
    store.close()
    store = Store(path)
    assert store.authenticate(key, 2) and store.networks(key.split("_")[1]) == []
    assert store.one("PRAGMA user_version")[0] == 3
    store.close()


async def test_a_source_key_works_only_from_its_addresses(tmp_path, caplog):
    async with Env(tmp_path, trusted=LOOPBACK) as env:
        source = env.source()
        sid = source.key.split("_")[1]
        env.store.set_networks(sid, [ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("2001:db8::5/128")])

        def came_from(address):
            return {"X-Forwarded-For": address}
        for good in ("192.0.2.9", "2001:db8::5"):
            await env.call(source, "GET", "/v1/devices", headers=came_from(good))
        for bad in ("203.0.113.8", "2001:db8::6"):
            await env.call(source, "GET", "/v1/devices", status=401, headers=came_from(bad))
            await env.call(source, "POST", "/v1/alive", {"next": 60}, status=401, headers=came_from(bad))
        assert env.store.one("SELECT alive_at FROM sources")[0] is None
        said = [r.getMessage() for r in caplog.records if "not allowed" in r.getMessage()]
        assert said and sid in said[0] and "203.0.113.8" not in caplog.text
        # Such requests use up the limit of their address, not the limit of the source
        codes = []
        for _ in range(12):
            async with env.http.get(env.url + "/v1/devices", headers={
                    "Authorization": "Bearer " + source.key, **came_from("203.0.113.99")}) as r:
                codes.append(r.status)
        assert codes.count(429) == 2 and len(env.service.keys.hits[sid]) == 2


def test_nginx_example():
    with open(os.path.join(ROOT, "service", "nginx.example.conf")) as f:
        text = f.read()
    for wanted in ("limit_conn_zone $notify_client", "limit_req_zone $notify_client", "limit_conn           notify_conn",
                   "Strict-Transport-Security", "server_tokens off", "client_body_timeout", "listen [::]:80"):
        assert wanted in text, wanted
    # The /64 of an IPv6 address: the patterns of the map, as nginx would try them
    block = text[text.index("map $remote_addr $notify_client"):]
    rules = [(re.compile(p.replace("(?<", "(?P<")), v) for p, v in
             re.findall(r'"~(.+?)"\s+"?([^";]+)"?;', block[:block.index("}\n\n")])]

    def key(address):
        for pattern, value in rules:
            found = pattern.match(address)
            if found:
                return re.sub(r"\$(\w+)", lambda m: found.group(m.group(1)), value)
        return address
    assert key("192.0.2.1") == "192.0.2.1"
    assert key("2001:db8:1:2:aaaa::1") == key("2001:db8:1:2:3:4:5:6") == "2001:db8:1:2"
    assert key("2001:db8:1:3::1") != key("2001:db8:1:2::1")
    assert key("2001:db8::1") == key("2001:db8::a:b") == "2001:db8::"
    assert key("::1") and key("2001:db8::1") != key("2001:db9::1")
