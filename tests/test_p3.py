"""Renaming a source, lists for scripts and for a person, the version, housekeeping without work."""
import json
import time

from test_program import program  # noqa: F401 - fixture

from sentinel_notify import __main__ as cli
from sentinel_notify import __version__
from sentinel_notify.store import Store


def test_rename_keeps_the_source_and_json_lists_it(program):  # noqa: F811
    program.run("source", "add", "Home", "--from", "192.0.2.0/24")
    program.run("source", "add", "Office")
    before = json.loads(program.run("source", "list", "--json").stdout)
    assert program.run("source", "rename", "Home", "Flat").returncode == 0
    after = json.loads(program.run("source", "list", "--json").stdout)
    assert [s["name"] for s in after] == ["Flat", "Office"]
    assert after[0] == dict(before[0], name="Flat") and after[0]["allowed_from"] == ["192.0.2.0/24"]
    for args in (("Flat", "Office"), ("nobody", "x"), ("Flat", "a\tb")):
        assert program.run("source", "rename", *args).returncode == 1


def test_the_version(program):  # noqa: F811
    assert program.run("--version").stdout == __version__ + "\n"


def test_a_table_is_aligned_only_for_a_person(capsys, monkeypatch):
    cli.table("A\tB", [("long value", 1)])
    assert capsys.readouterr().out == "A\tB\nlong value\t1\n"
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    cli.table("A\tB", [("long value", 1)])
    assert capsys.readouterr().out == "A           B\nlong value  1\n"
    monkeypatch.setenv("LC_ALL", "C")
    now = time.time()
    assert [cli.age(now - s, now) for s in (200, 3 * 3600, 3 * 86400)] == [" (3 min ago)", " (3 h ago)", " (3 days ago)"]


def test_housekeeping_writes_only_when_something_expired(tmp_path):
    store = Store(str(tmp_path / "notify.db"))
    store.add_source("Home", 1000)
    source = store.find_source("Home")
    store.open_pairing(source, 1000)
    statements = []
    store.db.set_trace_callback(statements.append)
    assert store.clean(1001) == ([], False)
    assert not any(s.startswith("BEGIN") for s in statements)
    store.clean(1000 + 3600)
    assert any(s.startswith("BEGIN") for s in statements)
    assert store.one("SELECT count(*) FROM pairings")[0] == 0
    store.close()
