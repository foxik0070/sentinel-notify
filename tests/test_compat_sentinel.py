"""The real client of Sentinel (sentinel/notify_app.py) against a running service.

Runs when the source of Sentinel is there: SENTINEL_SOURCE, or a directory `Sentinel` next to this one. The source is
only read; what Sentinel writes goes into the directory of the test."""
import os
import subprocess
import sys

import pytest
from test_program import ROOT, Program

SOURCE = os.environ.get("SENTINEL_SOURCE") or os.path.join(os.path.dirname(ROOT), "Sentinel")

# In its own process: importing Sentinel changes much that the other tests must not see.
CLIENT = '''
import asyncio, sys, time
from unittest import mock

import aiohttp

sys.path[:0] = [sys.argv[1], sys.argv[2]]
try:
    from sentinel import auth, background, notify_app as na, state, user_notify as un
except ImportError as e:
    sys.exit(f"SKIP {e}")
from fake_phone import Phone

url, key, database = sys.argv[3:]


async def phone(step):
    async with aiohttp.ClientSession() as http:
        return await step(http)


with mock.patch.object(state, "DB_FILE", database), mock.patch.object(auth, "account_role", lambda *a, **k: "admin"), \\
        mock.patch.object(background, "submit", lambda kind, fn, *a, **k: (fn(*a, **k), True)[1]), \\
        mock.patch.object(background, "submit_urgent", lambda kind, fn, *a, **k: fn(*a, **k)):
    state.init_db()
    na.save({"on": True, "url": url, "source_key": key})
    na.check({})
    na._alive(time.time())
    uri = na.pair_start("eva")["uri"]
    mine = asyncio.run(phone(lambda http: Phone.pair(http, uri, "Phone")))
    found = na.pair_state("eva")
    assert found["state"] == "found" and found["device"]["fingerprint"] == mine.fingerprint, found
    assert na.pair_finish("eva", mine.device, True)
    na.send("eva", "Title", "Body", {"kind": "test"})
    asyncio.run(phone(mine.poll))
    assert not mine.refused and [s["content"]["title"] for s in mine.shown.values()] == ["Title"], mine.refused
    shown = na.statistics()
    assert shown["reachable"] and shown["stats"]["total"]["day"]["delivered"] == 1, shown
    assert na.disconnect("eva", mine.device)
print("compatible")
'''


@pytest.mark.skipif(not os.path.isfile(os.path.join(SOURCE, "sentinel", "notify_app.py")), reason="no source of Sentinel")
def test_sentinel_and_the_service_understand_each_other(tmp_path):
    program = Program(tmp_path)
    program.start()
    try:
        key = program.run("source", "add", "Home").stdout.strip()
        work = tmp_path / "sentinel"
        work.mkdir()
        r = subprocess.run([sys.executable, "-B", "-c", CLIENT, SOURCE, os.path.join(ROOT, "tools"), program.url, key,
                            str(work / "state.db")], capture_output=True, text=True, timeout=120, cwd=work,
                           env={**os.environ, "SENTINEL_ROOT": str(work), "PYTHONDONTWRITEBYTECODE": "1"})
    finally:
        program.stop()
    if "SKIP " in r.stderr:
        pytest.skip(r.stderr.strip())
    assert r.returncode == 0 and "compatible" in r.stdout, r.stderr[-3000:]
