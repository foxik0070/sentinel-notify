"""Statistics for a source: counts and times of its own phones, kept for a few days."""
from helpers import head_of, until

from sentinel_notify import app as service_app
from sentinel_notify.store import STATS_KEEP, Store


async def stats(env, source):
    return await env.call(source, "GET", "/v1/stats")


async def ack(env, phone, message):
    await env.call(phone, "POST", "/v1/ack", {"id": head_of(message)["id"]})


async def test_delivered_waiting_and_expired_are_counted_with_delays(env):
    source = env.source()
    phone = await env.pair(source)
    sent = [env.build(source, phone) for _ in range(4)]
    await env.send(source, *sent)
    s = await stats(env, source)
    assert (s["total"]["waiting"], s["total"]["day"]["delivered"], s["phones"][0]["seen"]) == (4, 0, None)
    for m, later in zip(sent, (2, 2, 400)):
        env.offset = later
        await ack(env, phone, m)
    await ack(env, phone, sent[0])                      # again: not counted twice
    day = (await stats(env, source))["phones"][0]["day"]
    assert day["delivered"] == 3 and day["median"] == 2 and 400 <= day["worst"] <= 402
    env.offset = 2 * 86400
    env.service.tick()
    s = await stats(env, source)
    assert s["total"]["week"]["expired"] == 1
    assert s["total"]["week"]["delivered"] == 3 and s["total"]["day"]["delivered"] == 0 and s["total"]["waiting"] == 0
    assert sum(h[1] for h in s["hours"]) == 3 and sum(h[2] for h in s["hours"]) == 1


async def test_connected_now_and_last_connected(env):
    source = env.source()
    phone = await env.pair(source)
    ws = await env.ws(phone)
    s = await stats(env, source)
    assert s["total"]["connected"] == 1 and s["phones"][0]["seen"]
    env.offset = 100
    await ws.close()
    await until(lambda: not env.service.connections)
    p = (await stats(env, source))["phones"][0]
    assert not p["connected"] and p["seen"] >= env.now() - 5


async def test_a_source_sees_only_its_own_phones_and_no_other_key_gets_in(env):
    one, two = env.source("one"), env.source("two")
    phone = await env.pair(one)
    await env.send(one, env.build(one, phone))
    other = await stats(env, two)
    assert other["phones"] == [] and other["hours"] == [] and other["total"]["waiting"] == 0
    assert await env.call(phone, "GET", "/v1/stats", status=401) == "unauthorized"
    assert await env.call(None, "GET", "/v1/stats", status=401) == "unauthorized"


async def test_refused_requests_of_the_own_keys(env):
    source = env.source()
    phone = await env.pair(source)
    env.service.over_limit[phone.device] += 3
    env.service.over_limit[source.key.split("_")[1]] += 2
    env.service.report_refused()
    phones, rows = env.store.statistics(source.key.split("_")[1], int(env.now()))
    assert sorted((r["device"], r["n"]) for r in rows) == [("", 2), (phone.device, 3)]
    s = await stats(env, source)
    assert s["total"]["day"]["refused"] == 5 and s["phones"][0]["day"]["refused"] == 3


async def test_old_numbers_and_those_of_a_removed_phone_go(env):
    source = env.source()
    phone = await env.pair(source)
    m = env.build(source, phone)
    await env.send(source, m)
    await ack(env, phone, m)
    count = lambda: env.store.one("SELECT count(*) FROM stats")[0]    # noqa: E731
    assert count() == 1
    env.offset = STATS_KEEP + 7200
    env.service.tick()
    assert count() == 0
    env.offset = 0
    env.store.record(source.key.split("_")[1], phone.device, "d0", int(env.now()))
    env.store.delete_device(phone.device)
    assert count() == 0


def test_an_older_database_gets_the_column_once(tmp_path):
    path = str(tmp_path / "notify.db")
    Store(path).close()
    store = Store(path)
    store.db.execute("ALTER TABLE messages DROP COLUMN taken")
    store.close()
    Store(path).close()
    Store(path).close()


def test_median_of_the_buckets():
    from collections import Counter
    s = service_app.summary(Counter({"d0": 1, "d3": 3, "d": 2}), 7)
    assert (s["delivered"], s["median"], s["worst"]) == (6, 7, 7)
    assert service_app.summary(Counter(), 0)["median"] is None
