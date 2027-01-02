"""Slow pairing bodies of one address do not lock pairing for all; the example firewall rules of the container."""
import asyncio
import os
import re
import shutil
import subprocess

import pytest

from sentinel_notify import app as service_module

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def example(name):
    with open(os.path.join(ROOT, "service", name), encoding="utf-8") as f:
        return f.read()


async def slow_pairing(env, address):
    _reader, writer = await asyncio.open_connection("127.0.0.1", env.port)
    writer.write(f"POST /v1/pair HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: {address}\r\n"
                 "Content-Length: 100\r\n\r\n{".encode())
    await writer.drain()
    return writer


def pair_from(env, address, status):
    return env.call(None, "POST", "/v1/pair", {}, status=status, headers={"X-Forwarded-For": address})


async def test_one_address_holds_only_a_few_pairing_bodies(env):
    env.service.trusted = env_trusted()
    writers = [await slow_pairing(env, "192.0.2.1") for _ in range(10)]
    writers += [await slow_pairing(env, "192.0.2.2") for _ in range(10)]
    await asyncio.sleep(0.2)
    assert env.service.pairing == 4
    assert await pair_from(env, "192.0.2.1", 429) == "slow_down"        # that address waits
    assert await pair_from(env, "192.0.2.3", 400) == "bad_request"      # another one pairs
    for w in writers:
        w.close()


async def test_a_slow_pairing_body_is_given_up_soon(env, monkeypatch):
    assert service_module.PAIRING_TIMEOUT <= 5
    monkeypatch.setattr(service_module, "PAIRING_TIMEOUT", 0.3)
    env.service.trusted = env_trusted()
    writers = [await slow_pairing(env, "192.0.2.1") for _ in range(2)]
    await asyncio.sleep(0.8)
    assert env.service.pairing == 0 and not env.service.pairing_from
    assert await pair_from(env, "192.0.2.1", 400) == "bad_request"
    for w in writers:
        w.close()


def env_trusted():
    from helpers import LOOPBACK
    return list(LOOPBACK)


def test_caddy_reads_the_body_before_the_service_gets_it():
    assert re.search(r"reverse_proxy [^{]*\{[^}]*\brequest_buffers 16KB", example("Caddyfile.example"))


def test_the_firewall_example_passes_answers_only():
    text = example("nftables-isolate.example.nft")
    rules = [line for line in text.splitlines() if "tcp sport" in line]
    assert len(rules) == 2                          # the proxy, and the advice for a proxy in the container
    assert all("tcp flags & (syn | ack) != syn accept" in line for line in rules), rules
    assert re.search(r"^define inner6 = 2001:db8:", text, re.M)
    assert re.search(r"ip6 daddr \{[^}]*\$inner6[^}]*\} drop", text)


@pytest.mark.skipif(not shutil.which("nft") or os.geteuid() != 0, reason="needs nft as root")
def test_the_firewall_example_loads(tmp_path):
    # also with the advice for a proxy inside the container taken
    text = re.sub(r"^(\t+)# (tcp sport 443 .*)$", r"\1\2", example("nftables-isolate.example.nft"), flags=re.M)
    assert "\n\t\ttcp sport 443" in text
    path = tmp_path / "isolate.nft"
    path.write_text(text)
    done = subprocess.run(["nft", "-c", "-f", str(path)], capture_output=True, text=True)
    if "Operation not permitted" in done.stderr or "Operation not supported" in done.stderr:
        pytest.skip("no nftables for bridges here")
    assert done.returncode == 0, done.stderr
