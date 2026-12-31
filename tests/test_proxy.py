"""The examples of the HTTPS proxy with a real proxy in front of the service. Skipped where it is not installed."""
import asyncio
import os
import re
import shutil
import socket
import ssl
import subprocess

import aiohttp
import pytest
from helpers import LOOPBACK, Env, frame

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NGINX = os.environ.get("NGINX_BIN") or shutil.which("nginx") or shutil.which("nginx", path="/usr/sbin")
CADDY = os.environ.get("CADDY_BIN") or shutil.which("caddy")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def certificate(tmp_path):
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-days", "2", "-subj", "/CN=notify.example.org", "-addext", "subjectAltName=DNS:notify.example.org",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    return cert, key


def nginx_config(tmp_path, service_port, https, http):
    cert, key = certificate(tmp_path)
    with open(os.path.join(ROOT, "service", "nginx.example.conf"), encoding="utf-8") as f:
        text = f.read()
    for old, new in (("/etc/letsencrypt/live/notify.example.org/fullchain.pem", str(cert)),
                     ("/etc/letsencrypt/live/notify.example.org/privkey.pem", str(key)),
                     ("127.0.0.1:5058", f"127.0.0.1:{service_port}"), ("listen 443", f"listen 127.0.0.1:{https}"),
                     ("listen 80;", f"listen 127.0.0.1:{http};"),
                     ("    listen [::]:443 ssl;\n", ""), ("    listen [::]:80;\n", "")):
        assert old in text, old
        text = text.replace(old, new)
    temp = "".join(f"    {name}_temp_path {tmp_path}/{name};\n"
                   for name in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    user = "user root;\n" if os.getuid() == 0 else ""
    path = tmp_path / "nginx.conf"
    path.write_text(f"{user}daemon off;\npid {tmp_path}/nginx.pid;\nerror_log {tmp_path}/error.log;\n"
                    f"events {{}}\nhttp {{\n    access_log off;\n{temp}{text}\n}}\n")
    return [NGINX, "-p", str(tmp_path), "-c", str(path)], cert


def caddy_config(tmp_path, service_port, https, http):
    cert, key = certificate(tmp_path)
    with open(os.path.join(ROOT, "service", "Caddyfile.example"), encoding="utf-8") as f:
        text = f.read()
    text = text.replace("127.0.0.1:5058", f"127.0.0.1:{service_port}")
    text = text.replace("notify.example.org {", f"notify.example.org:{https} {{\n\tbind 127.0.0.1\n\ttls {cert} {key}")
    path = tmp_path / "Caddyfile"
    path.write_text(f"{{\n\tadmin off\n\thttp_port {http}\n\tauto_https disable_redirects\n}}\n{text}")
    return [CADDY, "run", "--config", str(path), "--adapter", "caddyfile"], cert


class Proxy:
    def __init__(self, command, cert, port):
        self.command, self.port = command, port
        self.context = ssl.create_default_context(cafile=str(cert))

    async def __aenter__(self):
        self.process = subprocess.Popen(self.command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(200):
            assert self.process.poll() is None, "the proxy did not start"
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.1).close()
                break
            except OSError:
                await asyncio.sleep(0.05)
        connector = aiohttp.TCPConnector(ssl=self.context)
        self.http = aiohttp.ClientSession(connector=connector)
        return self

    async def __aexit__(self, *exc):
        await self.http.close()
        self.process.terminate()
        self.process.wait(10)

    def request(self, method, path, **kw):
        kw.setdefault("headers", {})["Host"] = "notify.example.org"
        return self.http.request(method, f"https://127.0.0.1:{self.port}{path}", server_hostname="notify.example.org", **kw)


@pytest.mark.parametrize("name", ["nginx", "caddy"])
async def test_the_example_of_a_proxy(tmp_path, name):
    binary, make = {"nginx": (NGINX, nginx_config), "caddy": (CADDY, caddy_config)}[name]
    if not binary:
        pytest.skip(f"{name} is not installed")
    async with Env(tmp_path, LOOPBACK) as env:
        seen = []
        real = env.service.address
        env.service.address = lambda request: seen.append(real(request)) or seen[-1]
        source = env.source()
        phone = await env.pair(source)
        https = free_port()
        command, cert = make(tmp_path, env.port, https, free_port())
        async with Proxy(command, cert, https) as proxy:
            async with proxy.request("GET", "/v1/health", headers={"X-Forwarded-For": "203.0.113.99"}) as r:
                assert r.status == 200 and await r.json() == {"ok": True}
                assert not re.search(r"\d\.\d", r.headers.get("Server", ""))      # no versions told
            assert seen[-1] == "127.0.0.1"      # what the client wrote into X-Forwarded-For is not believed
            async with proxy.request("GET", "/v1/health", data=b"x" * 100) as r:
                assert r.status >= 400
            headers = {**phone.headers(), "Host": "notify.example.org"}
            async with proxy.http.ws_connect(f"https://127.0.0.1:{https}/v1/ws", headers=headers,
                                             server_hostname="notify.example.org") as ws:
                assert (await frame(ws))["t"] == "state"


def test_the_filter_of_fail2ban():
    """fail2ban cuts the time out of a line before it matches, so the bracket may be empty."""
    with open(os.path.join(ROOT, "service", "fail2ban.example.conf"), encoding="utf-8") as f:
        lines = f.read().split("failregex = ", 1)[1].split("ignoreregex", 1)[0].split("\n")
    patterns = [re.compile(x.strip().replace("<HOST>", r"(?P<host>[0-9a-f.:]+)")) for x in lines if x.strip()]

    def banned(line):
        return next((m["host"] for p in patterns if (m := p.search(line))), None)
    nginx = '198.51.100.1 - - [] "GET /v1/devices HTTP/1.1" %d 25 "-" "%s"'
    assert banned(nginx % (401, "x")) == "198.51.100.1" and banned(nginx % (200, '401 ')) is None
    caddy = ('{"level":"info","ts":1.5,"request":{"client_ip":"2001:db8::1","uri":"/v1/pair",'
             '"headers":{"User-Agent":["\\"status\\":401"]}},"status":%d}')
    assert banned(caddy % 429) == "2001:db8::1" and banned(caddy % 200) is None
