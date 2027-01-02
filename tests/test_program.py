"""The program as it is installed: configuration, the administrator's command, a real process with the tools."""
import os
import pwd
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.request

import pytest

from sentinel_notify import __version__
from sentinel_notify.__main__ import listening_socket
from sentinel_notify.config import Config, ConfigError, load

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def config(tmp_path, text):
    path = tmp_path / "notify.conf"
    path.write_text(text)
    return str(path)


def test_example_configuration():
    cfg = load(os.path.join(ROOT, "notify.example.conf"))
    assert (cfg.listen, cfg.port, cfg.data_dir) == ("127.0.0.1", 5058, "/var/lib/sentinel-notify")
    assert [str(n) for n in cfg.trusted_proxies] == ["127.0.0.1/32", "::1/128"]


@pytest.mark.parametrize("text", [
    "", "port = 1", "[notify]\nprot = 1", "[notify]\nport = x", "[notify]\nport = 0", "[notify]\nport = 70000",
    "[notify]\nlisten = notify.example.org", "[notify]\ntrusted_proxies = 0.0.0.0/0", "[notify]\ntrusted_proxies = x",
    "[notify]\ndata_dir = data", "[notify]\n[other]\n"])
def test_wrong_configuration_is_refused(tmp_path, text):
    with pytest.raises(ConfigError):
        load(config(tmp_path, text))


def test_missing_configuration():
    with pytest.raises(ConfigError):
        load("/nonexistent/notify.conf")


class Program:
    def __init__(self, tmp_path):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.data = tmp_path / "data"
        self.data.mkdir(mode=0o700)
        self.uid = os.getuid() or pwd.getpwnam("nobody").pw_uid
        if os.getuid() == 0:
            os.chown(self.data, self.uid, -1)
            for parent in [tmp_path, *tmp_path.parents]:      # pytest closes its directories to other users
                if str(parent).count("/") > 1 and parent.stat().st_uid == 0:
                    parent.chmod(parent.stat().st_mode | 0o011)
        self.config = config(tmp_path, f"[notify]\nport = {self.port}\ndata_dir = {self.data}\n")
        self.url = f"http://127.0.0.1:{self.port}"

    def command(self, *args, lang="C"):
        return [sys.executable, "-B", "-m", "sentinel_notify", "--config", self.config, *args], {
            "cwd": ROOT, "env": {"LANG": lang, "PATH": os.environ["PATH"]}}

    def run(self, *args, **kw):
        cmd, options = self.command(*args, **kw)
        return subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=30, **options)

    def start(self):
        cmd, options = self.command("serve")
        self.process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **options)
        for _ in range(100):
            try:
                with urllib.request.urlopen(self.url + "/v1/health", timeout=1) as r:
                    return r.read()
            except OSError:
                time.sleep(0.1)
        self.process.kill()
        raise AssertionError(self.process.communicate()[0])

    def stop(self):
        self.process.send_signal(signal.SIGTERM)
        return self.process.communicate(timeout=15)[0]


@pytest.fixture
def program(tmp_path):
    p = Program(tmp_path)
    yield p
    if getattr(p, "process", None) and p.process.poll() is None:
        p.process.kill()


def test_source_commands(program):
    assert program.run("source", "list").stdout == "no sources\n"
    added = program.run("source", "add", "Home")
    assert added.returncode == 0 and re.fullmatch(r"src_[0-9a-f]{16}_[A-Za-z0-9_-]{43}\n", added.stdout)
    assert "only time" in added.stderr
    again = program.run("source", "add", "Home")
    assert again.returncode == 1 and not again.stdout and "already exists" in again.stderr
    assert program.run("source", "add", "a\tb").returncode == 1
    listed = program.run("source", "list")
    assert "Home" in listed.stdout and added.stdout.strip() not in listed.stdout
    assert added.stdout.split("_", 2)[2].strip() not in listed.stdout
    assert "JMÉNO" in program.run("source", "list", lang="cs_CZ.UTF-8").stdout
    for f in program.data.iterdir():
        assert f.stat().st_uid == program.uid and f.stat().st_mode & 0o077 == 0
    assert program.run("source", "revoke", "Home", "--yes").returncode == 0
    missing = program.run("source", "revoke", "Home", lang="cs_CZ.UTF-8")
    assert missing.returncode == 1 and "neexistuje" in missing.stderr
    assert program.run("check-config").returncode == 0


@pytest.mark.skipif(os.getuid() != 0, reason="needs root")
def test_never_works_as_root(program):
    os.chown(program.data, 0, 0)
    for args in (("serve",), ("source", "list")):
        r = program.run(*args)
        assert r.returncode == 1 and "belongs to root" in r.stderr
    assert not list(program.data.iterdir())


def test_real_process_with_the_tools(program, tmp_path):
    assert program.start() == b'{"ok": true}'
    key = program.run("source", "add", "Home").stdout          # while the service runs
    src, dst = str(tmp_path / "src.json"), str(tmp_path / "phone.json")

    def tool(name, state, *args, **kw):
        return subprocess.Popen([sys.executable, os.path.join(ROOT, "tools", name), "--state", state, *args], text=True,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, **kw)
    init = tool("fake_source.py", src, "init", program.url, "--name", "Domů")
    init.communicate(key)
    pairing = tool("fake_source.py", src, "pair", "--yes")
    qr = pairing.stdout.readline().strip()
    phone = tool("fake_phone.py", dst, "pair", qr).communicate(timeout=20)[0]
    source_side = pairing.communicate(timeout=20)[0]
    assert re.search(r"(\w{4} ){4}\w{4}", phone).group() == re.search(r"(\w{4} ){4}\w{4}", source_side).group()
    title = "Unmistakable title"
    assert '"ok": true' in tool("fake_source.py", src, "send", "--title", title).communicate(timeout=20)[0]
    polled = tool("fake_phone.py", dst, "poll").communicate(timeout=20)[0]
    assert title in polled and "confirmed: 1" in polled
    # Killed without a warning: what was taken is there after the start
    assert '"ok": true' in tool("fake_source.py", src, "send", "--title", "Second").communicate(timeout=20)[0]
    program.process.kill()
    first = program.process.communicate()[0]
    assert [line.split(": ")[1] for line in first.splitlines()[1:]] == [       # the audit of the pairing, nothing else
        "pairing opened", "device paired", "device confirmed"]
    assert key.split("_", 2)[2].strip() not in first
    program.start()
    assert "Second" in tool("fake_phone.py", dst, "poll").communicate(timeout=20)[0]
    if os.getuid() == 0:
        with open(f"/proc/{program.process.pid}/status") as f:
            assert re.search(rf"^Uid:\t{program.uid}\t{program.uid}\t", f.read(), re.MULTILINE)
    log = program.stop()
    assert program.process.returncode == 0
    assert log == f"INFO sentinel_notify: Sentinel Notify {__version__} on 127.0.0.1:{program.port}\n"


def test_buffers_of_connections_are_small():
    """A hundred big requests at once once filled the memory limit of the service with socket buffers."""
    with listening_socket(Config(port=0)) as s:
        for option in (socket.SO_RCVBUF, socket.SO_SNDBUF):
            assert s.getsockopt(socket.SOL_SOCKET, option) <= 2 * 64 * 1024


def test_port_in_use(program):
    with socket.create_server(("127.0.0.1", program.port)):
        r = program.run("serve")
    assert r.returncode == 1 and "cannot listen" in r.stderr
