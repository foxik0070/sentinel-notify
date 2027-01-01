#!/usr/bin/env python3
"""A source (what a Sentinel does) for tests: pairs phones, sends signed and encrypted messages. One way: it learns that
the service took a message, never what the phone did with it.

    fake_source.py --state src.json init http://127.0.0.1:5058      (the source key is read from standard input)
    fake_source.py --state src.json pair [--yes]                    prints the QR text, shows the fingerprint, confirms
    fake_source.py --state src.json send --title T [--text ...] [--urgent] [--event HEX] [--kind finding] [--device ID]
    fake_source.py --state src.json devices | alive [--next 60] | delete ID

As a library: Source(url, key, signing_seed=None). Not for production: the state file holds the keys in plain text.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wire


class ApiError(Exception):
    def __init__(self, status, error, retry_after=None):
        super().__init__(f"{status} {error}")
        self.status, self.error, self.retry_after = status, error, retry_after


class Source:
    def __init__(self, url, key, signing_seed=None, name="Example"):
        self.url, self.key, self.name = url.rstrip("/"), key, name
        self.signing = wire.SigningKey(signing_seed) if signing_seed else wire.SigningKey.generate()
        self.phones = {}      # device -> public box key the user confirmed

    @property
    def sign_public(self):
        return bytes(self.signing.verify_key)

    def call(self, method, path, body=None):
        request = urllib.request.Request(self.url + path, method=method,
                                         data=None if body is None else json.dumps(body).encode(),
                                         headers={"Authorization": f"Bearer {self.key}",
                                                  "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=30) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            try:
                word = json.load(e)["error"]
            except (ValueError, KeyError, TypeError):
                word = "unknown"
            raise ApiError(e.code, word, e.headers.get("Retry-After")) from None

    # Pairing
    def open_pairing(self):
        """Returns the answer of the service with the text for the QR code added as `qr`."""
        p = self.call("POST", "/v1/pairings", {})
        return {**p, "qr": wire.qr_text(self.url, p["code"], self.sign_public, self.name)}

    def devices(self):
        return self.call("GET", "/v1/devices")["devices"]

    def fingerprint(self, public_key):
        return wire.fingerprint(self.sign_public, wire.unb64(public_key))

    def confirm(self, device, public_key):
        """public_key: the one whose fingerprint the user compared. Only this one is used from now on."""
        self.phones[device] = public_key
        self.call("POST", f"/v1/devices/{device}/confirm", {})

    def delete(self, device):
        self.call("DELETE", f"/v1/devices/{device}")
        self.phones.pop(device, None)

    # Messages
    def build(self, device, *, kind="finding", title="Title", text="Text", severity="high", host="", key="", at=None,
              urgent=False, event=None, ttl=86400, now=None):
        now = int(time.time()) if now is None else int(now)
        head = wire.make_head(device, now, ttl=ttl, urgent=urgent, event=event)
        content = wire.make_text(kind, title, text, severity, host, key, now if at is None else at)
        box = wire.seal(self.signing, wire.unb64(self.phones[device]), head, content)
        return {"device": device, "head": head, "box": wire.b64(box)}

    def send(self, messages):
        return self.call("POST", "/v1/messages", {"messages": messages})["results"]

    def alive(self, seconds=60):
        self.call("POST", "/v1/alive", {"next": seconds})

    # State file
    def save(self, path):
        data = {"url": self.url, "key": self.key, "name": self.name, "seed": wire.b64(bytes(self.signing)),
                "phones": self.phones}
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(data, f, indent=1)

    @classmethod
    def load(cls, path):
        with open(path) as f:
            d = json.load(f)
        s = cls(d["url"], d["key"], wire.unb64(d["seed"]), d["name"])
        s.phones = d["phones"]
        return s


def pair(source, yes):
    p = source.open_pairing()
    print(p["qr"], flush=True)
    while time.time() < p["expires"]:
        for d in source.devices():
            if d["pairing"] == p["pairing"] and d["state"] == "pending":
                print(f"{d['id']} {d['name']}: {source.fingerprint(d['public_key'])}", flush=True)
                if yes or input("Same as on the phone? [y/N] ").strip().lower() == "y":
                    source.confirm(d["id"], d["public_key"])
                    print("confirmed")
                else:
                    source.delete(d["id"])
                    print("deleted")
                return
        time.sleep(2)
    print("the code expired")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--state", required=True)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("init")
    c.add_argument("url")
    c.add_argument("--name", default="Example")
    c = sub.add_parser("pair")
    c.add_argument("--yes", action="store_true", help="confirm without asking")
    c = sub.add_parser("send")
    for name, default in (("kind", "finding"), ("title", "Title"), ("text", "Text"), ("severity", "high"),
                          ("host", ""), ("key", ""), ("event", None), ("device", None)):
        c.add_argument("--" + name, default=default)
    c.add_argument("--urgent", action="store_true")
    c.add_argument("--ttl", type=int, default=86400)
    sub.add_parser("devices")
    c = sub.add_parser("alive")
    c.add_argument("--next", type=int, default=60)
    c = sub.add_parser("delete")
    c.add_argument("id")
    a = p.parse_args()

    if a.cmd == "init":
        source = Source(a.url, sys.stdin.readline().strip(), name=a.name)
    else:
        source = Source.load(a.state)
    if a.cmd == "pair":
        pair(source, a.yes)
    elif a.cmd == "send":
        fields = {k: getattr(a, k) for k in ("kind", "title", "text", "severity", "host", "key", "event", "urgent", "ttl")}
        targets = [a.device] if a.device else list(source.phones)
        for result in source.send([source.build(d, **fields) for d in targets]):
            print(json.dumps(result))
    elif a.cmd == "devices":
        for d in source.devices():
            print(json.dumps({**d, "fingerprint": source.fingerprint(d["public_key"])}, ensure_ascii=False))
    elif a.cmd == "alive":
        source.alive(a.next)
    elif a.cmd == "delete":
        source.delete(a.id)
    source.save(a.state)


if __name__ == "__main__":
    main()
