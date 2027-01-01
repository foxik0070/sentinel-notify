#!/usr/bin/env python3
"""Writes tests/vectors.json. All keys are invented and fixed; only the boxes differ on every run (a sealed box uses a
random key), so the committed file is not regenerated without a reason."""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wire
from nacl.bindings import sodium_pad

NOW = 1800000000
DEVICE = "00112233445566ff"
sign = wire.SigningKey(hashlib.sha256(b"vector signing key").digest())
other_sign = wire.SigningKey(hashlib.sha256(b"vector other signing key").digest())
box = wire.PrivateKey(hashlib.sha256(b"vector box key").digest())
other_box = wire.PrivateKey(hashlib.sha256(b"vector other box key").digest())
pub, spub = bytes(box.public_key), bytes(sign.verify_key)

HEAD = wire.make_head(DEVICE, NOW, urgent=True, msg_id="0123456789abcdef" * 2, event="fedcba9876543210" * 2)
TEXT = wire.make_text("finding", "Disk je téměř plný", "Na svazku zbývá 3 % místa.\nDruhý řádek.", "critical",
                      "server.example.org", "disk_full:/data", NOW - 5)


def case(name, result, head=HEAD, text=TEXT, signer=sign, signed_for=pub, sealed_for=pub, delivered_head=None, now=NOW + 10,
         padded=None):
    padded = sodium_pad(text.encode(), wire.PAD) if padded is None else padded
    sig = signer.sign(wire.signed_bytes(signed_for, head, padded)).signature
    sealed = wire.SealedBox(wire.PublicKey(sealed_for)).encrypt(sig + padded)
    return {"name": name, "now": now, "head": delivered_head or head, "box": wire.b64(sealed), "result": result}


def changed_head(**kw):
    return json.dumps({**json.loads(HEAD), **kw}, separators=(",", ":"))


padded = sodium_pad(TEXT.encode(), wire.PAD)
good = case("good", "ok")
broken = bytearray(wire.unb64(good["box"]))
broken[100] ^= 1
code = bytes(range(100, 116))
vectors = {
    "note": "FOR TESTS ONLY: the keys, private ones included, are invented and public. Never use them anywhere else. "
            "Binary values are base64url without padding. result: ok, or why the phone refuses the message.",
    "sign_seed": wire.b64(bytes(sign)), "sign_public": wire.b64(spub),
    "box_private": wire.b64(bytes(box)), "box_public": wire.b64(pub),
    "device": DEVICE,
    "fingerprint": wire.fingerprint(spub, pub),
    "qr": {"url": "https://notify.example.org", "code": wire.b64(code), "name": "Domů & práce",
           "text": wire.qr_text("https://notify.example.org", wire.b64(code), spub, "Domů & práce")},
    "message": {"head": HEAD, "head_sha256": hashlib.sha256(HEAD.encode()).hexdigest(), "text": TEXT,
                "padded_length": len(padded), "padded_sha256": hashlib.sha256(padded).hexdigest(),
                "sig": wire.b64(sign.sign(wire.signed_bytes(pub, HEAD, padded)).signature), "box": good["box"]},
    "cases": [
        good,
        case("unknown fields are ignored", "ok", head=changed_head(new="x"), text=TEXT[:-1] + ',"new":1}'),
        case("content exactly one block long gets another block", "ok",
             text=TEXT[:-1] + ',"fill":"' + "x" * (2048 - len(TEXT.encode()) - 10) + '"}'),
        {**good, "name": "changed box", "box": wire.b64(bytes(broken))},
        case("for another phone", "box", sealed_for=bytes(other_box.public_key)),
        case("signed by somebody else", "signature", signer=other_sign),
        case("signed for another phone and sealed again", "signature", signed_for=bytes(other_box.public_key)),
        case("head changed on the way", "signature", delivered_head=changed_head(urgent=False)),
        case("head with the same meaning written differently", "signature", delivered_head=json.dumps(json.loads(HEAD))),
        case("expired", "expired", now=NOW + 86400),
        case("another device in the head", "device", head=changed_head(dev="ffffffffffffffff")),
        case("unknown version of the head", "version", head=changed_head(v=2)),
        case("unknown version of the content", "version", text=TEXT.replace('"v":1', '"v":2', 1)),
        case("no padding", "malformed", padded=b"\0" * 1024),
    ],
}
vectors["cases"][3]["result"] = "box"

if __name__ == "__main__":
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "vectors.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(vectors, f, indent=1, ensure_ascii=False)
        f.write("\n")
