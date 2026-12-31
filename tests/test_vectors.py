"""The fixed vectors, checked by the tools and once more without them (other libraries, steps written out by hand)."""
import base64
import hashlib
import json
import os

import pytest
import wire
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fake_phone import Phone
from nacl.bindings import crypto_box_seal_open

with open(os.path.join(os.path.dirname(__file__), "vectors.json"), encoding="utf-8") as f:
    V = json.load(f)


def raw(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def test_keys_and_fingerprint_independently():
    sign = Ed25519PrivateKey.from_private_bytes(raw(V["sign_seed"]))
    assert sign.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) == raw(V["sign_public"])
    box = X25519PrivateKey.from_private_bytes(raw(V["box_private"]))
    assert box.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) == raw(V["box_public"])
    digest = hashlib.sha256(b"sentinel-notify-fp-v1" + raw(V["sign_public"]) + raw(V["box_public"])).hexdigest()
    assert V["fingerprint"].replace(" ", "") == digest[:20]
    assert [len(group) for group in V["fingerprint"].split(" ")] == [4] * 5


def test_message_independently():
    m = V["message"]
    plain = crypto_box_seal_open(raw(m["box"]), raw(V["box_public"]), raw(V["box_private"]))
    sig, padded = plain[:64], plain[64:]
    assert sig == raw(m["sig"])
    assert len(padded) == m["padded_length"] and len(padded) % 1024 == 0
    assert hashlib.sha256(padded).hexdigest() == m["padded_sha256"]
    text, tail = padded[:padded.rindex(b"\x80")], padded[padded.rindex(b"\x80") + 1:]
    assert text.decode() == m["text"] and not any(tail)
    head_hash = hashlib.sha256(m["head"].encode()).digest()
    assert head_hash.hex() == m["head_sha256"]
    signed = b"sentinel-notify-msg-v1" + raw(V["box_public"]) + head_hash + padded
    key = Ed25519PublicKey.from_public_bytes(raw(V["sign_public"]))
    key.verify(sig, signed)
    with pytest.raises(InvalidSignature):
        key.verify(sig, signed + b"x")


@pytest.mark.parametrize("case", V["cases"], ids=lambda c: c["name"])
def test_phone(case):
    phone = Phone("http://127.0.0.1:1", raw(V["sign_public"]), wire.PrivateKey(raw(V["box_private"])),
                  clock=lambda: case["now"])
    phone.device = V["device"]
    ident = phone.receive(case["head"], case["box"])
    if case["result"] == "ok":
        assert ident == json.loads(case["head"])["id"] and len(phone.shown) == 1 and not phone.refused
    else:
        assert ident is None and not phone.shown and phone.refused == [case["result"]]


def test_repeated_message_is_confirmed_but_not_shown_again():
    phone = Phone("http://127.0.0.1:1", raw(V["sign_public"]), wire.PrivateKey(raw(V["box_private"])),
                  clock=lambda: V["cases"][0]["now"])
    phone.device = V["device"]
    shown = []
    phone.on_show = lambda h, c: shown.append(c["title"])
    first = phone.receive(V["message"]["head"], V["message"]["box"])
    assert phone.receive(V["message"]["head"], V["message"]["box"]) == first
    assert len(shown) == 1 and phone.repeated == 1


def test_qr():
    q = wire.parse_qr(V["qr"]["text"])
    assert (q["url"], q["code"], q["name"]) == (V["qr"]["url"], V["qr"]["code"], V["qr"]["name"])
    assert q["sign_public"] == raw(V["sign_public"])


def test_content_limit():
    sign, box = wire.SigningKey.generate(), wire.PrivateKey.generate()
    assert len(wire.seal(sign, bytes(box.public_key), "{}", "x" * 15359)) == 15472
    with pytest.raises(ValueError):
        wire.seal(sign, bytes(box.public_key), "{}", "x" * 15360)
