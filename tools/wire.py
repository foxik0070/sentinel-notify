"""The parts of PROTOCOL.md that both ends share: encoding, keys, fingerprint, the sealed message, the QR text.

For tests and as a reference for other implementations. Needs PyNaCl; the service itself never uses it.
"""
import base64
import hashlib
import json
import re
import secrets
from urllib.parse import parse_qs, quote

from nacl.bindings import sodium_pad, sodium_unpad
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey, PublicKey, SealedBox
from nacl.signing import SigningKey, VerifyKey

FP_PREFIX = b"sentinel-notify-fp-v1"
MSG_PREFIX = b"sentinel-notify-msg-v1"
QR_PREFIX = "sentinel-notify:1?"
PAD = 1024
MAX_BOX = 16 * 1024
MAX_AGE = 7 * 86400


class Refused(Exception):
    """The phone must not show the message. `reason` is one word."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unb64(text):
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise ValueError("not base64url without padding")
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if b64(data) != text:
        raise ValueError("not canonical base64url")
    return data


def new_id():
    return secrets.token_hex(16)


def fingerprint(sign_public, box_public):
    digits = hashlib.sha256(FP_PREFIX + sign_public + box_public).digest()[:10].hex()
    return " ".join(digits[i:i + 4] for i in range(0, 20, 4))


def qr_text(url, code, sign_public, name):
    return f"{QR_PREFIX}u={quote(url, safe='')}&c={code}&k={b64(sign_public)}&n={quote(name, safe='')}"


def parse_qr(text):
    if not text.startswith(QR_PREFIX):
        raise ValueError("not a pairing code of version 1")
    q = parse_qs(text[len(QR_PREFIX):], strict_parsing=True)
    out = {"url": q["u"][0].rstrip("/"), "code": q["c"][0], "sign_public": unb64(q["k"][0]), "name": q["n"][0]}
    VerifyKey(out["sign_public"])
    if len(unb64(out["code"])) != 16:
        raise ValueError("bad code")
    return out


def make_head(device, now, *, ttl=86400, urgent=False, event=None, msg_id=None):
    return json.dumps({"v": 1, "id": msg_id or new_id(), "dev": device, "iat": int(now), "exp": int(now) + ttl,
                       "urgent": urgent, "event": event or new_id()}, separators=(",", ":"))


def make_text(kind, title, text, severity, host="", key="", at=0):
    return json.dumps({"v": 1, "kind": kind, "title": title, "text": text, "severity": severity,
                       "host": host, "key": key, "at": int(at)}, ensure_ascii=False, separators=(",", ":"))


def signed_bytes(box_public, head, padded):
    return MSG_PREFIX + box_public + hashlib.sha256(head.encode()).digest() + padded


def seal(signing, box_public, head, text):
    """signing: nacl SigningKey of the source; box_public: 32 bytes; head, text: str. Returns the bytes of the box."""
    padded = sodium_pad(text.encode(), PAD)
    signature = signing.sign(signed_bytes(box_public, head, padded)).signature
    box = SealedBox(PublicKey(box_public)).encrypt(signature + padded)
    if len(box) > MAX_BOX:
        raise ValueError("the content is too long")
    return box


def _json_object(text):
    try:
        value = json.loads(text)
    except (ValueError, RecursionError):
        value = None
    if not isinstance(value, dict):
        raise Refused("malformed")
    return value


def open_message(private, sign_public, device, head, box, now):
    """All checks of the phone except the repeated id. private: nacl PrivateKey. Returns (head, content) as dicts."""
    try:
        plain = SealedBox(private).decrypt(unb64(box))
    except (CryptoError, ValueError, TypeError):
        raise Refused("box") from None
    signature, padded = plain[:64], plain[64:]
    try:
        VerifyKey(sign_public).verify(signed_bytes(bytes(private.public_key), head, padded), signature)
    except (CryptoError, ValueError):
        raise Refused("signature") from None
    h = _json_object(head)
    if h.get("v") != 1:
        raise Refused("version")
    if h.get("dev") != device:
        raise Refused("device")
    if type(h.get("exp")) is not int or type(h.get("iat")) is not int:
        raise Refused("malformed")
    if h["exp"] <= now:
        raise Refused("expired")
    for field in ("id", "event"):
        if not isinstance(h.get(field), str) or not re.fullmatch(r"[0-9a-f]{32}", h[field]):
            raise Refused("malformed")
    try:
        content = _json_object(sodium_unpad(padded, PAD).decode())
    except (CryptoError, ValueError):
        raise Refused("malformed") from None
    if content.get("v") != 1:
        raise Refused("version")
    return h, content


__all__ = ["PrivateKey", "Refused", "SigningKey", "b64", "fingerprint", "make_head", "make_text", "new_id",
           "open_message", "parse_qr", "qr_text", "seal", "unb64"]
