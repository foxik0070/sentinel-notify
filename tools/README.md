# Tools for tests

`fake_source.py` and `fake_phone.py` are both ends of [PROTOCOL.md](../PROTOCOL.md), complete with signatures and all checks
of the phone; `wire.py` is the shared part. `tests/vectors.json` holds fixed keys, messages and the expected result of the
phone (written by `make_vectors.py`). They need `requirements-dev.txt` and are not part of the installation.

`pair-check URL` checks an installed service from outside (TLS, health, key, a large body, WebSocket); it needs only aiohttp
and a source key in `SENTINEL_NOTIFY_KEY` or typed when asked.

## Shapes PROTOCOL.md does not spell out

The service and these tools use:

| What | Shape |
|---|---|
| `<id>` of a source and a device | 16 lowercase hexadecimal digits; `device`, `dev` and the addresses hold only this id, not the whole key |
| Fingerprint | lowercase, groups divided by one space: `dd17 88b8 f538 2393 f025` |
| QR text | values are percent-encoded UTF-8 (a space is `%20`) |
| `GET /v1/devices` | `{"devices": [...]}` |
| `GET /v1/device` | `{"state", "name", "source", "since"}`, `source` and `since` as in the frame `state` |
| `confirm`, `alive`, `ack`, `DELETE` | answer `{"ok": true}` |
| `POST /v1/pair` with a wrong, used or old code | `not_found`; with 50 devices already `conflict` |
| A phone whose device was deleted while it was not connected | HTTP 401 at the next connection (4001 only comes on an open one) |
| A good message that comes twice (the service did not learn that the phone has it) | the phone confirms it again and does not show it |
