# Protocol, version 1

This is the contract between the service, the source (a Sentinel) and the phone. The reasons are in [DESIGN.md](DESIGN.md).
The way is strictly one: from the source to the phone. The source never learns what the person does, nor anything about a single
message after the service took it. About its own phones it can ask only for counts and times (`GET /v1/stats`).
All binary values are base64url without padding, all times are Unix seconds, all bodies are JSON in UTF-8.
Unknown fields are ignored, an unknown `v` is refused.

## Keys

| Key | Made by | Known to |
|---|---|---|
| Source key `src_<id>_<secret>` | administrator of the service | the source; the service holds SHA-256 of the secret |
| Device key `dev_<id>_<secret>` | the service, at pairing | the phone; the service holds SHA-256 of the secret |
| Signing pair (Ed25519) | the source | private: the source only; public: phones, from the QR code |
| Box pair (X25519) | the phone, one for every pairing | private: the phone only; public: the source |

A secret is 32 random bytes. A key travels only in `Authorization: Bearer <key>`, never in an address, and is compared in
constant time.

## Pairing

1. The source calls `POST /v1/pairings` and gets `{"pairing", "code", "expires"}`. The code has 128 random bits, works once and
   for at most 10 minutes (`expires` says until when). The source shows a QR code:
   `sentinel-notify:1?u=<https address of the service>&c=<code>&k=<public signing key>&n=<name of the instance>`
2. The phone calls `POST /v1/pair` with `{"code", "public_key", "name"}` and gets `{"device", "key"}`. The device is
   *pending*: it can connect, nothing can be sent to it.
3. The phone and Commander show the same fingerprint: SHA-256 of `"sentinel-notify-fp-v1" || public signing key || public box
   key`, the first 10 bytes as five groups of four hexadecimal digits. The source takes the public box key from `GET /v1/devices`.
4. The user confirms that the two are the same. The source **stores the public box key it showed** and calls
   `POST /v1/devices/<id>/confirm`. From then on it uses only the stored key, whatever the service answers.

A pending device is deleted after 30 minutes. A source has at most 5 pairings open and 50 devices.

## Message

The source sends `{"device", "head", "box"}`.

- `head` is a **string** holding JSON: `{"v":1,"id","dev","iat","exp","urgent","event"}`. `id` and `event` are 32 hexadecimal
  digits. They say nothing to the service: random, or made with the signing key of the source. `dev` is the device. `exp` is at most 7 days after `iat`. The exact string is signed, nobody re-creates it.
- `text` is the content in JSON (below), padded by `sodium_pad` to a multiple of 1024 bytes.
- `sig` = Ed25519 signature by the source of `"sentinel-notify-msg-v1" || public box key || SHA-256(head) || text`.
- `box` = `crypto_box_seal(sig || text, public box key)`, at most 16 KiB before base64.

The phone opens the box, verifies the signature with the key from the QR code over its **own** public key and the head as
received, checks `v`, `dev` and `exp`, and refuses an `id` it has already seen (it remembers them until `exp`). A message that
fails any check is not shown; the phone counts it and shows the count in the settings.

Content: `{"v":1,"kind","title","text","severity","host","key","at"}`

| Field | Meaning |
|---|---|
| `kind` | `finding`, `resolved`, `digest`, `report`, `test` |
| `severity` | `critical`, `high`, `medium`, `low`, `info` |
| `host`, `key` | the machine and the key of the finding, for the link inside the app; may be empty |
| `at` | when it happened |

A message with the same `event` replaces the earlier one: in the queue of the service and among the notifications of the phone.
Which one is newer is decided by `iat`; when it is the same, the one that comes later wins.

### Messages about a duty

The optional field `what` says that a message is more than a text. A phone that does not know the value treats the message as
one without it, and does not show one that has neither `title` nor `text`.

`"what": "duty"`: the days of the person's own duty. No `kind`, `title` or `text`; **the phone shows no notification.**

`{"v":1,"at","what":"duty","event":"duty","severity":"info","days":[{"from","to","level"}],"until"}`

| Field | Meaning |
|---|---|
| `days` | the person's duties of this month and, when it is planned, of the next one. `from` and `to` are ISO 8601 with the offset, `to` is not included, it may be on the next day. `level` is `L1` or `L2`. An empty list = no duty any more |
| `until` | the last day the list covers, `2027-01-31` |

- It replaces everything the phone knew about the duties of this source. `head.event` is the same for every such message of one
  person, so a waiting older one is replaced; `iat` grows with every message, an older one is refused as for any event.
- It is sent when the days change, to a new phone, and again after 6 days at the latest, because a message waits at most 7.
- During an L2 duty the phone rings for critical messages of this source, whatever its own schedule says.

`"what": "duty_start"`: the critical findings that are open when the person's duty starts. At most one per person and day.

`{"v":1,"at","what":"duty_start","kind":"digest","title","text","severity":"critical","host":"","key":""}`

- The phone rings for it as for a critical finding, not as for an ordinary `digest`.
- It leaves out its own summary at the start of the active time when that start falls within 15 minutes before or after the
  start of the duty, so that only one of them rings. Whichever comes first wins; the later one is shown without a sound.
- It does not come when nothing critical is open, so the phone must not wait for it: its own summary is planned as usual and
  cancelled when the message arrives.
- A phone that knows only `kind` shows an ordinary digest.

## Requests of the source

| Request | What it does |
|---|---|
| `POST /v1/pairings` | opens a pairing |
| `DELETE /v1/pairings/<id>` | cancels an open pairing of the source, its code stops working (since 2027.01.002) |
| `GET /v1/devices` | its devices: only what pairing needs: `id, name, public_key, state (pending/active), pairing`; `pairing` is the id from `POST /v1/pairings` the device came from |
| `POST /v1/devices/<id>/confirm` | makes a device active |
| `DELETE /v1/devices/<id>` | deletes the device, its key and its messages, and closes its connection |
| `POST /v1/messages` `{"messages": [...]}` | at most 50; answers `{"results": [{"id", "ok", "error"}]}` in the same order, see below |
| `POST /v1/alive` `{"next": seconds}` | sign of life; the source is silent when the next one is late by more than a half |
| `GET /v1/stats` | counts and times of its active phones, see below (since 2026.12.004; an older service answers 404) |

### Statistics

```
{"now", "kept_days": 8,
 "phones": [{"id", "connected", "seen", "waiting", "day": W, "week": W}],
 "total": {"connected", "waiting", "day": W, "week": W},
 "hours": [[start of the hour, delivered, not delivered]]}
W = {"delivered", "expired", "dropped", "refused", "median", "worst"}
```

`seen` is when the phone was last connected or read its messages, `null` when never. `day` covers the last 24 hourly periods and
`week` the last 168, the current one included; `hours` holds only hours of the week with something in them. Delays are seconds
from taking a message to its acknowledgement; `median` is the upper bound of the class half of the deliveries fit under (1, 2, 5,
10, 30, 60, 120, 300, 600, 1800, 3600, 21600, 86400, 604800), never above `worst`; both are `null` without a delivery. `total`
also counts requests refused for the key of the source itself.

### What the answer about a message means

- `ok: true`: the service has **taken** the message. It was written to the disk before the answer, so it survives a restart and a
  power failure. It does not mean that the phone has it, and nobody will tell the source about this message.
- Also `ok: true`, and nothing new is stored: the same `id` still waits, or a newer message of the same `event` does.
- `ok: false`: not taken. `error` is `bad_request` (wrong or already expired), `not_found` (not a device of this source),
  `conflict` (the device is still pending), `too_large` or `full` (the waiting messages of the source take all the room it
  has; since 2027.01.002).
- Any other answer than 200, or none: count nothing as taken and send it again with the same `id`. Repeating is always safe: the
  phone shows an `id` only once.
- **A full queue is not visible to the source.** The answer is `ok: true` as always. The service first deletes the oldest waiting
  message that is not urgent. When all are urgent, a new urgent message replaces the oldest of them, and a new one that is not
  urgent is not stored.
- A message that nobody picked up is deleted when it expires. The source is not told.

## Requests of the phone

| Request | What it does |
|---|---|
| `GET /v1/ws` (WebSocket) | sends all waiting messages, then new ones; urgent ones first, otherwise in the order they came |
| `GET /v1/messages` | all waiting messages, `{"messages": [{"head", "box"}]}`, without a permanent connection, in the same order |
| `POST /v1/ack` `{"id"}` | "I have it"; answers `{"ok": true}` also when the message no longer waits |
| `GET /v1/device` | `state`, name of the device, state of the source |
| `DELETE /v1/device` | the phone disconnects itself |

Frames from the service: `{"t":"msg","head","box"}`, `{"t":"state","device":"pending|active","source":"ok|silent","since"}`.
Frame from the phone: `{"t":"ack","id"}` ("I have it"); the service deletes the message and only counts it. The service sends a WebSocket ping every 4
minutes and closes a connection that does not answer. One connection for a device: a new one closes the old one (code 4000).
Close code 4001 means the device no longer exists: the phone deletes the pairing. When the service stops it closes with code
1001 and the reason `retry=<seconds>` (5 to 60): the phone should wait that long before it connects again.

A source may have a second key with a limited scope, made by the administrator; a request outside the scope is `unauthorized`.

The state of the source is a statement of the service, not of the source: the phone words it that way.

## Rules for the phone

- **401 when connecting:** stop, ask the user to pair again, keep the pairing until they decide. Only close code 4001 deletes it.
- **A message already accepted that comes again:** not shown, acknowledged again (the service did not get the first answer, or the source repeated the message).
- **A message that fails a check:** never acknowledged, counted once for its `id`; it comes again until it expires.
- **An older message of the same event** (smaller `iat`): acknowledged, does not replace the newer one.
- **Close code 4000:** wait at least 5 minutes or until the app is opened, otherwise two copies would keep closing each other.

## Answers and limits

Errors: `{"error": "<word>"}` with 400 `bad_request`, 401 `unauthorized`, 404 `not_found`, 409 `conflict`, 413 `too_large`,
429 `slow_down` (with `Retry-After`; also when too many requests without a valid key are being held at once, when the source
is paused by the administrator, when no more phones may be connected, or when the database is held by another process),
503 `unavailable` (with `Retry-After`: the service is stopping, nothing of the request was done). A foreign device is `not_found`, the same as one that does not exist.
500 `internal` is an error of the service (such as a full disk): nothing from the request was done. With less than 100 MB of
free disk `POST /v1/messages` answers so; reading and confirming still work.

| Limit | Value |
|---|---|
| Body | 2 MiB for `/v1/messages`, 8 KiB elsewhere |
| Messages waiting for a device | 500; the oldest not urgent one is dropped first |
| Reading | `GET /v1/messages` at most 2 minutes and 2 at once for a device |
| Connection | pings, pongs and useless frames of the phone count as requests of its key; over the limit it is closed (code 1008), and also after more than 1 MiB from the phone in a minute |
| `head` | 1024 bytes |
| Requests | 120 a minute for a key, 10 a minute for an address without a valid key, 60 a minute for an address on `GET /v1/health` |
| Compressed requests | refused: any request with `Content-Encoding` gets 400 `bad_request` |

`GET /v1/health` answers `{"ok": true}` and nothing else, or 500 `internal` when the database cannot be written or the disk is
nearly full (looked up at most every 10 seconds).

A source that has not sent any sign of life within an hour after it was added (and after the service started) is `silent`.
