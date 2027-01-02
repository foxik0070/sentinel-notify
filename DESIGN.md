# Design

Česky: [DESIGN.cs.md](DESIGN.cs.md)

## Decisions

- An own service instead of ntfy or Firebase. It runs in a separate container behind an HTTPS proxy.
- Only Sentinel sends, from several instances.
- Strictly one way, from Sentinel to the phone. Nothing travels back: no action, no receipt of a message, no news about what the
  person does.
- One exception, since 2026.12.004, asked for by the owner: a source may read counts and times about its own phones (connected,
  waiting, delivered, expired, delays), shown to the superadmin of Sentinel. Nothing acts on them; the backup way is not used
  because of them. Numbers per phone and hour, kept 8 days.
- Android only.
- One event, one notification: a main way and a backup way, chosen by the user in Commander.

## Parts

| Part | Holds | May |
|---|---|---|
| Source (one per Sentinel) | source key, public keys of its phones | send to its own phones, pair and disconnect them |
| Device (phone) | device key, private key that never leaves it | read its own messages and let them be deleted |
| Administrator | shell of the container | create and revoke source keys; not reachable from the network |

Keys are stored as hashes. Each instance pairs a phone separately, so the keys of two instances are never mixed.

## Pairing

1. A signed-in user asks Commander for a pairing code and gets a QR code: address of the service, one-time code (minutes),
   public signing key of the source.
2. The app makes a key pair and sends the public key with the one-time code; it receives its device key.
3. Commander shows the fingerprint of the phone and the user confirms that it is the same one the phone shows.
   Without this step the service could hand over a key of its own and read the messages.
4. A phone is disconnected in Commander with one click; its key and waiting messages are deleted at once.

## Message

- Content is encrypted by the source for each phone (sealed box, X25519) and signed by the source, so the service can neither
  read nor forge it. It sees the source, the recipient, the time and the padded size.
- Outside the encrypted part: message id, expiry, urgent yes/no. A random event id lets a later message replace an earlier
  one (a resolved finding).
- Libraries for the encryption are existing and maintained ones (libsodium), nothing home-made.

## Delivery

- The app keeps one WebSocket open and after a reconnect reads what it missed. It tells the service which messages it has, and
  the service deletes them; an unread one is deleted after its expiry.
- About a message the source learns only whether the service took it (it is on the disk) or not. When it did not, Commander uses the
  backup way of the user (such as e-mail).
- Every source sends a sign of life. When it stops, the service itself tells its phones that this Sentinel is silent.
- Commander reports this service when it does not answer.

## Limits

- Requests, message size and queue length are limited for every key and address; a wrong key is answered slowly and counted.
- Not root, read-only file system except its data, no access from the container to the inner network.
- No web interface, no registration, no list of devices for anybody but their source.
- Logs hold no keys and no content.
- A source has a quota of waiting bytes, and the sources and connections have a ceiling, so one of them cannot take the disk
  or the memory of the others.
- The service still connects nowhere: warnings for its administrator come from `status --check` run by the machine, and
  metrics are served on the loopback only.
- The automatic daily backup holds no waiting messages: they are worth nothing after days, and a deleted one must not live on.
- Where a source key comes from is noted (last address, salted hashes of networks) to notice a leak; nothing of the kind
  about phones.
- The code went through two reviews with attacks against a running instance; what they found is fixed and has a test. A
  commissioned penetration test was not made.

## Known weak points

- When the network where the service runs is down, nothing is delivered, also from the other instances. The backup way matters.
- Battery use and delivery were not measured over a long time on a real phone yet.
- The app needs a permanent notification icon and an exception from battery saving; some phones stop it anyway.
- The service cannot read or forge a message, but it can delay, reorder or drop it, and nobody notices.
- Because the way is one, Sentinel does not know about a phone that is switched off or lost: a message the service took and the
  phone never picked up is not sent by the backup way. For what must not be missed, do not rely on the app alone.
