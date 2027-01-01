# Change history

## 2027.01.001

### Fixes

- The lines of the service are in the journal under `sentinel-notify` (they were under `python3`), so
  `journalctl -t sentinel-notify` shows pairings and confirmations too.
- One noisy source or device no longer hides the log lines about the others.

## 2026.12.004

### New

- Statistics for a source about its own phones (`GET /v1/stats`): connected now, last connected, waiting, delivered, expired and
  dropped messages in 24 hours and 7 days, median and worst delay, refused requests. Sentinel 2026.12.203 shows them to its
  superadmin.

### Changes

- A source now learns counts and times about its phones; before, it learned nothing about them. Numbers per phone and hour are
  kept for 8 days, without contents, keys, addresses or a history of messages (see the privacy table in the README).

## 2026.12.003

### Improvements

- `source rename` changes the name of a source; its key and phones stay.
- `source list --json` for monitoring and scripts.
- In a terminal the lists are aligned and the last sign of life shows its age; piped output stays separated by tabs.
- `--version`.
- The housekeeping writes to the database only when something has expired.

## 2026.12.002

### Security

- Pairing, confirming and removing phones and adding, changing and revoking sources are written to the journal (ids only).
- A source key can be bound to addresses: `source add --from`, or `source from NAME NET` for an existing source.
- The nginx example limits connections, counts an IPv6 client by its /64, sends HSTS, hides its version, gives a slow
  request less time and redirects port 80. Copy it again to get this.
- Requests without a valid key that are held at once are capped over all addresses.
- The `Server` header no longer tells the versions of Python and aiohttp.
- A public `listen` address is refused; `check-config` warns about one that reaches beyond the machine without a proxy.
- Examples for the proxy's machine and the container's host: an nftables connection limit, a fail2ban filter and rules
  that close the way to the inner network.

### Changes

- With less than 100 MB of free disk no new messages are taken (the source sends them again).
- A source that has not reported within an hour after it was added is shown as silent.

### Improvements

- New commands: `status`, `device list`, `device remove`, `source rotate` (a new key, the phones stay), `backup` and
  `restore`.
- Urgent messages are delivered before the others.
- `status` shows totals without identities: accepted, dropped by a full queue, expired, refused.
- The log says why requests were refused: wrong key, address limit, or the limit of a key (with its id).
- The service tells systemd when it is ready and is restarted when it stops answering (`Type=notify`, watchdog).
- The database can be migrated by a newer version; dependency lock for Python 3.14; aiohttp is capped to the tested series.
- `source revoke` asks first; scripts have to add `--yes`.

### Fixes

- `/v1/health` fails when the database cannot be written or the disk is nearly full.
- A message that is not urgent no longer pushes an urgent one out of a full queue.

## 2026.12.001

First public release.

### Changes

- Carries notifications from Sentinel Commander to the Sentinel App on a phone that has only the internet, without a VPN and
  without the services of another company.
- A phone is paired with a QR code and a comparison of fingerprints. Every Sentinel has a key of its own.
- A newer message about the same finding replaces the older one. Messages wait for a phone for up to 7 days.
- The phone also gets the days of its user's duty, which Commander takes from its duty roster.
- When a Sentinel stops reporting, the service tells its phones.
- Packages for Debian, Ubuntu, RHEL and derivatives.

### Security

- Messages are encrypted for each phone and signed by the Sentinel: the service cannot read or change them.
- Strictly one way: nothing goes from the phone back to Sentinel.
- Limits for every key and address, keys stored only as hashes, no keys and no content in the log, no root.
