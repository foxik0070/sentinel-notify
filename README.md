# Sentinel Notify

![Sentinel Notify](assets/banner.gif)

A small service that carries notifications from Sentinel to the Sentinel App on a phone. The phone needs only the internet,
no VPN, and Sentinel itself stays closed. The service stands between them and cannot read what it carries. The way is strictly
one: nothing is sent back from the phone, and Sentinel learns only counts and times about its phones ([statistics](#statistics-for-sentinel)),
never what the person does with a notification.

```
Sentinel Commander ─┐  HTTPS, source key (send only)        ┌─ phone A
                    ├──────────────► Sentinel Notify ◄──────┤
another instance ───┘   encrypted content    device key     └─ phone B
                                             (outgoing connection of the app, reads its own messages only)
```

- [DESIGN.md](DESIGN.md): the decisions and the reasons.
- [PROTOCOL.md](PROTOCOL.md): the contract between the service, Sentinel and the app.
- [tools/README.md](tools/README.md): a source and a phone for tests.

## What the operator of the service can and cannot see

| Whoever runs the service sees | They do not see |
|---|---|
| names of the sources and the phones | the title and the text of a notification |
| which source sends to which phone, when, whether it is urgent, how long it is valid, its size rounded up to 1 KiB | the machine a notification is about, its severity (only urgent or not) |
| which messages belong to the same event | private keys; keys and pairing codes are stored only as SHA-256 |
| when a phone is connected, and which messages still wait for it | what the person does with a notification: the app does not say it to anybody |
| addresses of the clients, in the log of the proxy | the account in Sentinel a phone belongs to |
| for each phone and hour how many messages were delivered (and how fast), expired or were dropped, and requests refused; when a phone was last connected | which message a number stands for |

From this they can work out more: when a finding and its solution carry the same event, they know how long the finding was open.
A test message is recognised by its validity of 10 minutes. Days of a duty are sent again within 6 days under the same event, so
they can guess who has them.

They **cannot** read a message, change one or make a false one: the phone shows only what its Sentinel has signed for it. They
**can** delay, drop or reorder messages, and nobody would notice. A service that puts its own key in place of the key of a phone
is caught by the comparison of the fingerprints, so do not skip it when pairing.

Whoever gets hold of a source key can list and delete the phones of that source, read their statistics, start pairings and keep
saying that Sentinel is alive. A notification made with it is refused by the phones, because the signing key never leaves Sentinel. See [Sources](#sources).

Deleted messages are overwritten in the database, and within about a minute they are gone from its log file too. A copy made by a
backup keeps what it had. The log of the service holds no keys, no content and no addresses of clients.

Every opened pairing, paired, confirmed and removed phone, and every added, changed and revoked source is written to the
journal with its ids only: `journalctl -t sentinel-notify`.

### Statistics for Sentinel

Since 2026.12.004 a source can ask for numbers about **its own** phones (`GET /v1/stats`); Sentinel shows them to its superadmin,
who also sees whose phone is which. Per phone and in total: connected now, last connected, waiting messages, and for the last
24 hours and 7 days delivered, expired and dropped messages, median and worst delay, and refused requests.

| Kept for this | For how long |
|---|---|
| numbers per phone and hour: delivered in each class of delay with the longest one, expired, dropped, refused requests | 8 days |
| the time a phone was last connected (one value per phone, overwritten) | while the phone is paired |
| the time the service took a waiting message | while the message waits |

There is no history of single messages: no row outlives its message. Contents, keys and addresses are not part of it. Removing a
phone removes its numbers. Refused requests without a valid key belong to nobody and are in no statistics.

## What you need

| Part | Where from |
|---|---|
| [Sentinel Commander](https://github.com/foxik0070/Sentinel-Commander) 2026.12.196 or newer | it sends the notifications; it has to reach this service over HTTPS |
| [Sentinel App](https://github.com/foxik0070/sentinel-app) 2026.12.008 or newer | an Android phone; the signed APK is a file of the release of the app, or you build it yourself |
| A machine for this service | a container of its own is best: 1 CPU, 256 MB of memory, 2 GB of disk, no access to the inner network; Python 3.11 or newer: Debian 12, Ubuntu 24.04, RHEL 9 and newer |
| An HTTPS address that phones reach from the internet | a domain name, a certificate Android trusts (such as Let's Encrypt) and a proxy such as nginx or Caddy |
| Exact time | on the machine with Sentinel: messages from a clock more than 5 minutes ahead are refused |

## Installation

From an empty machine to the first notification. The example uses the name `notify.example.org`; after every step it says what you
should see.

### 1. Name and firewall

Point the name in DNS to the public address of the machine with the proxy. From the internet allow only TCP 443, and 80 when the
certificate comes from Let's Encrypt. Port 5058 of the service must never be open to the internet: it has no TLS.

*You should see:* `getent hosts notify.example.org` prints the public address.

### 2. The package

Signed packages, the last three versions, are in the package repository <https://repo.foxik-iot.cz/sentinel>. Add it once; updates
then come with the usual system upgrade.

```bash
# Debian and Ubuntu
curl -fsSLO https://repo.foxik-iot.cz/sentinel-release.asc
gpg --show-keys --fingerprint sentinel-release.asc       # must match the fingerprint below
sudo install -D -m 644 sentinel-release.asc /etc/apt/keyrings/sentinel-release.asc
echo "deb [signed-by=/etc/apt/keyrings/sentinel-release.asc] https://repo.foxik-iot.cz/sentinel/deb stable main" \
  | sudo tee /etc/apt/sources.list.d/sentinel.list
sudo apt update && sudo apt install sentinel-notify

# RHEL and derivatives
curl -fsSLO https://repo.foxik-iot.cz/sentinel-release.asc
gpg --show-keys --fingerprint sentinel-release.asc       # must match the fingerprint below
sudo install -m 644 sentinel-release.asc /etc/pki/rpm-gpg/RPM-GPG-KEY-sentinel-release
sudo curl -fsSo /etc/yum.repos.d/sentinel.repo https://repo.foxik-iot.cz/sentinel.repo
sudo dnf install sentinel-notify
```

Fingerprint of the release key:

```
A221 EB81 4566 FCCE 99B1  9EBF 240E E2E1 1D07 03AC
```

The installation builds a Python environment of its own, so it needs access to PyPI. On RHEL 9 the package brings a newer Python.

*You should see:* `systemctl is-active sentinel-notify` says `inactive`: the package starts nothing. It has made:

| Path | What it is |
|---|---|
| `/opt/sentinel-notify/` | the program, its Python environment and examples for the proxy in `service/` |
| `/usr/bin/sentinel-notify` | the command of the administrator |
| `/usr/lib/systemd/system/sentinel-notify.service` | the systemd unit |
| `/etc/sentinel-notify/notify.conf` | the [configuration](#configuration); it holds no secrets |
| `/var/lib/sentinel-notify/` | the data; made by systemd at the first start |

### 3. The service

When the proxy runs on the same machine, the configuration can stay as it is.

```bash
sudo sentinel-notify check-config
sudo systemctl enable --now sentinel-notify
sleep 2; curl -s http://127.0.0.1:5058/v1/health
```

*You should see:*

```
The configuration is correct: 127.0.0.1:5058, data in /var/lib/sentinel-notify
{"ok": true}
```

The service runs as the user `sentinel-notify` without any capability, writes only to its data directory, cannot open connections
to the internet, and systemd starts it again when it ends. Nothing of this needs a setting.

### 4. The proxy with TLS

**nginx.** Get the certificate first, because the example refers to its files.

```bash
# Debian and Ubuntu
sudo apt install nginx certbot python3-certbot-nginx
sudo certbot certonly --nginx -d notify.example.org --deploy-hook "systemctl reload nginx"
sudo cp /opt/sentinel-notify/service/nginx.example.conf /etc/nginx/sites-available/sentinel-notify
sudo sed -i 's/notify\.example\.org/<your name>/' /etc/nginx/sites-available/sentinel-notify
sudo ln -s ../sites-available/sentinel-notify /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```

On RHEL and derivatives put the file into `/etc/nginx/conf.d/sentinel-notify.conf`. With SELinux nginx may connect to the service only
after `sudo setsebool -P httpd_can_network_connect 1`.

**Caddy** gets and renews the certificate by itself: put [the example](service/Caddyfile.example) with your name into
`/etc/caddy/Caddyfile` and run `sudo systemctl reload caddy`.

*You should see* from a computer **outside** your network, without a warning about the certificate:

```
$ curl https://notify.example.org/v1/health
{"ok": true}
$ curl https://notify.example.org/v1/devices
{"error": "unauthorized"}
```

Any other proxy has to:

- pass WebSocket on (`Upgrade` and `Connection`),
- keep a quiet connection open for more than 4 minutes,
- allow a body of 2 MiB,
- send the address of the client in `X-Forwarded-For`, and not believe the one the client sent,
- refuse a body on GET and limit requests per address, if it can. The nginx example does both; Caddy has no such limit built in:
  add [the nftables limit](service/nftables-limit.example.nft) and, to block addresses that keep being refused,
  [the fail2ban filter](service/fail2ban.example.conf).

#### The proxy on another machine

Here the proxy is `192.0.2.10` and the service `192.0.2.20`:

1. In `/etc/sentinel-notify/notify.conf`: `listen = 192.0.2.20`, `trusted_proxies = 192.0.2.10`.
2. The unit allows only the machine itself, so allow the proxy: `sudo systemctl edit sentinel-notify`

   ```
   [Service]
   IPAddressAllow=192.0.2.10
   ```
3. `sudo systemctl restart sentinel-notify`, and in the example of the proxy change `127.0.0.1:5058` to `192.0.2.20:5058`.

The connection between them is not encrypted: it must not leave a network you trust.

#### Close the way to the inner network

The service is reachable from the internet, so count on it being taken over one day. Block connections from its container to your
inner network in the firewall of the host. The unit forbids them as well (`IPAddressDeny=any`), but in some unprivileged containers
systemd cannot filter addresses and only writes a warning (`journalctl -b | grep -i firewalling`). Ready rules for the
host of a container: [service/nftables-isolate.example.nft](service/nftables-isolate.example.nft).

### 5. A key for Sentinel

```bash
sudo sentinel-notify source add "Home"
```

*You should see* a key that starts with `src_`. It is shown only now.

### 6. Connect Sentinel

As a superadmin open **Notifications & Integrations → Phone application**. Enter `https://notify.example.org` and the key, switch it
on and save. When the name leads to an internal address from the server, list it first in `notify_internal_hosts` in Sentinel's
`config.yaml`.

*You should see* in Sentinel *The service answers and accepted the key.* Within 5 minutes `sudo sentinel-notify source list` shows
the last sign of life of *Home*.

### 7. Pair a phone

1. In Sentinel open **My notifications → Add a phone**. A QR code appears; it works once and for 10 minutes.
2. In the app, signed in to the same Sentinel, open **More → Notifications and schedule → Pair the phone** and scan it.
3. Both show a **fingerprint**. Compare it whole. The same: confirm it in the app, then press **It matches** in Sentinel. Different:
   press **It does not match** and tell the administrator when it happens again.
4. **Send test** next to the phone.

*You should see* the notification on the phone, also with Wi-Fi switched off. In Sentinel choose under **Which way it goes** what the
app gets.

Every person pairs their own phones. An unconfirmed phone is deleted after 30 minutes.

## Configuration

`/etc/sentinel-notify/notify.conf`, one section `[notify]`. An unknown name is an error, so a typing mistake does not go unnoticed.
After a change: `sudo sentinel-notify check-config && sudo systemctl restart sentinel-notify`.

| Setting | Meaning | Default |
|---|---|---|
| `listen`, `port` | address for the proxy; an IP address, not a name; a public address is refused, and `check-config` warns when the service listens beyond this machine without a proxy it could mean | `127.0.0.1`, `5058` |
| `trusted_proxies` | who may tell the address of the client in `X-Forwarded-For`; addresses or networks with commas | `127.0.0.1, ::1` |
| `data_dir` | the only place the service writes to; with another one also set `ReadWritePaths` in the unit | `/var/lib/sentinel-notify` |

## Installation without the package

It needs Python 3.11 or newer. As root:

```bash
apt install python3-venv git curl sudo
adduser --system --group --home /nonexistent --no-create-home sentinel-notify
git clone https://github.com/foxik0070/sentinel-notify /opt/sentinel-notify && cd /opt/sentinel-notify
python3 -m venv venv
venv/bin/pip install --require-hashes --no-deps -r requirements-py313.lock      # the file for your Python version
install -D -m 644 notify.example.conf /etc/sentinel-notify/notify.conf
install -m 755 service/sentinel-notify /usr/bin/sentinel-notify
install -m 644 service/sentinel-notify.service /etc/systemd/system/
systemctl daemon-reload
```

Then continue with [step 3](#3-the-service).

### Moving to the package

First remove what was put in by hand: the unit in `/etc` would win over the one from the package. Add the package repository as
described in [Installation](#2-the-package), then as root:

```bash
systemctl disable --now sentinel-notify
rm /etc/systemd/system/sentinel-notify.service /usr/bin/sentinel-notify
rm -r /opt/sentinel-notify
systemctl daemon-reload
apt install sentinel-notify                  # or: dnf install sentinel-notify
systemctl enable --now sentinel-notify
```

The data, the configuration, the user and the paired phones stay. Your changes from `systemctl edit` are in
`/etc/systemd/system/sentinel-notify.service.d/` and stay in force.

## Sources

A source is one Sentinel that may send. Its key is made only on the machine with the service, never over the network:

```bash
sudo sentinel-notify source add "Home"       # prints the key once; put it into the settings of that Sentinel
sudo sentinel-notify source list                   # --json for scripts
sudo sentinel-notify source rename "Home" "Flat"   # key and phones stay
sudo sentinel-notify source rotate "Home"    # a new key, the phones stay; the old key stops at once
sudo sentinel-notify source revoke "Home"    # deletes the key, its phones and waiting messages
```

`revoke` says how many phones go with the source and asks first; in a script add `--yes`.

A key can be bound to the addresses the service sees that Sentinel under (its public address when it comes from the internet).
A leaked key is then of no use from anywhere else: it is answered like a wrong one and the log names the source.

```bash
sudo sentinel-notify source add "Office" --from 192.0.2.0/24    # may be given more than once
sudo sentinel-notify source from "Home" 203.0.113.7             # an existing source; its phones stay
sudo sentinel-notify source from "Home" any                     # from anywhere again
```

Behind a proxy this needs `X-Forwarded-For` and `trusted_proxies` set as above. An older version of the service, after a
downgrade, does not apply the restriction.

The service has to be started once before the first key, then it may run meanwhile. More Sentinels may use one service: each gets a
key of its own and sees only its own phones. Connected phones of a revoked source are closed within 10 seconds and forget the pairing.

**A leaked key:** `source rotate`, enter the new key in Sentinel, then look at `device list` and remove any phone you do
not know. Open pairings end with the old key. When in doubt, revoke the source, add it again and pair the phones again.

`source list` marks a Sentinel as *silent* when its sign of life is late by more than a half. Sentinel sends it every 5 minutes, so
that is after about 8 minutes; the phones are told at the same time. A source that never reported is silent after an hour.

## Phones and state

```bash
sudo sentinel-notify device list                    # source, id, name, state, when paired, waiting messages
sudo sentinel-notify device remove 0123456789abcdef # a lost phone that cannot be disconnected from Sentinel; asks first
sudo sentinel-notify status                         # size of the database, free disk, waiting messages, totals
```

The totals in `status` are numbers only: messages accepted, dropped by a full queue, expired and requests refused.
Refusals are counted once a minute. Nothing of this is told to a source.

## Backup

Everything is in `/var/lib/sentinel-notify/notify.db`. Without it every phone must be paired again; waiting messages are
worth nothing after a few days. A copy, also while the service runs, into a new file readable only by root:

```bash
sudo sentinel-notify backup /root/notify-backup.db
```

Restore, with the service stopped:

```bash
sudo systemctl stop sentinel-notify
sudo sentinel-notify restore /root/notify-backup.db      # checks the file, then asks (--yes: no question)
sudo systemctl start sentinel-notify && sudo sentinel-notify source list
```

A source or a phone deleted after the backup works again: delete it once more (after `source rotate` the old key works
again: rotate once more). Keep the copy on another machine and only for administrators: it holds the names of the phones
and the encrypted messages that waited.

## Update and removal

The package updates with the system (`apt upgrade`, `dnf upgrade`) and restarts the service when it was running. An installation
without the package, as root (the public repository keeps no history, so `git pull` would not work):

```bash
cd /opt/sentinel-notify && git fetch && git reset --hard origin/main
venv/bin/pip install --require-hashes --no-deps -r requirements-py313.lock
install -m 755 service/sentinel-notify /usr/bin/sentinel-notify
install -m 644 service/sentinel-notify.service /etc/systemd/system/ && systemctl daemon-reload
sentinel-notify check-config && systemctl restart sentinel-notify
```

Waiting messages survive a restart and the phones connect again by themselves. The service tells systemd when it is
ready and then that it is alive; when it stops answering for a minute, systemd restarts it (`WatchdogSec` in the unit).

2026.12.004 adds tables for the statistics and one column; older programs still open the database.

**Back to an older version:** the repository keeps the last three (`apt list -a sentinel-notify`,
`dnf list --showduplicates sentinel-notify`). Copy the database first. When the older program does not know the database, it
refuses to start and says `the database has version …`; install the newer one again.

**Removal** (`apt remove`, `dnf remove`) stops the service and keeps `/etc/sentinel-notify` and `/var/lib/sentinel-notify`. Before you
delete them, switch the phone application off in Sentinel, otherwise it reports the service as broken.

## Limits

| Limit | Value |
|---|---|
| Requests of one key | 120 a minute |
| Requests of one address without a valid key | 10 a minute (IPv6: one /64 network); every wrong key waits a second for the answer |
| Requests held at once, all addresses | 32 with a wrong key, 16 bodies of a pairing; more get `429` at once |
| Free disk space | below 100 MB no new messages are taken and `/v1/health` fails |
| `GET /v1/health` from one address | 60 a minute |
| One phone's connection | 1 MiB a minute from the phone; one that does not read is closed within seconds after it is replaced or deleted |
| One request | 50 messages, 2 MiB; elsewhere 8 KiB |
| One message | 16 KiB encrypted, valid for at most 7 days |
| Messages waiting for a phone | 500; the oldest not urgent one is dropped first, and urgent ones are not pushed out by others. Urgent ones are delivered first |
| Reading all messages at once (`GET /v1/messages`) | 2 minutes, 2 at the same time for a phone |
| Phones of one source | 50, and 5 open pairings |
| Memory of the service | 192 MB, then systemd restarts it; it uses about 40 MB with 50 phones |

In the worst case one source takes about 500 MB of disk: 450 MB for messages (50 phones, 500 messages of the largest size
each) and the write-ahead log. The file does not shrink again, but the space is used for new messages.

## Troubleshooting

| What you see | What to do |
|---|---|
| Sentinel refuses the address of the service | it must be `https://` without a path; when the name leads to an internal address, list it in `notify_internal_hosts` in Sentinel's `config.yaml` |
| `the directory … does not exist` after `source add` | start the service once, systemd makes the directory |
| A monitoring check of `/v1/health` gets 401 | it must send GET, not HEAD |
| Sentinel says that the service refuses messages | the clock of the machine with Sentinel is wrong |
| The service does not start | `journalctl -u sentinel-notify`, `sentinel-notify check-config` |
| `belongs to root` (when a command runs) | the data directory must belong to the user `sentinel-notify`: `chown -R sentinel-notify: /var/lib/sentinel-notify` |
| Phones connect again every minute | the proxy closes quiet connections: `proxy_read_timeout 10m` |
| A phone cannot connect, `curl` works | the proxy does not pass `Upgrade` and `Connection` on |
| Many clients get `slow_down` (429) at once | the service sees the address of the proxy instead of theirs: check `trusted_proxies` and `X-Forwarded-For` |
| 502 from the proxy, the service runs | the proxy is on another machine and `IPAddressAllow` is missing |
| `unauthorized` (401) | the key was revoked or copied wrong; a phone has to be paired again |
| `conflict` (409) when pairing | 5 open pairings (wait 10 minutes) or 50 phones already |
| `requests without a valid key were refused` in the log | `wrong or missing key`: somebody is guessing or an old phone is still trying; `address limit`: too many of those from one address. The addresses are in the log of the proxy |
| `requests over the limit of their key were refused` in the log | the source or phone with that id (`source list`, `device list`) asks more than 120 times a minute |
| `(N more not written)` in the log | the same error came more than 5 times in a minute; only the first five lines are written |
| The phone says that Sentinel is silent | that Sentinel stopped sending a sign of life: check it and its way to the internet |
| Notifications come late or not at all, the service runs | let the app run in the background (exception from battery saving in Android) and check that its permanent notification is there |

## Tests

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

## License

[PolyForm Noncommercial 1.0.0](LICENSE). You may use, study and modify the software for any noncommercial purpose (personal use, research, education, public institutions). Commercial use, including selling it or offering it as a paid service, requires written permission from the author.

Contributions are welcome as pull requests; the author decides what is merged.

Copyright © 2026 foxik0070.
