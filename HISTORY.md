# Change history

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
