"""Requests a minute, and whose address a request comes from."""
import ipaddress
import math
from collections import OrderedDict, deque

WINDOW = 60


class Limiter:
    """At most `limit` hits in any 60 seconds for one key. Holds at most `entries` keys, the oldest are forgotten."""

    def __init__(self, limit, clock, entries=10000):
        self.limit, self.clock, self.entries = limit, clock, entries
        self.hits = OrderedDict()

    def hit(self, key):
        """Counts one hit. Returns 0, or the seconds to wait when the limit is used up (then nothing is counted)."""
        now = self.clock()
        times = self.hits.setdefault(key, deque())
        while times and times[0] <= now - WINDOW:
            times.popleft()
        if len(times) >= self.limit:
            return max(1, math.ceil(times[0] + WINDOW - now))
        times.append(now)
        self.hits.move_to_end(key)
        if len(self.hits) > self.entries:
            self.hits.popitem(last=False)
        return 0

    def prune(self):
        now = self.clock()
        while self.hits:
            key, times = next(iter(self.hits.items()))
            if times and times[-1] > now - WINDOW:
                break
            del self.hits[key]


def _address(text):
    try:
        address = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    return getattr(address, "ipv4_mapped", None) or address


def client_address(peer, forwarded, trusted):
    """The client as text for the limits; an IPv6 client is its /64 network, which one customer usually has whole."""
    address = client_ip(peer, forwarded, trusted)
    if address is None:
        return "unknown"
    if address.version == 6:
        return str(ipaddress.ip_network((int(address), 64), strict=False))
    return str(address)


def client_ip(peer, forwarded, trusted):
    """The address of the client, or None when it cannot be told.

    `forwarded` (values of X-Forwarded-For) is read only when `peer` is a trusted proxy, and from the right end: a
    proxy appends, so what stands before the first address that is not a trusted proxy was written by the client."""
    address = _address(peer or "")
    if address is None:
        return None
    if within(address, trusted):
        for hop in reversed(",".join(forwarded).split(",")):
            hop = _address(hop)
            if hop is None:
                break
            address = hop
            if not within(hop, trusted):
                break
    return address


def within(address, networks):
    return any(address.version == n.version and address in n for n in networks)
