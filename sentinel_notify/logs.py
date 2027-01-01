"""Logging that cannot leak a key or a message: of an error only its type and the places in the code are written, of a
message of another library only its fixed text without the values."""
import logging
import time
import traceback

LINES_A_MINUTE = 5
MAX_KEYS = 100          # different lines followed at once


class FewLines(logging.Filter):
    """The same line at most 5 times a minute: a client can cause errors as fast as it likes. Lines about different
    sources or devices are counted apart. Audit lines are all written: each is a change that a valid key made."""

    def __init__(self, clock=time.monotonic):
        super().__init__()
        self.clock = clock
        self.seen = {}      # line -> [start of the minute, lines written, lines left out]

    def filter(self, record):
        if getattr(record, "audit", False):
            return True
        now = self.clock()
        text = (record.name, str(record.msg).split("\n", 1)[0])
        # With the values of our own lines: one noisy source must not hide the others. Another library's values are
        # never written, so they do not make its lines different.
        key = (*text, str(record.args)[:300]) if record.name.startswith("sentinel_notify") else text
        if key not in self.seen and len(self.seen) >= MAX_KEYS:
            self.seen = {k: v for k, v in self.seen.items() if now - v[0] < 60}
            if len(self.seen) >= MAX_KEYS:
                key = text
        entry = self.seen.setdefault(key, [now, 0, 0])
        record.left_out = 0
        if now - entry[0] >= 60:
            record.left_out = entry[2]
            entry[:] = [now, 0, 0]
        entry[1] += 1
        if entry[1] > LINES_A_MINUTE:
            entry[2] += 1
            return False
        return True


def audit(text, *args):
    """Who may send and which phones there are has changed. Only kinds and ids: no names, keys or codes."""
    logging.getLogger("sentinel_notify").info(text, *args, extra={"audit": True})


class SafeFormatter(logging.Formatter):
    def format(self, record):
        own = record.name.startswith("sentinel_notify")
        text = record.getMessage() if own else str(record.msg).split("\n", 1)[0][:200]
        line = f"{record.levelname} {record.name}: {text}"
        error = record.exc_info[1] if record.exc_info else None
        if error is not None:
            places = " < ".join(f"{f.filename.rsplit('/', 1)[-1]}:{f.lineno}"
                                for f in reversed(traceback.extract_tb(error.__traceback__)[-6:]))
            line += f" [{type(error).__name__} at {places}]"
        if getattr(record, "left_out", 0):
            line += f" ({record.left_out} more not written)"
        return line


def handler():
    h = logging.StreamHandler()
    h.setFormatter(SafeFormatter())
    h.addFilter(FewLines())
    return h


def setup():
    logging.basicConfig(level=logging.INFO, handlers=[handler()], force=True)
