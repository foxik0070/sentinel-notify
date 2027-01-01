"""The journal of the service: its name there and what one noisy source can hide."""
import logging
from pathlib import Path

from sentinel_notify import logs

ROOT = Path(__file__).resolve().parent.parent


def _record(name, msg, *args):
    return logging.LogRecord(name, logging.WARNING, __file__, 1, msg, args, None)


def test_one_noisy_source_does_not_hide_the_others():
    f = logs.FewLines(clock=lambda: 0.0)
    noisy = [f.filter(_record("sentinel_notify", "source %s: refused", 1)) for _ in range(20)]
    assert noisy.count(True) == logs.LINES_A_MINUTE
    assert f.filter(_record("sentinel_notify", "source %s: refused", 2))


def test_the_followed_lines_are_bounded():
    f = logs.FewLines(clock=lambda: 0.0)
    written = sum(f.filter(_record("sentinel_notify", "source %s: refused", i)) for i in range(1000))
    assert len(f.seen) <= logs.MAX_KEYS + 1 and written == logs.MAX_KEYS + logs.LINES_A_MINUTE


def test_values_of_another_library_do_not_multiply_its_lines():
    f = logs.FewLines(clock=lambda: 0.0)
    written = sum(f.filter(_record("uvicorn.error", "bad request from %s", i)) for i in range(50))
    assert written == logs.LINES_A_MINUTE


def test_the_service_writes_under_its_own_name():
    assert "\nSyslogIdentifier=sentinel-notify\n" in (ROOT / "service/sentinel-notify.service").read_text()
