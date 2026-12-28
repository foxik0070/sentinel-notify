import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tools")]

import pytest
import pytest_asyncio


@pytest.fixture(autouse=True)
def fast_refusal(monkeypatch):
    from sentinel_notify import app
    monkeypatch.setattr(app, "WRONG_KEY_DELAY", 0.01)


@pytest_asyncio.fixture
async def env(tmp_path):
    from helpers import Env
    async with Env(tmp_path) as e:
        yield e
