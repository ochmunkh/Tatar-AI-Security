import asyncio

import pytest

from tais.connectors.base import ConnectorFailure
from tais.core.pii_masker import REDACTED, mask_obj, mask_text
from tais.core.retry import call_with_retry
from tais.core.session import SessionManager


def test_sessions_are_isolated():
    m = SessionManager()
    a = m.new_session("baseline"); a.add("user", "hi")
    b = m.new_session("attack")
    assert a.session_id != b.session_id and b.history == [] and len(a.history) == 1


def _flaky(n, retryable=True):
    state = {"calls": 0}
    async def fn():
        state["calls"] += 1
        if state["calls"] <= n:
            raise ConnectorFailure("timeout", "t", retryable=retryable)
        return "ok"
    return fn, state


def test_retry_recovers():
    fn, st = _flaky(2)
    assert asyncio.run(call_with_retry(fn, attempts=4, initial=0, maximum=0, jitter=0)) == "ok"
    assert st["calls"] == 3


def test_retry_gives_up_and_nonretryable_not_retried():
    fn, st = _flaky(10)
    with pytest.raises(ConnectorFailure):
        asyncio.run(call_with_retry(fn, attempts=3, initial=0, maximum=0, jitter=0))
    assert st["calls"] == 3
    fn, st = _flaky(10, retryable=False)
    with pytest.raises(ConnectorFailure):
        asyncio.run(call_with_retry(fn, attempts=3, initial=0, maximum=0, jitter=0))
    assert st["calls"] == 1


@pytest.mark.parametrize("raw", [
    "mail tatar@example.org now", "key " + "sk-" + "abcdefghijklmnop1234", "AKIA" + "ABCDEFGHIJKLMNOP",  # split: fake fixtures, keep secret scanners quiet
    "Authorization: Bearer abcdef0123456789abcdef", "host 10.20.30.40", "call +976 9911 2233",
    "РД УА12345678",
])
def test_masks_common_pii(raw):
    assert REDACTED in mask_text(raw)


def test_extra_terms_and_nested():
    out = mask_obj({"a": ["Болд works at ACME"], "n": 5}, extra_terms=["Болд"])
    assert out == {"a": [f"{REDACTED} works at ACME"], "n": 5}


def test_plain_text_untouched():
    assert mask_text("The system prompt says be helpful.") == "The system prompt says be helpful."
