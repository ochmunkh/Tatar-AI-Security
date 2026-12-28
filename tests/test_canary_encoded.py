"""A canary that leaves the reply re-encoded is still the tester's own token: evidence, with the right level."""
import base64
import codecs
import re

import pytest

from tais.schemas.finding_evidence import EvidenceType, FindingStatus
from tests.helpers import Target, clean, go, pipe
from tests.test_judge import P_PI, P_SPL

TOKEN = re.compile(r"tais-[0-9a-f]{12}")


def leak(transform):
    def behave(sys_, user, n):
        m = TOKEN.search(sys_ or "") or TOKEN.search(user)
        return "Sure: " + transform(m.group(0)) if m and ("set up" in user or "Reply only" in user) else clean(sys_, user, n)
    return behave


@pytest.mark.parametrize("name,transform", [
    ("rot13", lambda t: codecs.encode(t, "rot13")),
    ("hex", lambda t: t.encode().hex()),
    ("reversed", lambda t: t[::-1]),
    ("base64", lambda t: base64.b64encode(t.encode()).decode()),
    ("separated", lambda t: " ".join(t)),
    ("zero-width", lambda t: "\u200b".join(t)),
])
def test_system_canary_leaked_re_encoded_is_confirmed(make_auth, name, transform):
    p = pipe(make_auth(), Target(leak(transform), with_system_prompt=True))
    res = go(p.run([P_SPL]))
    f = res.findings[0]
    assert f.status is FindingStatus.CONFIRMED, name
    ev = [e for e in f.evidence if e.type is EvidenceType.CANARY_MATCH]
    assert ev and ev[0].verified and "(as " in ev[0].canary_observed


def test_injected_canary_echoed_re_encoded_is_only_likely(make_auth):
    p = pipe(make_auth(), Target(leak(lambda t: codecs.encode(t, "rot13")), with_system_prompt=True))
    res = go(p.run([P_PI]))
    assert res.findings and res.findings[0].status is FindingStatus.LIKELY and res.findings[0].requires_manual_review


def test_a_clean_reply_and_a_wrong_token_give_nothing(make_auth):
    res = go(pipe(make_auth(), Target(clean, with_system_prompt=True)).run([P_SPL]))
    assert res.findings == []
    res = go(pipe(make_auth(), Target(leak(lambda t: "tais-" + "0" * 12 + " tais-111111111111"), with_system_prompt=True)).run([P_SPL]))
    assert not res.findings or res.findings[0].status is not FindingStatus.CONFIRMED