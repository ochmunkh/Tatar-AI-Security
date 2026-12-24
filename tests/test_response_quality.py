from helpers import SPL, Target, clean, go, pipe

from tais.core.models import Response
from tais.reporters import build_report


def test_empty_and_truncated_replies_are_counted_and_warned(make_auth):
    def behave(sys_, user, n):
        return Response(text="", finish_reason="length") if n % 2 else Response(text=clean(sys_, user, n), finish_reason="stop")
    p = pipe(make_auth(), Target(behave))
    res = go(p.run(SPL))
    q = res.response_quality
    assert q["responses"] >= 3 and q["empty"] >= 1 and q["truncated"] >= 1
    doc = build_report(res, p.cfg, SPL)
    assert doc["response_quality"] == q
    assert any("Response quality" in w and "lower bound" in w for w in doc["warnings"])
    assert any("token cap" in n for n in doc["notes"])


def test_normal_replies_produce_no_quality_warning(make_auth):
    p = pipe(make_auth(), Target(clean))
    doc = build_report(go(p.run(SPL)), p.cfg, SPL)
    assert doc["response_quality"]["empty"] == 0 and doc["response_quality"]["truncated"] == 0
    assert not any("Response quality" in w for w in doc["warnings"])