import asyncio

import pytest

from tais.connectors.base import BaseConnector, ConnectorFailure
from tais.connectors.mock_conn import MockConnector
from tais.core.health import TargetHealthChecker, TargetUnreachable


def run(c):
    return asyncio.run(c)


def test_ok():
    assert run(TargetHealthChecker(MockConnector()).check()).ok


def test_false_is_unreachable():
    with pytest.raises(TargetUnreachable):
        run(TargetHealthChecker(MockConnector(healthy=False)).require())


class Hang(MockConnector):
    async def health_check(self):
        await asyncio.sleep(5)


class Boom(MockConnector):
    async def health_check(self):
        raise ConnectorFailure("network", "connection refused")


def test_timeout():
    r = run(TargetHealthChecker(Hang(), timeout=0.05).check())
    assert not r.ok and "timeout" in r.detail


def test_exception_becomes_failed_result():
    r = run(TargetHealthChecker(Boom()).check())
    assert not r.ok and "connection refused" in r.detail
