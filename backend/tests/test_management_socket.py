"""The optional way in to the console has to outlive an API that cannot start for a while."""
from pathlib import Path

import pytest

UNITS = Path(__file__).resolve().parents[2] / 'deploy' / 'systemd'
SERVICE, SOCKET, API = 'secagent-riskops-vpn.service', 'secagent-riskops-vpn.socket', 'secagent-riskops.service'
# With any of these towards the API, a failed start or a restart of the API also ends the forwarder.
STRONG = {'Requires', 'Requisite', 'BindsTo', 'PartOf', 'StopPropagatedFrom'}


def related(name):
    """The settings with which this unit names the API."""
    pairs = (line.partition('=') for line in (UNITS / name).read_text().splitlines() if not line.startswith('#'))
    return {key for key, _, value in pairs if API in value.split()}


@pytest.mark.parametrize('name', [SERVICE, SOCKET])
def test_the_way_in_does_not_require_the_api(name):
    assert not related(name) & STRONG


def test_the_api_is_still_started_and_started_first():
    assert related(SERVICE) == {'Wants', 'After'}
