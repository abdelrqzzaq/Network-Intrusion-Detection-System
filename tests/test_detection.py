"""The "Should alert?" column: one alert per attack, none for normal traffic."""
import pytest

from nids import config
from nids.engine import analyse
from scenarios import ROWS, ping_flood


def detect(packets):
    return [alert.detector for alert in analyse(packets, config.load())]


@pytest.mark.parametrize("row", ROWS)
def test_row(row):
    build, expected, _ = ROWS[row]
    alerts = detect(build())
    summary = f"{len(alerts)} alerts, wanted {1 if expected else 0}"
    assert alerts == ([expected] if expected else []), summary


def test_single_source_ping_flood_still_caught():
    """Not in the table: stops the slow-ping fix from just disabling the detector."""
    assert detect(ping_flood()) == ["icmp"]
