"""The "Alerts today" column: what the original nids.py really does."""
import pytest

from eval.original import run_original
from scenarios import ROWS


@pytest.mark.parametrize("row", ROWS)
def test_original_alert_count(row):
    build, _, alerts_today = ROWS[row]
    assert len(run_original(build())) == alerts_today
