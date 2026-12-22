"""The parts of the evaluation that decide which numbers get reported."""
import gzip
import shutil
import subprocess

import pytest

from eval import captures, cic
from eval.score import GRACE_SECONDS
from eval.sweep import choose
from nids import config

FOLDER = captures.CAPTURES / "tune"


def point(value, recall, false_alerts, passes_table=True):
    return {"x": value}, recall, false_alerts, passes_table


def test_rule_takes_the_middle_of_the_best_allowed_values():
    results = [point(1, 1.0, 5), point(2, 1.0, 1), point(3, 1.0, 0), point(4, 1.0, 0), point(5, 0.5, 0)]
    assert choose(results) == {"x": 3}  # 1 is too noisy, 5 misses more, and 3 is the middle of 2, 3 and 4


def test_rule_skips_values_that_break_the_plan_table():
    assert choose([point(1, 0.5, 0), point(2, 1.0, 0, passes_table=False)]) == {"x": 1}


def test_rule_falls_back_to_the_fewest_false_alerts():
    assert choose([point(1, 1.0, 9), point(2, 0.5, 4)]) == {"x": 2}


def test_tuning_and_final_captures_share_no_seed():
    def seeds(which):
        lines = (captures.CAPTURES / f"{which}.txt").read_text().splitlines()
        return {line.split()[2] for line in lines if not line.startswith("#")}
    assert not seeds("tune") & seeds("final")


def test_every_attack_capture_has_one_attack_inside_it():
    for which in ("tune", "final"):
        for name in captures.names(which):
            truth = captures.truth(captures.CAPTURES / which / f"{name}.truth.jsonl")
            assert len(truth) == (0 if name.startswith("normal") else 1), name


def test_cic_schedule_is_in_local_time():
    first = cic.scans()[0]
    assert first.label == "firewall on, 13:55-13:57"
    assert first.start == 1499446500  # 16:55:00 UTC


def test_cic_windows_do_not_reach_the_next_minute():
    """Otherwise a scan starting at 15:08:01 would count as catching the window that ended at 15:07."""
    for scan in cic.scans():
        assert (scan.end + GRACE_SECONDS) % 60 > 59


@pytest.mark.skipif(not shutil.which("tcpdump"), reason="needs tcpdump")
@pytest.mark.parametrize("name", ["syn_scan-1", "null_scan-1", "fin_scan-1", "xmas_scan-1", "arp_spoof-1",
                                  "icmp_flood-1", "dns_tunnel-1", "dns_tunnel-2", "dns_tunnel-3"])
def test_the_cic_filter_changes_no_alert(name, tmp_path):
    raw, small = tmp_path / "raw.pcap", tmp_path / "small.pcap"
    raw.write_bytes(gzip.decompress((FOLDER / f"{name}.pcap.gz").read_bytes()))
    subprocess.run(["tcpdump", "-n", "-r", raw, "-w", small, cic.USEFUL], check=True, capture_output=True)
    everything, useful = captures.packets(raw), captures.packets(small)
    assert len(useful) < len(everything)
    assert captures.new_alerts(useful, config.load()) == captures.new_alerts(everything, config.load())
    assert captures.old_alerts(useful) == captures.old_alerts(everything)
