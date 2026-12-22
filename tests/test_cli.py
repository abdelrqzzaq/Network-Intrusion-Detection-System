"""The command line, run on real pcap files. No root needed."""
import json

import pytest
from scapy.all import wrpcap

from nids.cli import main
from scenarios import ROWS


@pytest.fixture(scope="module")
def capture(tmp_path_factory):
    """Every table row in one file, ten minutes apart."""
    path, pkts = tmp_path_factory.mktemp("pcap") / "all.pcap", []
    for n, (build, _, _) in enumerate(ROWS.values()):
        for p in build():
            p.time += n * 600
            pkts.append(p)
    wrpcap(str(path), pkts)
    return str(path)


def test_same_pcap_twice_gives_identical_alerts(capture, capsys):
    assert main(["pcap", capture]) == 0
    first = capsys.readouterr()
    assert main(["pcap", capture]) == 0
    assert capsys.readouterr().out == first.out
    assert "0 detector errors" in first.err

    alerts = [json.loads(line) for line in first.out.splitlines()]
    opened = [a["detector"] for a in alerts if a["status"] == "open"]
    assert opened == [expected for _, expected, _ in ROWS.values() if expected]


def test_missing_and_invalid_files_fail_cleanly(tmp_path, capsys):
    bad = tmp_path / "bad.pcap"
    bad.write_text("this is not a capture file, just some text")
    for path in (bad, tmp_path / "missing.pcap"):
        assert main(["pcap", str(path)]) == 1
        assert "cannot read packets" in capsys.readouterr().err


def test_interface_is_required(capsys):
    with pytest.raises(SystemExit):
        main(["live"])
