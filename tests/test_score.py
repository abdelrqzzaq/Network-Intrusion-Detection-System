"""The scorer, on cases small enough to check by hand."""
from eval.score import Attack, Run, Seen, score

BAD, GOOD = frozenset({"10.0.0.66"}), frozenset({"10.0.0.5"})
SCAN = Attack("scan", 100, 110, BAD, "syn_scan")


def seen(start, end=None, detector="scan", names=BAD):
    return Seen(detector, start, end if end is not None else start, names)


def result(alerts, attacks=(SCAN,), hours=0.1, detector=None):
    return score([Run("r", hours, list(attacks), alerts)], detector).summary()


def test_one_attack_one_alert():
    r = result([seen(103)])
    assert (r["recall"], r["precision"], r["median_seconds_to_detect"]) == (1, 1, 3)


def test_many_alerts_for_one_attack_are_one_catch():
    r = result([seen(103), seen(104), seen(109)])
    assert (r["caught"], r["recall"], r["precision"], r["alerts_per_caught_attack"]) == (1, 1, 1, 3)


def test_no_alert_is_a_miss():
    r = result([])
    assert (r["recall"], r["precision"], r["missed"]) == (0, None, ["r: syn_scan"])


def test_an_alert_must_match_on_detector_address_and_time():
    for wrong in (seen(103, detector="dns"), seen(103, names=GOOD), seen(99), seen(116)):
        r = result([wrong])
        assert (r["caught"], r["true_alerts"], r["precision"]) == (0, 0, 0), wrong


def test_grace_period_is_five_seconds():
    assert result([seen(115)])["caught"] == 1


def test_an_alert_still_running_when_the_next_attack_starts_counts_for_both():
    second = Attack("scan", 130, 140, BAD)
    r = result([seen(103, end=135)], attacks=[SCAN, second])
    assert (r["caught"], r["true_alerts"], r["false_alerts"], r["median_seconds_to_detect"]) == (2, 1, 0, 1.5)


def test_mixed_case_worked_out_by_hand():
    """2 attacks, 1 caught. 4 alerts: 2 true, 2 false. 1 false alert in 0.5 normal hours."""
    dns = Attack("dns", 200, 240, BAD, "tunnel")
    runs = [Run("attack", 0.1, [SCAN, dns], [seen(101), seen(105), seen(210, detector="icmp")]),
            Run("quiet", 0.5, [], [seen(50, names=GOOD)])]
    r = score(runs).summary()
    assert (r["attacks"], r["caught"], r["recall"]) == (2, 1, 0.5)
    assert (r["alerts"], r["true_alerts"], r["precision"]) == (4, 2, 0.5)
    assert (r["normal_false_alerts"], r["false_alerts_per_hour"]) == (1, 2)
    assert r["missed"] == ["attack: tunnel"]


def test_scoring_one_detector_ignores_the_others():
    dns = Attack("dns", 200, 240, BAD)
    r = result([seen(103), seen(210, detector="dns", names=GOOD)], attacks=[SCAN, dns], detector="dns")
    assert (r["attacks"], r["caught"], r["alerts"], r["precision"]) == (1, 0, 1, 0)
