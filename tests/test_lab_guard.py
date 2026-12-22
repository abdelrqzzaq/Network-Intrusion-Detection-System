"""Attack scripts must refuse anything outside the lab. Needs no Docker."""
import subprocess

import pytest
import scapy.all

import attack
import guard

OUTSIDE = ["8.8.8.8", "1.1.1.1", "10.0.0.5", "192.168.1.1", "127.0.0.1", "172.29.255.255", "172.31.0.0",
           "0.0.0.0", "255.255.255.255", "::1", "::ffff:172.30.0.20", "example.com", "localhost", "172.30.0.20/8",
           "172.30.0.20 8.8.8.8", ""]
DEFAULT = "Iface\tDestination\tGateway\neth0\t00000000\t0100000A\n"
LAB_ONLY = "Iface\tDestination\tGateway\neth0\t00001EAC\t00000000\n"


@pytest.fixture
def nothing_may_be_sent(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("tried to send traffic")
    monkeypatch.setattr(subprocess, "run", fail)
    monkeypatch.setattr(attack.socket, "socket", fail)
    for name in ("send", "sendp", "srp"):
        monkeypatch.setattr(scapy.all, name, fail)


@pytest.mark.parametrize("scenario", attack.SCENARIOS)
@pytest.mark.parametrize("target", OUTSIDE)
def test_every_scenario_refuses_outside_targets(scenario, target, nothing_may_be_sent, monkeypatch, capsys):
    monkeypatch.setattr(guard, "check_isolated", lambda: None)  # so only the address check can refuse
    assert attack.main([scenario, "--target", target]) == 3
    assert "refusing to attack" in capsys.readouterr().err


@pytest.mark.parametrize("scenario", attack.SCENARIOS)
def test_every_scenario_refuses_a_machine_with_a_route_out(scenario, nothing_may_be_sent, monkeypatch, tmp_path):
    routes = tmp_path / "route"
    routes.write_text(DEFAULT)
    real = guard.check_isolated
    monkeypatch.setattr(guard, "check_isolated", lambda: real(routes, tmp_path / "none"))
    assert attack.main([scenario, "--target", "172.30.0.20"]) == 3


def test_lab_addresses_are_accepted():
    assert guard.check_target("172.30.0.20") == "172.30.0.20"


def test_isolation_check(tmp_path):
    v4, v6 = tmp_path / "route", tmp_path / "ipv6_route"
    v4.write_text(LAB_ONLY)
    guard.check_isolated(v4, v6)
    v6.write_text("0" * 32 + " 00 " + "0" * 32 + " 00 " + "0" * 32 + " 00000400 00000001 00000000 00000001 eth0\n")
    with pytest.raises(guard.OutsideLab, match="IPv6"):
        guard.check_isolated(v4, v6)
    with pytest.raises(guard.OutsideLab, match="not a lab container"):
        guard.check_isolated(tmp_path / "missing", v6)


def test_flood_rate_is_capped():
    assert guard.check_rate(200) == 200
    for rate in (0, 201, 100_000):
        with pytest.raises(guard.OutsideLab):
            guard.check_rate(rate)
