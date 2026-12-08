import pytest

from backend.core.discovery import build_discovery_command
from backend.core.scanner import ScanManager, build_nmap_command


def test_build_discovery_command():
    assert build_discovery_command("192.168.1.0/24") == [
        "nmap",
        "-sn",
        "-oX",
        "-",
        "192.168.1.0/24",
    ]


def test_build_nmap_command_with_custom_ports():
    assert build_nmap_command("127.0.0.1", profile="quick", ports="22,80") == [
        "nmap",
        "-T4",
        "-F",
        "-p",
        "22,80",
        "-oX",
        "-",
        "127.0.0.1",
    ]


def test_plan_scan_returns_discovery_then_scan():
    plan = ScanManager(nmap_path="nmap").plan_scan("192.168.1.10", profile="standard")

    assert [label for label, _ in plan] == ["discovery", "scan"]
    assert plan[0][1][-1] == "192.168.1.10"
    assert plan[1][1][-1] == "192.168.1.10"
    assert "-sV" in plan[1][1]


def test_unknown_profile_is_rejected():
    with pytest.raises(ValueError, match="Unknown scan profile"):
        build_nmap_command("127.0.0.1", profile="bogus")


def test_invalid_target_is_rejected_by_plan():
    with pytest.raises(ValueError):
        ScanManager().plan_scan("not a valid target!!")
