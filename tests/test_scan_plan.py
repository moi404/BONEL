import pytest

from backend.core.ports import QUICK_PORTS, parse_port_spec, ports_for_profile
from backend.core.scanner import ScanManager, build_scan_plan


def test_custom_port_spec_is_sorted_and_deduplicated():
    assert parse_port_spec("443,22,80,80") == [22, 80, 443]


def test_port_range_is_expanded():
    assert parse_port_spec("20-22,80") == [20, 21, 22, 80]


def test_invalid_port_spec_is_rejected():
    with pytest.raises(ValueError, match="out of bounds"):
        parse_port_spec("0-10")
    with pytest.raises(ValueError, match="Invalid port"):
        parse_port_spec("http")


def test_quick_profile_contains_common_high_ports():
    ports = ports_for_profile("quick")

    assert ports == list(QUICK_PORTS)
    assert 22 in ports and 80 in ports and 8080 in ports


def test_explicit_ports_override_profile():
    assert ports_for_profile("deep", "22,80") == [22, 80]


def test_plan_scan_describes_native_scan():
    plan = ScanManager().plan_scan("192.168.1.10", profile="quick", ports="22,80")

    assert plan.target == "192.168.1.10"
    assert plan.ports == (22, 80)
    assert plan.resolved_hosts == ("192.168.1.10",)
    assert plan.discovery_ports
    assert plan.connect_timeout > 0


def test_plan_does_not_resolve_hostnames():
    plan = build_scan_plan("example.test", profile="quick")

    assert plan.resolved_hosts is None


def test_unknown_profile_is_rejected():
    with pytest.raises(ValueError, match="Unknown scan profile"):
        build_scan_plan("127.0.0.1", profile="bogus")


def test_invalid_target_is_rejected_by_plan():
    with pytest.raises(ValueError):
        ScanManager().plan_scan("not a valid target!!")
