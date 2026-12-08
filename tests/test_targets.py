import pytest

from backend.core.targets import is_network, resolve_targets


def test_single_ip_resolves_to_itself():
    assert resolve_targets("127.0.0.1") == ["127.0.0.1"]


def test_cidr_expands_usable_hosts():
    assert resolve_targets("192.168.1.0/30") == ["192.168.1.1", "192.168.1.2"]


def test_oversized_range_is_rejected():
    with pytest.raises(ValueError, match="more than"):
        resolve_targets("10.0.0.0/8")


def test_is_network_distinguishes_single_hosts():
    assert is_network("192.168.1.0/24")
    assert not is_network("192.168.1.10")
    assert not is_network("localhost")
