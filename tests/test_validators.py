from backend.utils.validators import validate_port_spec, validate_target


def test_validate_target_ipv4():
    assert validate_target("127.0.0.1") == "127.0.0.1"


def test_validate_target_cidr():
    assert validate_target("192.168.1.0/24") == "192.168.1.0/24"


def test_validate_target_hostname():
    assert validate_target("localhost") == "localhost"


def test_validate_port_spec():
    assert validate_port_spec("22,80,443") == "22,80,443"
    assert validate_port_spec("1-1024") == "1-1024"
    assert validate_port_spec(None) is None
