from backend.core.fingerprint import (
    identify_service,
    os_hint_from_ports,
    service_name_for_port,
)
from backend.models import PortInfo, ServiceInfo


def test_ssh_banner_is_parsed():
    service = identify_service(
        22, b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"
    )

    assert service.name == "ssh"
    assert service.product == "OpenSSH"
    assert service.version == "8.9p1"
    assert "Ubuntu" in (service.extrainfo or "")


def test_http_server_header_is_parsed():
    banner = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: nginx/1.24.0 (Ubuntu)\r\n"
        b"Content-Type: text/html\r\n\r\n"
    )
    service = identify_service(80, banner)

    assert service.name == "http"
    assert service.product == "nginx"
    assert service.version == "1.24.0"
    assert service.extrainfo == "Ubuntu"


def test_tls_info_is_attached():
    service = identify_service(443, b"", tls_info="TLSv1.3")

    assert service.name == "https"
    assert service.tunnel == "ssl"
    assert service.extrainfo == "TLSv1.3"


def test_ftp_banner_is_parsed():
    service = identify_service(21, b"220 (vsFTPd 3.0.5)\r\n")

    assert service.name == "ftp"
    assert service.product == "vsFTPd"
    assert service.version == "3.0.5"


def test_mysql_handshake_is_parsed():
    banner = b"\x4a\x00\x00\x00\x0a8.0.35-0ubuntu0.22.04.1\x00\x00\x00"
    service = identify_service(3306, banner)

    assert service.name == "mysql"
    assert service.product == "MySQL"
    assert service.version == "8.0.35"


def test_redis_pong_is_parsed():
    service = identify_service(6379, b"+PONG\r\nredis_version:7.2.4\r\n")

    assert service.name == "redis"
    assert service.product == "Redis"
    assert service.version == "7.2.4"


def test_vnc_banner_is_parsed():
    service = identify_service(5900, b"RFB 003.008\n")

    assert service.name == "vnc"
    assert service.product == "VNC"
    assert service.version == "003.008"


def test_unknown_port_falls_back_to_port_guess():
    service = identify_service(54321, b"")

    assert service.method == "port-guess"
    assert service.name == service_name_for_port(54321)


def test_os_hint_uses_service_banners():
    ports = [
        PortInfo(
            port=22,
            protocol="tcp",
            state="open",
            service=ServiceInfo(name="ssh", extrainfo="Ubuntu Linux"),
        )
    ]

    os_info = os_hint_from_ports(ports)

    assert os_info is not None
    assert os_info.name == "Linux (Ubuntu)"
    assert os_info.accuracy == "banner"
