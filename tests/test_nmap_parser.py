from pathlib import Path

import pytest

from backend.core.nmap_parser import parse_nmap_xml

SAMPLE = Path(__file__).resolve().parents[1] / "data" / "samples" / "nmap_sample.xml"


def test_parse_sample_scanner_metadata():
    parsed = parse_nmap_xml(SAMPLE.read_text(encoding="utf-8"))

    assert parsed.scan_info.scanner == "nmap"
    assert parsed.scan_info.version == "7.99"


def test_parse_sample_hosts_and_summary():
    parsed = parse_nmap_xml(SAMPLE.read_text(encoding="utf-8"))

    assert parsed.summary.hosts_up == 2
    assert parsed.summary.hosts_down == 0
    assert parsed.summary.hosts_total == 2
    # 22, 80, 445, 3389 are open; 3306 is filtered.
    assert parsed.summary.open_services == 4
    assert [host.ip for host in parsed.hosts] == ["192.168.1.10", "192.168.1.15"]


def test_parse_sample_service_details():
    parsed = parse_nmap_xml(SAMPLE.read_text(encoding="utf-8"))
    linux = parsed.hosts[0]

    assert linux.hostname == "srv-linux.lab"
    assert linux.os is not None and "Linux" in (linux.os.name or "")

    ssh = next(port for port in linux.ports if port.port == 22)
    assert ssh.state == "open"
    assert ssh.service is not None
    assert ssh.service.name == "ssh"
    assert ssh.service.product == "OpenSSH"
    assert "cpe:/a:openbsd:openssh:8.9p1" in ssh.service.cpes
    assert ssh.service.label().startswith("OpenSSH 8.9p1")

    mysql = next(port for port in linux.ports if port.port == 3306)
    assert mysql.state == "filtered"


def test_parse_sample_scripts():
    parsed = parse_nmap_xml(SAMPLE.read_text(encoding="utf-8"))
    windows = parsed.hosts[1]

    http_port = next(port for port in parsed.hosts[0].ports if port.port == 80)
    assert http_port.scripts[0].id == "http-title"
    assert windows.host_scripts[0].id == "smb-os-discovery"


def test_empty_xml_is_rejected():
    with pytest.raises(ValueError, match="Empty nmap XML"):
        parse_nmap_xml("   ")


def test_malformed_xml_is_rejected():
    with pytest.raises(ValueError, match="Invalid nmap XML"):
        parse_nmap_xml("<nmaprun><host></nmaprun>")
