import pytest

from backend.models import (
    AiAnalysis,
    Artifacts,
    HostInfo,
    OsInfo,
    PortInfo,
    ScanResult,
    ScanSummary,
    ServiceInfo,
)


@pytest.fixture
def sample_scan_result() -> ScanResult:
    return ScanResult(
        target="192.168.1.0/24",
        profile="standard",
        started_at="2026-12-08T02:00:00+00:00",
        finished_at="2026-12-08T02:00:17+00:00",
        summary=ScanSummary(hosts_up=2, hosts_total=2, open_services=2),
        ai_analysis=AiAnalysis(
            status="ok",
            provider="ollama",
            model="qwen3:8b",
            summary_markdown="Two hosts exposed.",
        ),
        artifacts=Artifacts(
            json_path="/tmp/bonel_scan.json",
            xml_path="/tmp/bonel_scan.xml",
            report_path="/tmp/bonel_scan.pdf",
        ),
        hosts=[
            HostInfo(
                ip="192.168.1.10",
                hostname="srv-linux.lab",
                status="up",
                os=OsInfo(name="Linux 5.0 - 5.14", accuracy="98"),
                ports=[
                    PortInfo(
                        port=22,
                        protocol="tcp",
                        state="open",
                        service=ServiceInfo(
                            name="ssh",
                            product="OpenSSH",
                            version="8.9p1",
                            cpes=["cpe:/a:openbsd:openssh:8.9p1"],
                        ),
                    ),
                    PortInfo(
                        port=3306,
                        protocol="tcp",
                        state="filtered",
                        service=ServiceInfo(name="mysql"),
                    ),
                ],
            ),
            HostInfo(
                ip="192.168.1.15",
                status="up",
                os=OsInfo(name="Microsoft Windows 10", accuracy="95"),
                ports=[
                    PortInfo(
                        port=445,
                        protocol="tcp",
                        state="open",
                        service=ServiceInfo(name="microsoft-ds"),
                    )
                ],
            ),
        ],
    )
