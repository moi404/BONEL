"""Network discovery module.

MVP implementation:
- Uses nmap ping scan (-sn) to discover live hosts.
- Falls back to a simple local interpretation when nmap is unavailable.

This module is intentionally simple and will be expanded in later phases.
"""

from __future__ import annotations

import shutil
import subprocess
import xml.etree.ElementTree as ET

from backend.models import DiscoveryHost, DiscoveryResult
from backend.utils.logger import setup_logger
from backend.utils.validators import validate_target

logger = setup_logger()


def build_discovery_command(target: str, nmap_path: str = "nmap") -> list[str]:
    """Build the nmap host-discovery command (no execution)."""
    return [nmap_path, "-sn", "-oX", "-", target]


def _run_nmap_ping(target: str, nmap_path: str = "nmap", timeout: int = 120) -> str:
    cmd = build_discovery_command(target, nmap_path=nmap_path)
    logger.info("Running discovery: %s", " ".join(cmd))
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode not in (0, 1):  # nmap uses 1 for some warnings
        err = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"nmap discovery failed: {err}")
    return proc.stdout


def _parse_discovery_xml(xml_text: str) -> list[DiscoveryHost]:
    hosts: list[DiscoveryHost] = []
    if not xml_text.strip():
        return hosts
    root = ET.fromstring(xml_text)
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue

        address_ip = None
        address_mac = None
        vendor = None
        for addr in host.findall("address"):
            addr_type = addr.get("addrtype")
            if addr_type in ("ipv4", "ipv6"):
                address_ip = addr.get("addr")
            elif addr_type == "mac":
                address_mac = addr.get("addr")
                vendor = addr.get("vendor")

        hostname = None
        hostnames = host.find("hostnames")
        if hostnames is not None:
            hn = hostnames.find("hostname")
            if hn is not None:
                hostname = hn.get("name")

        if address_ip:
            hosts.append(
                DiscoveryHost(
                    ip=address_ip,
                    hostname=hostname,
                    mac=address_mac,
                    vendor=vendor,
                    status="up",
                )
            )
    return hosts


def discover_hosts(
    target: str, nmap_path: str = "nmap", timeout: int = 120
) -> DiscoveryResult:
    """Discover live hosts on the target network."""
    safe_target = validate_target(target)

    if shutil.which(nmap_path) is None:
        raise RuntimeError(
            f"nmap not found ('{nmap_path}'). Install nmap and ensure it is in PATH."
        )

    xml_text = _run_nmap_ping(safe_target, nmap_path=nmap_path, timeout=timeout)
    hosts = _parse_discovery_xml(xml_text)
    logger.info("Discovery found %d live host(s)", len(hosts))
    return DiscoveryResult(target=safe_target, hosts_up=len(hosts), hosts=hosts)
