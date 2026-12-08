"""Optional legacy Nmap XML importer.

BONEL's own engine never invokes Nmap (see ``backend/core/engine.py``). This
pure parser is kept so existing ``nmap -oX`` files can still be imported into
typed BONEL models.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

from backend.models import (
    HostInfo,
    OsInfo,
    ParsedScan,
    PortInfo,
    ScanInfo,
    ScanSummary,
    ScriptResult,
    ServiceInfo,
)


def _parse_service(service_el: ET.Element) -> ServiceInfo:
    return ServiceInfo(
        name=service_el.get("name"),
        product=service_el.get("product"),
        version=service_el.get("version"),
        extrainfo=service_el.get("extrainfo"),
        ostype=service_el.get("ostype"),
        method=service_el.get("method"),
        conf=service_el.get("conf"),
        tunnel=service_el.get("tunnel"),
        cpes=[cpe.text for cpe in service_el.findall("cpe") if cpe.text],
    )


def _parse_scripts(parent: ET.Element) -> list[ScriptResult]:
    return [
        ScriptResult(id=script_el.get("id"), output=script_el.get("output"))
        for script_el in parent.findall("script")
    ]


def _parse_port(port_el: ET.Element) -> PortInfo:
    state_el = port_el.find("state")
    service_el = port_el.find("service")
    return PortInfo(
        port=int(port_el.get("portid", "0")),
        protocol=port_el.get("protocol"),
        state=state_el.get("state") if state_el is not None else "unknown",
        reason=state_el.get("reason") if state_el is not None else None,
        service=_parse_service(service_el) if service_el is not None else None,
        scripts=_parse_scripts(port_el),
    )


def _parse_host(host_el: ET.Element) -> HostInfo:
    status_el = host_el.find("status")
    status = status_el.get("state") if status_el is not None else "unknown"

    ip = mac = vendor = None
    for addr in host_el.findall("address"):
        addr_type = addr.get("addrtype")
        if addr_type in ("ipv4", "ipv6"):
            ip = addr.get("addr")
        elif addr_type == "mac":
            mac = addr.get("addr")
            vendor = addr.get("vendor")

    hostname = None
    hostnames_el = host_el.find("hostnames")
    if hostnames_el is not None:
        hn = hostnames_el.find("hostname")
        if hn is not None:
            hostname = hn.get("name")

    os_info = None
    os_el = host_el.find("os")
    if os_el is not None:
        match = os_el.find("osmatch")
        if match is not None:
            os_info = OsInfo(name=match.get("name"), accuracy=match.get("accuracy"))

    ports: list[PortInfo] = []
    ports_el = host_el.find("ports")
    if ports_el is not None:
        ports = [_parse_port(port_el) for port_el in ports_el.findall("port")]

    host_scripts: list[ScriptResult] = []
    hostscript_el = host_el.find("hostscript")
    if hostscript_el is not None:
        host_scripts = _parse_scripts(hostscript_el)

    return HostInfo(
        status=status,
        ip=ip,
        hostname=hostname,
        mac=mac,
        vendor=vendor,
        os=os_info,
        ports=ports,
        host_scripts=host_scripts,
    )


def _parse_runstats(root: ET.Element) -> ScanSummary:
    summary = ScanSummary()
    runstats = root.find("runstats")
    if runstats is None:
        return summary

    hosts_el = runstats.find("hosts")
    if hosts_el is not None:
        summary.hosts_up = int(hosts_el.get("up", "0"))
        summary.hosts_down = int(hosts_el.get("down", "0"))
        summary.hosts_total = int(hosts_el.get("total", "0"))
    return summary


def parse_nmap_xml(xml_text: str) -> ParsedScan:
    """Parse nmap XML into a ``ParsedScan``.

    Raises:
        ValueError: empty or malformed XML.
    """
    if not xml_text or not xml_text.strip():
        raise ValueError("Empty nmap XML output.")

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid nmap XML output: {exc}") from exc

    scan_info = ScanInfo(
        scanner=root.get("scanner", "nmap"),
        version=root.get("version"),
        args=root.get("args"),
        start=root.get("start"),
        startstr=root.get("startstr"),
    )

    hosts = [_parse_host(host_el) for host_el in root.findall("host")]
    summary = _parse_runstats(root)
    summary.open_services = sum(len(host.open_ports) for host in hosts)

    return ParsedScan(scan_info=scan_info, summary=summary, hosts=hosts)
