"""Asynchronous native scanning engine for BONEL.

The engine performs ordinary TCP connect scans. Closed ports are not stored:
only open ports and their fingerprints are kept in the result, which keeps
deep scans of large ranges fast and the JSON artifacts small.
"""

from __future__ import annotations

import asyncio
import ipaddress
from contextlib import suppress

from backend.core.fingerprint import os_hint_from_ports, probe_port
from backend.core.targets import arp_entry, reverse_dns
from backend.models import HostInfo, PortInfo
from backend.utils.logger import setup_logger

logger = setup_logger()


def _ip_sort_key(ip: str):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return (2, ip)
    return (0 if address.version == 4 else 1, int(address))


async def scan_ports(
    ip: str,
    ports: list[int],
    *,
    connect_timeout: float,
    banner_timeout: float,
    concurrency: int,
    service_detection: bool,
) -> list[PortInfo]:
    """Scan a host's TCP ports with a bounded worker pool."""
    if not ports:
        return []

    queue: asyncio.Queue[int] = asyncio.Queue()
    for port in ports:
        queue.put_nowait(port)

    open_ports: list[PortInfo] = []
    worker_count = max(1, min(concurrency, len(ports)))

    async def worker() -> None:
        while True:
            port = await queue.get()
            try:
                result = await probe_port(
                    ip,
                    port,
                    connect_timeout=connect_timeout,
                    banner_timeout=banner_timeout,
                    service_detection=service_detection,
                )
                if result is not None:
                    open_ports.append(result)
            except Exception as exc:  # noqa: BLE001 - one port must not stop a scan
                logger.debug("Port %s/%s probe failed: %s", ip, port, exc)
            finally:
                queue.task_done()

    workers = [asyncio.create_task(worker()) for _ in range(worker_count)]
    await queue.join()
    for task in workers:
        task.cancel()
    with suppress(asyncio.CancelledError):
        await asyncio.gather(*workers, return_exceptions=True)

    return sorted(open_ports, key=lambda item: item.port)


async def scan_host(
    ip: str,
    ports: list[int],
    *,
    connect_timeout: float,
    banner_timeout: float,
    concurrency: int,
    service_detection: bool,
    assume_up: bool = False,
) -> HostInfo:
    """Scan one host and return typed results."""
    logger.debug("Scanning %s (%d TCP ports)", ip, len(ports))
    open_ports = await scan_ports(
        ip,
        ports,
        connect_timeout=connect_timeout,
        banner_timeout=banner_timeout,
        concurrency=concurrency,
        service_detection=service_detection,
    )
    mac, vendor = arp_entry(ip)
    return HostInfo(
        ip=ip,
        status="up" if (open_ports or assume_up) else "down",
        mac=mac,
        vendor=vendor,
        os=os_hint_from_ports(open_ports),
        ports=open_ports,
    )


async def scan_hosts(
    ips: list[str],
    ports: list[int],
    *,
    connect_timeout: float,
    banner_timeout: float,
    concurrency: int,
    service_detection: bool,
    up_ips: set[str] | None = None,
    hostnames: dict[str, str | None] | None = None,
    host_concurrency: int = 4,
) -> list[HostInfo]:
    """Scan multiple hosts concurrently with a bounded number of workers."""
    up_ips = up_ips or set()
    hostnames = hostnames or {}
    semaphore = asyncio.Semaphore(max(1, host_concurrency))

    async def run(ip: str) -> HostInfo:
        async with semaphore:
            return await scan_host(
                ip,
                ports,
                connect_timeout=connect_timeout,
                banner_timeout=banner_timeout,
                concurrency=concurrency,
                service_detection=service_detection,
                assume_up=ip in up_ips,
            )

    hosts = await asyncio.gather(*(run(ip) for ip in ips))

    missing_names = [host.ip for host in hosts if host.ip and not hostnames.get(host.ip)]
    resolved_names = await asyncio.gather(
        *(reverse_dns(ip) for ip in missing_names if ip)
    )
    resolved_map = dict(zip(missing_names, resolved_names, strict=True))

    for host in hosts:
        if host.ip:
            host.hostname = hostnames.get(host.ip) or resolved_map.get(host.ip)

    return sorted(hosts, key=lambda host: _ip_sort_key(host.ip or ""))
