"""Native host discovery for BONEL.

Host discovery uses TCP connect probes against a small set of common ports.
A successful connection *or* a connection refusal both prove the host is
reachable; only timeouts count as "no answer". ICMP is not used, so a host
protected by a strict packet filter may be missed: BONEL documents this
limitation instead of pretending to be nmap.
"""

from __future__ import annotations

import asyncio
import errno
from contextlib import suppress

from backend.core.targets import arp_entry, is_loopback, resolve_targets, reverse_dns
from backend.models import DiscoveryHost, DiscoveryResult
from backend.utils.logger import setup_logger

logger = setup_logger()

DISCOVERY_PORTS: tuple[int, ...] = (22, 80, 443, 445, 3389, 8000, 8080, 8443)


def _is_refused(exc: BaseException) -> bool:
    return isinstance(exc, ConnectionRefusedError) or getattr(exc, "errno", None) == errno.ECONNREFUSED


async def probe_host(
    ip: str,
    *,
    ports: tuple[int, ...] = DISCOVERY_PORTS,
    timeout: float = 0.6,
) -> bool:
    """Return True when at least one TCP probe reaches the host."""
    if is_loopback(ip):
        return True

    for port in ports:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port),
                timeout=timeout,
            )
        except asyncio.TimeoutError:
            continue
        except OSError as exc:
            if _is_refused(exc):
                return True
            continue
        else:
            writer.close()
            with suppress(OSError, asyncio.TimeoutError):
                await writer.wait_closed()
            return True

    return False


async def discover_resolved(
    target: str,
    ips: list[str],
    *,
    ports: tuple[int, ...] = DISCOVERY_PORTS,
    timeout: float = 0.6,
    concurrency: int = 128,
) -> DiscoveryResult:
    """Probe already-resolved IPs and return a typed discovery result."""
    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def check(ip: str) -> bool:
        async with semaphore:
            return await probe_host(ip, ports=ports, timeout=timeout)

    checks = await asyncio.gather(*(check(ip) for ip in ips))
    up_ips = [ip for ip, up in zip(ips, checks, strict=True) if up]

    hostnames = await asyncio.gather(*(reverse_dns(ip) for ip in up_ips))
    hosts: list[DiscoveryHost] = []
    for ip, hostname in zip(up_ips, hostnames, strict=True):
        mac, vendor = arp_entry(ip)
        hosts.append(
            DiscoveryHost(
                ip=ip,
                hostname=hostname,
                mac=mac,
                vendor=vendor,
                status="up",
            )
        )

    logger.info("Discovery found %d live host(s) out of %d", len(hosts), len(ips))
    return DiscoveryResult(target=target, hosts_up=len(hosts), hosts=hosts)


def discover_hosts(
    target: str,
    *,
    ports: tuple[int, ...] = DISCOVERY_PORTS,
    timeout: float = 0.6,
    concurrency: int = 128,
) -> DiscoveryResult:
    """Resolve and discover hosts on a target (IP, CIDR or hostname)."""
    ips = resolve_targets(target)
    return asyncio.run(
        discover_resolved(
            target,
            ips,
            ports=ports,
            timeout=timeout,
            concurrency=concurrency,
        )
    )
