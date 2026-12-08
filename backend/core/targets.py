"""Target resolution helpers for the native BONEL engine.

Nmap is not involved: IPs are expanded with the standard ``ipaddress`` module
and hostnames are resolved with the system resolver (``socket.getaddrinfo``).
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from pathlib import Path

from backend.utils.logger import setup_logger

logger = setup_logger()

# Safety cap: a /20 (4094 usable hosts) fits, larger ranges are refused.
MAX_TARGET_HOSTS = 4096


def resolve_targets(target: str, *, limit: int = MAX_TARGET_HOSTS) -> list[str]:
    """Resolve an IP, CIDR or hostname to a deduplicated list of IP strings."""
    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        network = None

    if network is not None:
        if network.num_addresses > limit + 2:
            raise ValueError(
                f"Target expands to more than {limit} hosts. "
                "Use a smaller authorized range."
            )
        hosts = list(network.hosts()) or [network.network_address]
        return [str(ip) for ip in hosts]

    try:
        infos = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve hostname '{target}': {exc}") from exc

    addresses: list[str] = []
    for info in infos:
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)

    if not addresses:
        raise ValueError(f"Could not resolve hostname '{target}'.")

    if len(addresses) > limit:
        raise ValueError(
            f"Hostname '{target}' resolves to more than {limit} addresses. "
            "Use an explicit IP/CIDR to control scope."
        )
    return addresses


def is_network(target: str) -> bool:
    """Return True when the target is a CIDR range (not a single host)."""
    try:
        return "/" in target and ipaddress.ip_network(target, strict=False).num_addresses > 1
    except ValueError:
        return False


def is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


async def reverse_dns(ip: str, timeout: float = 0.8) -> str | None:
    """Best-effort reverse DNS lookup that never blocks the scanner."""
    if is_loopback(ip):
        return "localhost"

    loop = asyncio.get_running_loop()
    try:
        hostname, _, _ = await asyncio.wait_for(
            loop.run_in_executor(None, socket.gethostbyaddr, ip),
            timeout=timeout,
        )
    except (asyncio.TimeoutError, OSError, socket.herror):
        return None
    return hostname.rstrip(".")


def arp_entry(ip: str) -> tuple[str | None, str | None]:
    """Return ``(mac, vendor)`` from the local ARP table when available.

    Vendor lookup would require an OUI database, so only the MAC is reported.
    """
    try:
        lines = Path("/proc/net/arp").read_text(encoding="utf-8").splitlines()[1:]
    except OSError:
        return None, None

    for line in lines:
        parts = line.split()
        if len(parts) >= 4 and parts[0] == ip:
            mac = parts[3]
            if mac and mac != "00:00:00:00:00:00":
                return mac, None
    return None, None
