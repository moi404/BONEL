"""Validation helpers for BONEL.

These checks are intentionally conservative. BONEL must only be used on
explicitly authorized targets.
"""

from __future__ import annotations

import ipaddress
import re


_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


def is_ip_or_network(value: str) -> bool:
    """Return True when ``value`` is an IP address or a CIDR network."""
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def validate_target(target: str) -> str:
    """Validate a scan target (IP, CIDR, or hostname).

    Returns the cleaned target string or raises ValueError.

    Hostnames are allowed and resolved with the system resolver. A name may
    resolve to several addresses, so the scan can cover more than one host.
    BONEL logs a warning in that case (see ``ScanManager.run_scan``). IP/CIDR
    input is preferred when the exact scope must be controlled.
    """
    value = (target or "").strip()
    if not value:
        raise ValueError("Target is required.")

    # Reject obvious shell injection / dangerous characters
    if any(ch in value for ch in ";&|`$><\n\r\t"):
        raise ValueError("Target contains invalid characters.")

    # CIDR or IP?
    try:
        # ip_network handles both single IP and CIDR (strict=False allows host bits)
        network = ipaddress.ip_network(value, strict=False)
        # Block overly broad scans by default in MVP (safety guardrail)
        if network.version == 4 and network.prefixlen < 20:
            raise ValueError(
                "IPv4 ranges larger than /20 are blocked by default in MVP. "
                "Use a smaller authorized range."
            )
        if network.version == 6 and network.prefixlen < 112:
            raise ValueError("IPv6 ranges larger than /112 are blocked by default in MVP.")
        return str(network) if "/" in value else str(network.network_address)
    except ValueError as ip_err:
        # If it looked like an IP/CIDR but failed, re-raise the specific message.
        if re.match(r"^[0-9a-fA-F:./]+$", value):
            raise ip_err

    # Hostname
    if _HOSTNAME_RE.match(value):
        return value.lower()

    raise ValueError(
        "Invalid target. Use an IPv4/IPv6 address, CIDR (e.g. 192.168.1.0/24), or hostname."
    )


def validate_port_spec(ports: str | None) -> str | None:
    """Validate a BONEL TCP port specification."""
    if ports is None:
        return None
    value = ports.strip()
    if not value:
        return None
    if not re.match(r"^[0-9,\-]+$", value):
        raise ValueError("Invalid port specification. Allowed chars: digits, comma, dash.")
    return value
