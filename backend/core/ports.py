"""Port profiles and port-spec parsing for the native BONEL engine.

BONEL does not rely on an external scanner: a profile is simply a list of TCP
ports, and every probe is a normal Python socket connection.
"""

from __future__ import annotations

# Curated set of frequently exposed TCP ports (quick profile).
QUICK_PORTS: tuple[int, ...] = tuple(
    sorted(
        {
            21, 22, 23, 25, 53, 67, 68, 69, 80, 81, 110, 111, 119, 123, 135,
            137, 138, 139, 143, 161, 162, 179, 389, 443, 445, 465, 500, 514,
            515, 548, 554, 587, 631, 636, 873, 902, 989, 990, 993, 995, 1080,
            1433, 1521, 1701, 1723, 1883, 2049, 2082, 2083, 2181, 2222, 2375,
            2376, 2483, 2484, 3000, 3306, 3389, 4443, 4848, 5000, 5432, 5555,
            5601, 5672, 5900, 5901, 5984, 5985, 5986, 6379, 6443, 6667, 7001,
            7002, 8000, 8008, 8080, 8081, 8088, 8090, 8443, 8880, 8888, 9000,
            9090, 9200, 9300, 9443, 10000, 11211, 15672, 27017, 27018, 50000,
            50070,
        }
    )
)

# Standard profile: privileged ports plus common high ports (like a "top
# 1000" list, but deterministic and documented).
STANDARD_PORTS: tuple[int, ...] = tuple(
    sorted(set(range(1, 1025)) | set(QUICK_PORTS))
)

PROFILE_PORTS: dict[str, tuple[int, ...]] = {
    "quick": QUICK_PORTS,
    "standard": STANDARD_PORTS,
    "deep": tuple(range(1, 65536)),
}


def parse_port_spec(spec: str) -> list[int]:
    """Parse ``22,80,8000-8100`` into a sorted list of unique ports."""
    if not spec or not spec.strip():
        raise ValueError("Empty port specification.")

    ports: set[int] = set()
    for raw_part in spec.split(","):
        part = raw_part.strip()
        if not part:
            raise ValueError(f"Invalid port specification: {spec!r}.")
        if "-" in part:
            start_s, sep, end_s = part.partition("-")
            if not sep or not start_s.isdigit() or not end_s.isdigit():
                raise ValueError(f"Invalid port range: {part!r}.")
            start, end = int(start_s), int(end_s)
            if not (1 <= start <= end <= 65535):
                raise ValueError(f"Port range out of bounds: {part!r}.")
            ports.update(range(start, end + 1))
        else:
            if not part.isdigit():
                raise ValueError(f"Invalid port: {part!r}.")
            port = int(part)
            if not (1 <= port <= 65535):
                raise ValueError(f"Port out of bounds: {part!r}.")
            ports.add(port)

    return sorted(ports)


def ports_for_profile(profile: str, spec: str | None = None) -> list[int]:
    """Resolve a profile (or explicit port spec) to a concrete port list."""
    if spec:
        return parse_port_spec(spec)
    if profile not in PROFILE_PORTS:
        raise ValueError(
            f"Unknown scan profile '{profile}'. Choose one of: quick, standard, deep."
        )
    return list(PROFILE_PORTS[profile])
