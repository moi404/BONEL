"""Native TCP service fingerprinting for BONEL.

This module replaces nmap's ``-sV`` step. It opens a normal TCP connection,
optionally performs a TLS handshake, sends a handful of safe protocol probes
(HTTP HEAD, Redis PING/INFO, ...) and parses the returned banner.

No external scanner is executed. A port with no recognizable banner still
produces a service name derived from the IANA port registry.
"""

from __future__ import annotations

import asyncio
import re
import socket
import ssl
from contextlib import suppress
from dataclasses import dataclass

from backend.models import OsInfo, PortInfo, ServiceInfo

# Curated port -> service names. Falls back to the system services database.
PORT_SERVICES: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    80: "http",
    81: "http",
    110: "pop3",
    111: "rpcbind",
    119: "nntp",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    179: "bgp",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    514: "shell",
    515: "printer",
    548: "afp",
    587: "submission",
    631: "ipp",
    636: "ldaps",
    873: "rsync",
    990: "ftps",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1433: "ms-sql-s",
    1521: "oracle",
    1723: "pptp",
    1883: "mqtt",
    2049: "nfs",
    2181: "zookeeper",
    2375: "docker",
    2376: "docker",
    3000: "http",
    3306: "mysql",
    3389: "ms-wbt-server",
    4443: "https",
    5000: "http",
    5432: "postgresql",
    5555: "adb",
    5601: "http",
    5672: "amqp",
    5900: "vnc",
    5901: "vnc",
    5984: "http",
    5985: "wsman",
    5986: "wsmans",
    6379: "redis",
    6443: "https",
    6667: "irc",
    7001: "http",
    7002: "https",
    8000: "http",
    8008: "http",
    8080: "http",
    8081: "http",
    8088: "http",
    8090: "http",
    8443: "https",
    8880: "http",
    8888: "http",
    9000: "http",
    9090: "http",
    9200: "http",
    9300: "http",
    9443: "https",
    10000: "http",
    11211: "memcached",
    15672: "http",
    27017: "mongodb",
    27018: "mongodb",
    50000: "http",
    50070: "http",
}

TLS_PORTS = {443, 465, 636, 990, 993, 995, 2376, 4443, 5986, 6443, 7002, 8443, 9443}
HTTP_PORTS = {
    80, 81, 3000, 5000, 5601, 5984, 7001, 8000, 8008, 8080, 8081, 8088,
    8090, 8880, 8888, 9000, 9090, 9200, 9300, 10000, 15672, 50000, 50070,
    2375,
}
HTTP_TLS_PORTS = {443, 4443, 5986, 6443, 7002, 8443, 9443}

_HTTP_SERVER_RE = re.compile(r"^server:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_PRODUCT_VERSION_RE = re.compile(
    r"^([A-Za-z][A-Za-z0-9+_.-]*)/([0-9][A-Za-z0-9._+-]*)"
)
_SSH_RE = re.compile(r"SSH-(?P<proto>[0-9.]+)-(?P<token>[^\s]+)(?P<extra>.*)")
_RFB_RE = re.compile(r"RFB\s+(?P<version>[0-9.]+)")
_REDIS_VERSION_RE = re.compile(r"redis_version:([^\r\n]+)")
_MYSQL_VERSION_RE = re.compile(r"([0-9]+\.[0-9]+\.[0-9]+)")
_MEMCACHED_RE = re.compile(r"VERSION\s+(\S+)", re.IGNORECASE)


@dataclass(slots=True)
class _Connection:
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    tls_info: str | None = None


def service_name_for_port(port: int) -> str:
    """Return a best-effort service name for a TCP port."""
    if port in PORT_SERVICES:
        return PORT_SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def _decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace").replace("\x00", " ").strip()


def _split_server_token(token: str) -> tuple[str | None, str | None, str | None]:
    """Split ``Apache/2.4.52 (Ubuntu)`` into product, version, extra."""
    extra = None
    match = re.search(r"\(([^)]+)\)", token)
    if match:
        extra = match.group(1).strip()
        token = (token[: match.start()] + token[match.end() :]).strip()

    product_version = _PRODUCT_VERSION_RE.match(token)
    if product_version:
        return product_version.group(1), product_version.group(2), extra
    if token:
        return token.split()[0], None, extra
    return None, None, extra


def _parse_http(text: str, tls: bool) -> ServiceInfo | None:
    if not text.startswith("HTTP/") and "server:" not in text.lower():
        return None

    name = "https" if tls else "http"
    server_match = _HTTP_SERVER_RE.search(text)
    if server_match:
        product, version, extra = _split_server_token(server_match.group(1).strip())
        return ServiceInfo(
            name=name,
            product=product,
            version=version,
            extrainfo=extra,
            method="probe",
            conf="10" if version else "5",
            tunnel="ssl" if tls else None,
        )

    return ServiceInfo(name=name, method="probe", conf="3", tunnel="ssl" if tls else None)


def _parse_ssh(text: str) -> ServiceInfo | None:
    match = _SSH_RE.search(text)
    if not match:
        return None

    token = match.group("token")
    product, _, version = token.partition("_")
    extra = match.group("extra").strip() or None
    return ServiceInfo(
        name="ssh",
        product=product or None,
        version=version or None,
        extrainfo=extra,
        method="probe",
        conf="10" if version else "5",
    )


def _parse_ftp(text: str) -> ServiceInfo | None:
    if not text.startswith("220"):
        return None

    match = re.search(
        r"(vsFTPd|ProFTPD|Pure-FTPd|FileZilla|Microsoft FTP Service|OpenBSD ftpd)"
        r"(?:[\s(/]+([0-9][A-Za-z0-9._+-]*))?",
        text,
        re.IGNORECASE,
    )
    if match:
        product = match.group(1)
        product = {
            "vsftpd": "vsFTPd",
            "proftpd": "ProFTPD",
            "pure-ftpd": "Pure-FTPd",
            "filezilla": "FileZilla",
            "openbsd ftpd": "OpenBSD ftpd",
        }.get(product.lower(), product)
        version = match.group(2)
        return ServiceInfo(
            name="ftp",
            product=product,
            version=version,
            method="probe",
            conf="10" if version else "5",
        )

    if "ftp" in text.lower():
        return ServiceInfo(name="ftp", method="probe", conf="3")
    return None


def _parse_smtp(text: str) -> ServiceInfo | None:
    if not text.startswith("220"):
        return None

    products = ("Postfix", "Exim", "Sendmail", "Haraka", "OpenSMTPD", "Microsoft ESMTP")
    for product in products:
        if product.lower() in text.lower():
            match = re.search(
                re.escape(product) + r"(?:\s+MAIL Service)?(?:\s+([0-9][\w.+-]*))?",
                text,
                re.IGNORECASE,
            )
            version = match.group(1) if match else None
            return ServiceInfo(
                name="smtp",
                product=product,
                version=version,
                method="probe",
                conf="10" if version else "5",
            )

    if "smtp" in text.lower() or "esmtp" in text.lower():
        return ServiceInfo(name="smtp", method="probe", conf="3")
    return None


def _looks_like_mysql(data: bytes) -> bool:
    if len(data) < 7 or data[4] != 0x0A:
        return False
    raw = data[5:].split(b"\x00", 1)[0]
    if not raw:
        return False
    sample = raw[:64]
    return all(32 <= byte < 127 for byte in sample)


def _parse_mysql(data: bytes) -> ServiceInfo | None:
    # MySQL handshake: 4-byte packet header, protocol version 0x0a, then the
    # null-terminated server version string.
    if len(data) < 6 or data[4] != 0x0A:
        return None
    raw = data[5:].split(b"\x00", 1)[0]
    version_text = raw.decode("utf-8", errors="replace").strip()
    if not version_text:
        return None
    product = "MariaDB" if "mariadb" in version_text.lower() else "MySQL"
    match = _MYSQL_VERSION_RE.search(version_text)
    version = match.group(1) if match else None
    return ServiceInfo(
        name="mysql",
        product=product,
        version=version,
        extrainfo=version_text if version_text != version else None,
        method="probe",
        conf="10",
    )


def _parse_vnc(text: str) -> ServiceInfo | None:
    match = _RFB_RE.search(text)
    if not match:
        return None
    version = match.group("version")
    return ServiceInfo(
        name="vnc",
        product="VNC",
        version=version,
        method="probe",
        conf="10",
    )


def _parse_redis(text: str) -> ServiceInfo | None:
    if "+PONG" not in text and "redis_version:" not in text:
        return None
    match = _REDIS_VERSION_RE.search(text)
    version = match.group(1).strip() if match else None
    return ServiceInfo(
        name="redis",
        product="Redis",
        version=version,
        method="probe",
        conf="10" if version else "5",
    )


def _parse_memcached(text: str) -> ServiceInfo | None:
    match = _MEMCACHED_RE.search(text)
    if not match:
        return None
    return ServiceInfo(
        name="memcached",
        product="memcached",
        version=match.group(1),
        method="probe",
        conf="10",
    )


def identify_service(
    port: int,
    banner: bytes = b"",
    *,
    tls_info: str | None = None,
) -> ServiceInfo:
    """Turn a raw banner into a ``ServiceInfo``.

    Pure function: no socket is involved, which keeps it easy to unit test.
    """
    text = _decode(banner)
    tls = tls_info is not None or port in TLS_PORTS
    service: ServiceInfo | None = None

    if text:
        service = (
            _parse_ssh(text)
            or _parse_http(text, tls)
            or (_parse_ftp(text) if port == 21 else None)
            or (_parse_smtp(text) if port in (25, 587) else None)
            or (_parse_mysql(banner) if _looks_like_mysql(banner) else None)
            or _parse_vnc(text)
            or _parse_redis(text)
            or _parse_memcached(text)
        )

    if service is None:
        service = ServiceInfo(
            name=service_name_for_port(port),
            method="port-guess",
            conf="3",
        )

    if tls_info:
        service.tunnel = "ssl"
        if not service.extrainfo:
            service.extrainfo = tls_info
        elif tls_info not in service.extrainfo:
            service.extrainfo = f"{service.extrainfo}; {tls_info}"
        if not service.product:
            service.product = "TLS"

    return service


def os_hint_from_ports(ports: list[PortInfo]) -> OsInfo | None:
    """Infer a coarse OS family from service banners (never a hard claim)."""
    haystack_parts: list[str] = []
    for port in ports:
        service = port.service
        if not service:
            continue
        haystack_parts.extend(
            part for part in (service.product, service.extrainfo, service.version) if part
        )
        if service.name in ("ms-wbt-server", "microsoft-ds"):
            haystack_parts.append("Windows")

    haystack = " ".join(haystack_parts).lower()

    hints = (
        ("ubuntu", "Linux (Ubuntu)"),
        ("debian", "Linux (Debian)"),
        ("kali", "Linux (Kali)"),
        ("centos", "Linux (CentOS)"),
        ("red hat", "Linux (Red Hat)"),
        ("rhel", "Linux (Red Hat)"),
        ("fedora", "Linux (Fedora)"),
        ("alpine", "Linux (Alpine)"),
        ("freebsd", "FreeBSD"),
        ("openbsd", "OpenBSD"),
        ("windows", "Windows"),
        ("linux", "Linux"),
    )
    for needle, name in hints:
        if needle in haystack:
            return OsInfo(name=name, accuracy="banner")
    return None


async def _read_banner(
    reader: asyncio.StreamReader,
    timeout: float,
    *,
    limit: int = 8192,
) -> bytes:
    """Read an initial banner, then drain quickly available data."""
    chunks: list[bytes] = []
    total = 0
    try:
        first = await asyncio.wait_for(reader.read(4096), timeout=timeout)
    except (asyncio.TimeoutError, OSError):
        return b""
    if not first:
        return b""
    chunks.append(first)
    total += len(first)

    while total < limit:
        try:
            chunk = await asyncio.wait_for(reader.read(4096), timeout=0.25)
        except (asyncio.TimeoutError, OSError):
            break
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)

    return b"".join(chunks)[:limit]


async def _send(writer: asyncio.StreamWriter, payload: bytes) -> None:
    writer.write(payload)
    with suppress(OSError):
        await writer.drain()


async def _read_http(reader: asyncio.StreamReader, timeout: float) -> bytes:
    try:
        return await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError):
        return await _read_banner(reader, timeout)


async def _open_connection(
    ip: str,
    port: int,
    connect_timeout: float,
    banner_timeout: float,
) -> _Connection:
    if port in TLS_PORTS:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    ip,
                    port,
                    ssl=context,
                    server_hostname=ip,
                ),
                timeout=connect_timeout + banner_timeout,
            )
            ssl_object = writer.get_extra_info("ssl_object")
            tls_info = ssl_object.version() if ssl_object is not None else "TLS"
            return _Connection(reader=reader, writer=writer, tls_info=tls_info)
        except (asyncio.TimeoutError, ssl.SSLError, OSError):
            # Open but not actually TLS (or handshake failed): fall back to a
            # plain connection so the port is still reported as open.
            pass

    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(ip, port),
        timeout=connect_timeout,
    )
    return _Connection(reader=reader, writer=writer)


async def _detect_service(
    connection: _Connection,
    ip: str,
    port: int,
    banner_timeout: float,
) -> ServiceInfo:
    reader, writer = connection.reader, connection.writer

    if port in HTTP_PORTS or (connection.tls_info and port in HTTP_TLS_PORTS):
        request = (
            f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n"
            "User-Agent: BONEL-Scanner/0.1\r\nConnection: close\r\n\r\n"
        ).encode()
        await _send(writer, request)
        banner = await _read_http(reader, banner_timeout)
        return identify_service(port, banner, tls_info=connection.tls_info)

    if port == 6379:
        await _send(writer, b"PING\r\n")
        banner = await _read_banner(reader, banner_timeout, limit=4096)
        if b"+PONG" in banner:
            await _send(writer, b"INFO server\r\n")
            banner += await _read_banner(reader, banner_timeout, limit=8192)
        return identify_service(port, banner, tls_info=connection.tls_info)

    if port == 11211:
        await _send(writer, b"version\r\n")
        banner = await _read_banner(reader, banner_timeout, limit=4096)
        return identify_service(port, banner, tls_info=connection.tls_info)

    if port == 6667:
        await _send(writer, b"NICK bonel\r\nUSER bonel 0 * :bonel\r\n")
        banner = await _read_banner(reader, banner_timeout, limit=4096)
        return identify_service(port, banner, tls_info=connection.tls_info)

    # SSH, FTP, SMTP, MySQL, VNC, ... announce themselves on connect.
    banner = await _read_banner(reader, banner_timeout)

    # Some HTTP servers live on non-standard ports: when the service stays
    # silent, try one harmless HTTP HEAD request before falling back to a
    # port-name guess.
    if not banner:
        request = (
            f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n"
            "User-Agent: BONEL-Scanner/0.1\r\nConnection: close\r\n\r\n"
        ).encode()
        await _send(writer, request)
        banner = await _read_http(reader, banner_timeout)

    return identify_service(port, banner, tls_info=connection.tls_info)


async def probe_port(
    ip: str,
    port: int,
    *,
    connect_timeout: float = 0.8,
    banner_timeout: float = 1.5,
    service_detection: bool = True,
) -> PortInfo | None:
    """Probe one TCP port. Returns ``None`` when the port is not open."""
    try:
        connection = await _open_connection(ip, port, connect_timeout, banner_timeout)
    except (asyncio.TimeoutError, OSError):
        return None

    try:
        if service_detection:
            service = await _detect_service(connection, ip, port, banner_timeout)
        else:
            service = ServiceInfo(
                name=service_name_for_port(port),
                method="port-guess",
                conf="3",
            )
    except (asyncio.TimeoutError, OSError, ValueError):
        service = ServiceInfo(
            name=service_name_for_port(port),
            method="port-guess",
            conf="3",
        )
    finally:
        connection.writer.close()
        with suppress(OSError, asyncio.TimeoutError):
            await connection.writer.wait_closed()

    return PortInfo(
        port=port,
        protocol="tcp",
        state="open",
        reason="connect",
        service=service,
    )
