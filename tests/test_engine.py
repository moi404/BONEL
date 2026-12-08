import asyncio
import socket

from backend.core.discovery import discover_resolved
from backend.core.engine import scan_host, scan_ports
from backend.core.fingerprint import probe_port


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def _with_banner_server():
    async def handler(reader, writer):
        writer.write(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    return await asyncio.start_server(handler, "127.0.0.1", 0)


def test_probe_open_port_and_service_banner():
    async def scenario():
        server = await _with_banner_server()
        port = server.sockets[0].getsockname()[1]
        try:
            return await probe_port(
                "127.0.0.1",
                port,
                connect_timeout=1.0,
                banner_timeout=1.0,
            )
        finally:
            server.close()
            await server.wait_closed()

    result = asyncio.run(scenario())

    assert result is not None
    assert result.port > 0
    assert result.state == "open"
    assert result.service is not None
    assert result.service.name == "ssh"
    assert result.service.product == "OpenSSH"
    assert result.service.version == "9.6p1"


def test_probe_closed_port_returns_none():
    port = _free_port()

    result = asyncio.run(
        probe_port("127.0.0.1", port, connect_timeout=0.3, banner_timeout=0.3)
    )

    assert result is None


def test_http_on_non_standard_port_is_detected():
    async def handler(reader, writer):
        await reader.read(1024)
        writer.write(
            b"HTTP/1.1 200 OK\r\nServer: test-server/1.0\r\n"
            b"Content-Length: 0\r\n\r\n"
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    async def scenario():
        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            return await probe_port(
                "127.0.0.1",
                port,
                connect_timeout=1.0,
                banner_timeout=1.0,
            )
        finally:
            server.close()
            await server.wait_closed()

    result = asyncio.run(scenario())

    assert result is not None
    assert result.service is not None
    assert result.service.name == "http"
    assert result.service.product == "test-server"
    assert result.service.version == "1.0"


def test_scan_ports_only_returns_open_ports():
    async def scenario():
        server = await _with_banner_server()
        port = server.sockets[0].getsockname()[1]
        closed = _free_port()
        try:
            return await scan_ports(
                "127.0.0.1",
                [closed, port],
                connect_timeout=0.3,
                banner_timeout=0.5,
                concurrency=10,
                service_detection=True,
            )
        finally:
            server.close()
            await server.wait_closed()

    ports = asyncio.run(scenario())

    assert [item.port for item in ports if item.state == "open"]
    assert all(item.state == "open" for item in ports)


def test_scan_host_marks_reachable_host_up():
    async def scenario():
        server = await _with_banner_server()
        port = server.sockets[0].getsockname()[1]
        try:
            return await scan_host(
                "127.0.0.1",
                [port],
                connect_timeout=0.5,
                banner_timeout=0.5,
                concurrency=5,
                service_detection=True,
            )
        finally:
            server.close()
            await server.wait_closed()

    host = asyncio.run(scenario())

    assert host.ip == "127.0.0.1"
    assert host.status == "up"
    assert host.ports


def test_discover_resolved_includes_localhost():
    result = asyncio.run(
        discover_resolved(
            "127.0.0.1",
            ["127.0.0.1"],
            timeout=0.5,
            concurrency=5,
        )
    )

    assert result.hosts_up == 1
    assert result.hosts[0].ip == "127.0.0.1"
    assert result.hosts[0].hostname == "localhost"
