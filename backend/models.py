"""Typed data models for BONEL.

These Pydantic models are the single source of truth for scan data across the
parser, the scanner, persistence, the CLI and the API. Serialized output keeps
the historical BONEL JSON shape via ``model_dump()``.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

APP_VERSION = "0.1.0-mvp"
APP_DEVELOPER = "MOI_404"


class BonelMeta(BaseModel):
    project: str = "BONEL"
    version: str = APP_VERSION
    developer: str = APP_DEVELOPER


class ScriptResult(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    output: str | None = None


class ServiceInfo(BaseModel):
    """Service fingerprint reported by nmap (``-sV``)."""

    model_config = ConfigDict(extra="ignore")

    name: str | None = None
    product: str | None = None
    version: str | None = None
    extrainfo: str | None = None
    ostype: str | None = None
    method: str | None = None
    conf: str | None = None
    tunnel: str | None = None
    cpes: list[str] = Field(default_factory=list)

    def label(self) -> str:
        """Human-readable ``product version extrainfo`` string."""
        parts = [p for p in (self.product, self.version, self.extrainfo) if p]
        return " ".join(parts) or self.name or "-"


class PortInfo(BaseModel):
    model_config = ConfigDict(extra="ignore")

    port: int
    protocol: str | None = None
    state: str = "unknown"
    reason: str | None = None
    service: ServiceInfo | None = None
    scripts: list[ScriptResult] = Field(default_factory=list)


class OsInfo(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str | None = None
    accuracy: str | None = None


class HostInfo(BaseModel):
    model_config = ConfigDict(extra="ignore")

    status: str = "unknown"
    ip: str | None = None
    hostname: str | None = None
    mac: str | None = None
    vendor: str | None = None
    os: OsInfo | None = None
    ports: list[PortInfo] = Field(default_factory=list)
    host_scripts: list[ScriptResult] = Field(default_factory=list)

    @property
    def open_ports(self) -> list[PortInfo]:
        return [port for port in self.ports if port.state == "open"]


class DiscoveryHost(BaseModel):
    model_config = ConfigDict(extra="ignore")

    ip: str
    hostname: str | None = None
    mac: str | None = None
    vendor: str | None = None
    status: str = "up"


class DiscoveryResult(BaseModel):
    model_config = ConfigDict(extra="ignore")

    target: str
    hosts_up: int = 0
    hosts: list[DiscoveryHost] = Field(default_factory=list)
    error: str | None = None


class ScanInfo(BaseModel):
    model_config = ConfigDict(extra="ignore")

    scanner: str | None = None
    version: str | None = None
    args: str | None = None
    start: str | None = None
    startstr: str | None = None


class ScanSummary(BaseModel):
    model_config = ConfigDict(extra="ignore")

    hosts_up: int = 0
    hosts_down: int = 0
    hosts_total: int = 0
    open_services: int = 0


class Artifacts(BaseModel):
    model_config = ConfigDict(extra="ignore")

    json_path: str | None = None
    xml_path: str | None = None
    report_path: str | None = None
    report_error: str | None = None


class AiAnalysis(BaseModel):
    model_config = ConfigDict(extra="ignore")

    status: str
    provider: str | None = None
    model: str | None = None
    summary_markdown: str | None = None
    error: str | None = None


class ParsedScan(BaseModel):
    """Result of parsing nmap XML, before BONEL metadata is attached."""

    scan_info: ScanInfo = Field(default_factory=ScanInfo)
    summary: ScanSummary = Field(default_factory=ScanSummary)
    hosts: list[HostInfo] = Field(default_factory=list)


class ScanResult(BaseModel):
    """Complete BONEL scan result."""

    model_config = ConfigDict(extra="ignore")

    bonel: BonelMeta = Field(default_factory=BonelMeta)
    scan_id: int | None = None
    target: str
    profile: str = "standard"
    ports: str | None = None
    started_at: str
    finished_at: str
    discovery: DiscoveryResult | None = None
    scan_info: ScanInfo = Field(default_factory=ScanInfo)
    summary: ScanSummary = Field(default_factory=ScanSummary)
    hosts: list[HostInfo] = Field(default_factory=list)
    ai_analysis: AiAnalysis | None = None
    artifacts: Artifacts = Field(default_factory=Artifacts)
