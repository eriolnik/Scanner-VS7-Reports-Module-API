from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class ProjectInfo:
    project_id: int
    name: str
    description: str = ""
    host_count: int = 0
    vulns_count: int = 0
    passwords_count: int = 0
    reports_count: int = 0
    updated_at: str = ""


@dataclass(slots=True)
class PortRecord:
    number: int | None = None
    protocol: str = ""
    state: str = ""
    service: str = ""
    product: str = ""
    version: str = ""


@dataclass(slots=True)
class SoftwareRecord:
    software_id: int | None = None
    name: str = ""
    vendor: str = ""
    version: str = ""
    architecture: str = ""
    port: int | None = None
    connection_id: int | None = None
    connection_name: str = ""
    software_type: str = ""


@dataclass(slots=True)
class VulnerabilityRecord:
    vuln_id: str = ""
    name: str = ""
    severity: str = ""
    vuln_type: str = ""
    description: str = ""
    detected_at: str = ""
    cvss2: str = ""
    cvss3: str = ""
    cvss4: str = ""
    epss: str = ""
    percentile: str = ""
    is_kev: bool = False
    is_false_positive: bool = False
    related_ids: list[str] = field(default_factory=list)
    related_packages: list[str] = field(default_factory=list)
    software_name: str = ""
    software_vendor: str = ""
    software_version: str = ""
    asset_id: int | None = None


@dataclass(slots=True)
class AuditFinding:
    name: str = ""
    group: str = ""
    result: str = ""
    description: str = ""
    failure_messages: list[str] = field(default_factory=list)
    asset_id: int | None = None
    connection_id: int | None = None


@dataclass(slots=True)
class AssetSnapshot:
    asset_id: int
    asset_name: str = ""
    ip: str = ""
    hostname: str = ""
    fqdn: str = ""
    os_name: str = ""
    os_vendor: str = ""
    os_version: str = ""
    device_text: str = ""
    ports: list[PortRecord] = field(default_factory=list)
    software: list[SoftwareRecord] = field(default_factory=list)
    vulnerabilities: list[VulnerabilityRecord] = field(default_factory=list)
    audit_findings: list[AuditFinding] = field(default_factory=list)


@dataclass(slots=True)
class TaskInfo:
    task_id: int
    name: str
    task_type: str = ""
    state: str = ""
    created_at: str = ""
    updated_at: str = ""


@dataclass(slots=True)
class TaskLaunchInfo:
    launch_id: int
    state: str = ""
    created_at: str = ""
    finished_at: str = ""
    updated_at: str = ""
