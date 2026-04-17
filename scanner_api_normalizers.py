from __future__ import annotations

from scanner_api_models import AssetSnapshot, AuditFinding, VulnerabilityRecord


def _join_non_empty(parts: list[str], sep: str = ", ") -> str:
    return sep.join(part for part in parts if part)


def _bool_to_flag(value: bool) -> str:
    return "true" if value else ""


def _normalize_audit_result(value: str) -> str:
    lowered = (value or "").strip().lower()
    mapping = {
        "passed": "passed",
        "not_passed": "not_passed",
        "not passed": "not_passed",
        "rule_result_passed": "passed",
        "rule_result_not_passed": "not_passed",
        "rule_result_not_reproducible": "not_reproducible",
        "not_reproducible": "not_reproducible",
    }
    return mapping.get(lowered, value or "")


def _asset_identity_fields(snapshot: AssetSnapshot) -> dict[str, str]:
    return {
        "ip": snapshot.ip,
        "IP": snapshot.ip,
        "hostname": snapshot.hostname,
        "Hostname": snapshot.hostname,
        "fqdn": snapshot.fqdn,
        "FQDN": snapshot.fqdn,
        "assetName": snapshot.asset_name,
        "AssetName": snapshot.asset_name,
    }


def vulnerability_to_report_row(
    snapshot: AssetSnapshot,
    vulnerability: VulnerabilityRecord,
    source_label: str,
) -> dict[str, str]:
    related_packages = list(vulnerability.related_packages)
    if not related_packages:
        software_label = _join_non_empty(
            [
                vulnerability.software_name,
                vulnerability.software_vendor,
                vulnerability.software_version,
            ],
            sep=" ",
        ).strip()
        if software_label:
            related_packages.append(software_label)

    row = {
        **_asset_identity_fields(snapshot),
        "Name": vulnerability.name or vulnerability.vuln_id,
        "Severity": vulnerability.severity,
        "Type": vulnerability.vuln_type,
        "DetectedAt": vulnerability.detected_at,
        "CVSSv2Score": vulnerability.cvss2,
        "CVSSv3Score": vulnerability.cvss3,
        "CVSSv4Score": vulnerability.cvss4,
        "EPSS": vulnerability.epss,
        "Percentile": vulnerability.percentile,
        "IsKev": _bool_to_flag(vulnerability.is_kev),
        "IsExploitExist": "",
        "RelatedPackages": _join_non_empty(related_packages),
        "Description": vulnerability.description,
        "_source_file": source_label,
    }
    return row


def audit_to_report_row(
    snapshot: AssetSnapshot,
    finding: AuditFinding,
    source_label: str,
) -> dict[str, str]:
    return {
        **_asset_identity_fields(snapshot),
        "Name": finding.name,
        "Group": finding.group,
        "Result": _normalize_audit_result(finding.result),
        "FailureMessages": _join_non_empty(finding.failure_messages, sep="; "),
        "Description": finding.description,
        "_source_file": source_label,
    }


def current_snapshots_to_report_rows(
    snapshots: list[AssetSnapshot],
    source_label: str,
) -> tuple[list[dict[str, str]], list[dict[str, str]], list[dict[str, str]]]:
    vuln_rows: list[dict[str, str]] = []
    pass_rows: list[dict[str, str]] = []
    audit_rows: list[dict[str, str]] = []

    for snapshot in snapshots:
        for vulnerability in snapshot.vulnerabilities:
            vuln_rows.append(vulnerability_to_report_row(snapshot, vulnerability, source_label))
        for finding in snapshot.audit_findings:
            audit_rows.append(audit_to_report_row(snapshot, finding, source_label))

    return vuln_rows, pass_rows, audit_rows


def diff_snapshots_to_report_rows(
    before_snapshots: list[AssetSnapshot],
    after_snapshots: list[AssetSnapshot],
    before_source_label: str,
    after_source_label: str,
) -> tuple[list[dict[str, str]], list[dict[str, str]], list[dict[str, str]], list[dict[str, str]]]:
    before_vuln_rows, _, before_audit_rows = current_snapshots_to_report_rows(
        before_snapshots,
        before_source_label,
    )
    after_vuln_rows, _, after_audit_rows = current_snapshots_to_report_rows(
        after_snapshots,
        after_source_label,
    )
    return before_vuln_rows, after_vuln_rows, before_audit_rows, after_audit_rows
