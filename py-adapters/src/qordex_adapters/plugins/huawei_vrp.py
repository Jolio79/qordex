"""Offline configuration parser and security/PQC auditor for Huawei VRP."""

from __future__ import annotations

import re
from typing import ClassVar

from qordex_adapters.pqc import quantum_vulnerable_finding
from qordex_adapters.sdk import (
    AdapterMetadata,
    AdapterResult,
    AssetRecord,
    AuditFinding,
    BaseAdapter,
    CryptoFinding,
    EvidenceLevel,
    ParseContext,
)


class HuaweiVrpAdapter(BaseAdapter):
    """Parses Huawei VRP display current-configuration exports offline."""

    metadata: ClassVar[AdapterMetadata] = AdapterMetadata(
        name="huawei-vrp",
        version="0.1.0",
        vendor="Huawei",
        supported_os=("VRP 5", "VRP 8"),
        capabilities=("offline_config_parse", "cbom_extract"),
    )

    def can_handle(self, raw_content: str, filename: str | None = None) -> bool:
        has_sysname = re.search(r"^\s*sysname\s+\S+", raw_content, re.MULTILINE) is not None
        vrp_markers = ("VRP", "Huawei", "stelnet server", "snmp-agent", "user-interface vty")
        return has_sysname and any(m in raw_content for m in vrp_markers)

    def parse_offline(self, raw_content: str, context: ParseContext) -> AdapterResult:
        host_m = re.search(r"^\s*sysname\s+(\S+)", raw_content, re.MULTILINE)
        hostname = host_m.group(1) if host_m else "huawei-unknown"

        ver_m = re.search(r"Software Version\s+([^\r\n]+)", raw_content, re.IGNORECASE)
        os_ver = ver_m.group(1).strip() if ver_m else "VRP 8"

        ip_m = re.search(
            r"interface\s+(?:MEth\S*|LoopBack0)\s*\n(?:[^\n]*\n){0,5}?"
            r"\s+ip address\s+(\d+\.\d+\.\d+\.\d+)",
            raw_content,
            re.IGNORECASE,
        )
        mgmt_ip = ip_m.group(1) if ip_m else None
        ext_id = f"HUAWEI-{hostname.upper()}"

        asset = AssetRecord(
            external_id=ext_id,
            name=hostname,
            asset_type="router",
            vendor="Huawei",
            model="VRP Network Node",
            os_version=os_ver,
            mgmt_ip=mgmt_ip,
            metadata={"source_file": context.filename, "parser": self.metadata.name},
        )

        audit_findings: list[AuditFinding] = []
        crypto_findings: list[CryptoFinding] = []

        if re.search(r"^\s*telnet server enable\b", raw_content, re.MULTILINE) or re.search(
            r"protocol inbound\s+(?:telnet|all)\b", raw_content, re.IGNORECASE
        ):
            audit_findings.append(
                AuditFinding(
                    rule_id="QDX-NET-001",
                    asset_external_id=ext_id,
                    category="cleartext_management",
                    severity="critical",
                    title="Telnet server enabled on Huawei VRP",
                    description="Cleartext Telnet management is active on this VRP device.",
                    remediation="Run 'undo telnet server enable' and set 'protocol inbound ssh'.",
                    evidence={"directive": "telnet server enable"},
                )
            )

        if re.search(r"^\s*http server enable\b", raw_content, re.MULTILINE):
            audit_findings.append(
                AuditFinding(
                    rule_id="QDX-NET-002",
                    asset_external_id=ext_id,
                    category="cleartext_management",
                    severity="high",
                    title="Unencrypted HTTP web management enabled",
                    description="HTTP management exposes administrative credentials in plaintext.",
                    remediation="Disable via 'undo http server enable'; use HTTPS only if needed.",
                    evidence={"directive": "http server enable"},
                )
            )

        if re.search(
            r"snmp-agent sys-info version\s+[^\n]*(?:\bv1\b|\bv2c\b|\ball\b)",
            raw_content,
            re.IGNORECASE,
        ):
            audit_findings.append(
                AuditFinding(
                    rule_id="QDX-NET-003",
                    asset_external_id=ext_id,
                    category="legacy_snmp",
                    severity="high",
                    title="SNMPv1/v2c enabled on Huawei VRP",
                    description="Legacy SNMP versions lack authenticated encryption.",
                    remediation="Enforce 'snmp-agent sys-info version v3' with AES/SHA privacy.",
                    evidence={"directive": "snmp-agent sys-info version v1/v2c"},
                )
            )

        if re.search(r"ssh server compatible-ssh1x enable", raw_content, re.IGNORECASE):
            audit_findings.append(
                AuditFinding(
                    rule_id="QDX-NET-004",
                    asset_external_id=ext_id,
                    category="weak_ssh",
                    severity="high",
                    title="SSHv1.x compatibility enabled",
                    description="Backward compatibility with SSHv1 weakens transport security.",
                    remediation="Disable via 'undo ssh server compatible-ssh1x enable'.",
                    evidence={"directive": "ssh server compatible-ssh1x enable"},
                )
            )

        if "stelnet server enable" in raw_content or "rsa local-key-pair" in raw_content:
            bits_m = re.search(r"rsa local-key-pair[^\n]*\b(1024|2048|3072|4096)\b", raw_content)
            if bits_m:
                bits: int | None = int(bits_m.group(1))
                algorithm = f"RSA-{bits}"
                level: EvidenceLevel = "observed"
            else:
                bits, algorithm, level = None, "RSA", "inferred"
            crypto_findings.append(
                quantum_vulnerable_finding(
                    asset_external_id=ext_id,
                    protocol="SSH/STelnet",
                    algorithm=algorithm,
                    key_size_bits=bits,
                    evidence_level=level,
                    raw_evidence={
                        "vendor": "Huawei",
                        "line": bits_m.group(0) if bits_m else None,
                        "basis": None if bits_m else "STelnet enabled; key size not in export",
                    },
                )
            )

        # NETCONF runs over SSH with the device host key: the export does not
        # show which algorithm it uses, so nothing is claimed beyond that.
        if re.search(r"^\s*netconf\b", raw_content, re.MULTILINE | re.IGNORECASE):
            crypto_findings.append(
                CryptoFinding(
                    asset_external_id=ext_id,
                    protocol="NETCONF/SSH",
                    algorithm="SSH host key (not in export)",
                    key_size_bits=None,
                    pqc_status="unknown",
                    severity="info",
                    remediation="Read the host key algorithm on the device "
                    "('display ssh server status') and classify it.",
                    evidence_level="unknown",
                    raw_evidence={"vendor": "Huawei", "service": "netconf"},
                )
            )

        return AdapterResult(
            adapter_name=self.metadata.name,
            adapter_version=self.metadata.version,
            assets=[asset],
            crypto_findings=crypto_findings,
            audit_findings=audit_findings,
        )