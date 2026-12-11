"""Offline configuration parser and security/PQC auditor for ZTE ZXROS."""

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


class ZteZxrosAdapter(BaseAdapter):
    """Parses ZTE ZXR10 / ZXROS running-configuration exports offline."""

    metadata: ClassVar[AdapterMetadata] = AdapterMetadata(
        name="zte-zxros",
        version="0.1.0",
        vendor="ZTE",
        supported_os=("ZXROS V5", "ZXROS V6"),
        capabilities=("offline_config_parse", "cbom_extract"),
    )

    def can_handle(self, raw_content: str, filename: str | None = None) -> bool:
        zte_markers = ("ZXR10", "ZXROS", "interface gei-", "interface xgei-", "telnet-server")
        return any(m in raw_content for m in zte_markers)

    def parse_offline(self, raw_content: str, context: ParseContext) -> AdapterResult:
        host_m = re.search(r"^\s*hostname\s+(\S+)", raw_content, re.MULTILINE)
        hostname = host_m.group(1) if host_m else "zte-unknown"

        model_m = re.search(r"(ZXR10\s+[A-Za-z0-9\-]+)", raw_content)
        model = model_m.group(1).strip() if model_m else "ZXR10 Node"

        ver_m = re.search(r"(ZXROS\s+V[0-9.]+)", raw_content)
        os_ver = ver_m.group(1).strip() if ver_m else "ZXROS"

        ip_m = re.search(
            r"interface\s+(?:loopback\d+|mng\d+)\s*\n(?:[^\n]*\n){0,5}?"
            r"\s+ip address\s+(\d+\.\d+\.\d+\.\d+)",
            raw_content,
            re.IGNORECASE,
        )
        mgmt_ip = ip_m.group(1) if ip_m else None
        ext_id = f"ZTE-{hostname.upper()}"

        asset = AssetRecord(
            external_id=ext_id,
            name=hostname,
            asset_type="router",
            vendor="ZTE",
            model=model,
            os_version=os_ver,
            mgmt_ip=mgmt_ip,
            metadata={"source_file": context.filename, "parser": self.metadata.name},
        )

        audit_findings: list[AuditFinding] = []
        crypto_findings: list[CryptoFinding] = []

        if re.search(r"^\s*telnet-server enable\b", raw_content, re.MULTILINE) or re.search(
            r"^\s*no telnet-server disable\b", raw_content, re.MULTILINE
        ):
            audit_findings.append(
                AuditFinding(
                    rule_id="QDX-NET-001",
                    asset_external_id=ext_id,
                    category="cleartext_management",
                    severity="critical",
                    title="Telnet server enabled on ZTE ZXROS",
                    description="Cleartext Telnet management is active on this ZTE ZXR10 router.",
                    remediation="Disable with 'no telnet-server enable' and enforce SSHv2 only.",
                    evidence={"directive": "telnet-server enable"},
                )
            )

        if re.search(r"^\s*snmp-server community\s+\S+", raw_content, re.MULTILINE):
            is_default = (
                re.search(
                    r"snmp-server community\s+(?:public|private)\b",
                    raw_content,
                    re.IGNORECASE,
                )
                is not None
            )
            audit_findings.append(
                AuditFinding(
                    rule_id="QDX-NET-003",
                    asset_external_id=ext_id,
                    category="legacy_snmp",
                    severity="critical" if is_default else "high",
                    title="Legacy SNMPv1/v2c community configured on ZTE ZXROS",
                    description="Unencrypted SNMP community strings expose management telemetry.",
                    remediation="Migrate to SNMPv3 authPriv and apply management ACL filters.",
                    evidence={"default_community": is_default},
                )
            )

        if re.search(r"ssh server version\s+1\b", raw_content, re.IGNORECASE):
            audit_findings.append(
                AuditFinding(
                    rule_id="QDX-NET-004",
                    asset_external_id=ext_id,
                    category="weak_ssh",
                    severity="high",
                    title="Legacy SSHv1 enabled on ZTE ZXROS",
                    description="SSHv1 is deprecated and vulnerable to cryptographic attacks.",
                    remediation="Enforce 'ssh server version 2' and disable SSHv1.",
                    evidence={"ssh_version": "1"},
                )
            )

        if "ssh server" in raw_content:
            bits_m = re.search(
                r"^[^\n]*\brsa\b[^\n]*\b(1024|2048|3072|4096)\b", raw_content,
                re.IGNORECASE | re.MULTILINE,
            )
            if bits_m:
                bits: int | None = int(bits_m.group(1))
                algorithm = f"RSA-{bits}"
                level: EvidenceLevel = "observed"
            else:
                bits, algorithm, level = None, "RSA", "inferred"
            crypto_findings.append(
                quantum_vulnerable_finding(
                    asset_external_id=ext_id,
                    protocol="SSH",
                    algorithm=algorithm,
                    key_size_bits=bits,
                    evidence_level=level,
                    raw_evidence={
                        "vendor": "ZTE",
                        "line": bits_m.group(0).strip() if bits_m else None,
                        "basis": None if bits_m else "SSH server enabled; key size not in export",
                    },
                )
            )

        return AdapterResult(
            adapter_name=self.metadata.name,
            adapter_version=self.metadata.version,
            assets=[asset],
            crypto_findings=crypto_findings,
            audit_findings=audit_findings,
        )