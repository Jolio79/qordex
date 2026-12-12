"""Offline configuration parser and security/PQC auditor for MikroTik RouterOS."""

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
    ParseContext,
)


class MikroTikRouterOsAdapter(BaseAdapter):
    """Parses MikroTik RouterOS /export (.rsc) configuration files offline."""

    metadata: ClassVar[AdapterMetadata] = AdapterMetadata(
        name="mikrotik-routeros",
        version="0.1.0",
        vendor="MikroTik",
        supported_os=("RouterOS 6", "RouterOS 7"),
        capabilities=("offline_config_parse", "cbom_extract"),
    )

    def can_handle(self, raw_content: str, filename: str | None = None) -> bool:
        markers = ("by RouterOS", "/system identity", "/ip service", "/interface bridge")
        return any(m in raw_content for m in markers)

    def parse_offline(self, raw_content: str, context: ParseContext) -> AdapterResult:
        id_m = re.search(r'/system identity\s*\n\s*set\s+name="?([^"\r\n]+)"?', raw_content)
        hostname = id_m.group(1).strip() if id_m else "mikrotik-unknown"

        ver_m = re.search(r"by RouterOS\s+(\S+)", raw_content)
        os_ver = f"RouterOS {ver_m.group(1)}" if ver_m else "RouterOS"

        model_m = re.search(r"#\s*model\s*=\s*([^\r\n]+)", raw_content)
        model = model_m.group(1).strip() if model_m else "RouterBOARD / CCR"

        ip_m = re.search(r"add\s+address=(\d+\.\d+\.\d+\.\d+)/\d+", raw_content)
        mgmt_ip = ip_m.group(1) if ip_m else None
        ext_id = f"MIKROTIK-{hostname.upper()}"

        asset = AssetRecord(
            external_id=ext_id,
            name=hostname,
            asset_type="router",
            vendor="MikroTik",
            model=model,
            os_version=os_ver,
            mgmt_ip=mgmt_ip,
            metadata={"source_file": context.filename, "parser": self.metadata.name},
        )

        audit_findings: list[AuditFinding] = []
        crypto_findings: list[CryptoFinding] = []

        # Inspect /ip service block
        svc_block_m = re.search(r"/ip service\s*\n((?:[^\n/][^\n]*\n?)*)", raw_content)
        svc_block = svc_block_m.group(1) if svc_block_m else ""

        if re.search(r"set\s+telnet\b(?![^\n]*disabled=yes)", svc_block):
            audit_findings.append(
                AuditFinding(
                    rule_id="QDX-NET-001",
                    asset_external_id=ext_id,
                    category="cleartext_management",
                    severity="critical",
                    title="RouterOS Telnet service enabled",
                    description="Cleartext Telnet service is not disabled in /ip service.",
                    remediation="Run '/ip service set telnet disabled=yes'.",
                    evidence={"service": "telnet"},
                )
            )

        cleartext_svcs = [
            svc
            for svc in ("ftp", "www", "api")
            if re.search(rf"set\s+{svc}\b(?![^\n]*disabled=yes)", svc_block)
        ]
        if cleartext_svcs:
            audit_findings.append(
                AuditFinding(
                    rule_id="QDX-NET-002",
                    asset_external_id=ext_id,
                    category="cleartext_management",
                    severity="high",
                    title="Unencrypted RouterOS management services enabled",
                    description="One or more plaintext management protocols remain active.",
                    remediation="Disable ftp/www/api and restrict ssh/winbox via address= ACL.",
                    evidence={"enabled_cleartext_services": cleartext_svcs},
                )
            )

        if re.search(r"/snmp\s*\n[^\n]*enabled=yes", raw_content) and (
            "security=private" not in raw_content
        ):
            audit_findings.append(
                AuditFinding(
                    rule_id="QDX-NET-003",
                    asset_external_id=ext_id,
                    category="legacy_snmp",
                    severity="high",
                    title="RouterOS SNMP enabled without SNMPv3 privacy",
                    description="SNMP is active without 'security=private' (authPriv).",
                    remediation="Configure SNMPv3 community with security=private and AES/SHA.",
                    evidence={"snmp_enabled": True, "authpriv": False},
                )
            )

        strong_crypto = re.search(r"/ip ssh\s*\n[^\n]*strong-crypto=yes", raw_content) is not None
        if not strong_crypto:
            audit_findings.append(
                AuditFinding(
                    rule_id="QDX-NET-004",
                    asset_external_id=ext_id,
                    category="weak_ssh",
                    severity="medium",
                    title="RouterOS SSH strong-crypto not enforced",
                    description="Default SSH settings allow weaker ciphers and key exchange.",
                    remediation="Run '/ip ssh set strong-crypto=yes'.",
                    evidence={"strong_crypto": False},
                )
            )

        # RouterOS only exports host-key-type / host-key-size when they differ
        # from the defaults, so an absent value is a vendor default to confirm.
        ssh_block = re.search(r"^/ip ssh\s*\n((?:(?!/)[^\n]*\n?)*)", raw_content, re.MULTILINE)
        ssh_text = ssh_block.group(1) if ssh_block else ""
        type_m = re.search(r"host-key-type=(\S+)", ssh_text)
        size_m = re.search(r"host-key-size=(\d+)", ssh_text)
        key_type = type_m.group(1).lower() if type_m else "rsa"
        bits: int | None
        if key_type == "ed25519":
            algorithm, bits = "Ed25519", 255
        else:
            bits = int(size_m.group(1)) if size_m else None
            algorithm = f"RSA-{bits}" if bits else "RSA"
        crypto_findings.append(
            quantum_vulnerable_finding(
                asset_external_id=ext_id,
                protocol="SSH",
                algorithm=algorithm,
                key_size_bits=bits,
                evidence_level="observed" if type_m and (size_m or key_type == "ed25519")
                else "inferred",
                raw_evidence={
                    "vendor": "MikroTik",
                    "strong_crypto": strong_crypto,
                    "host_key_type": type_m.group(1) if type_m else None,
                    "host_key_size": size_m.group(1) if size_m else None,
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