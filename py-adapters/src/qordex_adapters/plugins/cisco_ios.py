"""Offline configuration parser and security/PQC auditor for Cisco IOS / IOS-XE."""

from __future__ import annotations

import re
from typing import ClassVar

from qordex_adapters.sdk import (
    AdapterMetadata,
    AdapterResult,
    AssetRecord,
    AuditFinding,
    BaseAdapter,
    CryptoFinding,
    ParseContext,
    Severity,
)


class CiscoIosAdapter(BaseAdapter):
    """Parses Cisco IOS / IOS-XE running-config exports offline."""

    metadata: ClassVar[AdapterMetadata] = AdapterMetadata(
        name="cisco-ios",
        version="0.1.0",
        vendor="Cisco",
        supported_os=("IOS", "IOS-XE"),
        capabilities=("offline_config_parse", "cbom_extract"),
    )

    def can_handle(self, raw_content: str, filename: str | None = None) -> bool:
        if any(tok in raw_content for tok in ("ZXR10", "ZXROS", "sysname ", "/system identity")):
            return False
        markers = (
            "service timestamps",
            "service password-encryption",
            "ip ssh version",
            "transport input",
            "interface GigabitEthernet",
            "interface Loopback",
            "Cisco IOS",
        )
        hits = sum(1 for m in markers if m in raw_content)
        return hits >= 2

    def parse_offline(self, raw_content: str, context: ParseContext) -> AdapterResult:
        host_m = re.search(r"^hostname\s+(\S+)", raw_content, re.MULTILINE)
        hostname = host_m.group(1) if host_m else "cisco-unknown"

        ver_m = re.search(r"^version\s+(\S+)", raw_content, re.MULTILINE)
        os_ver = f"IOS/IOS-XE {ver_m.group(1)}" if ver_m else "IOS/IOS-XE"

        ip_m = re.search(
            r"interface\s+(?:Loopback0|Management\S*|Vlan1)\s*\n(?:[^\n]*\n){0,5}?"
            r"\s+ip address\s+(\d+\.\d+\.\d+\.\d+)",
            raw_content,
            re.IGNORECASE,
        )
        mgmt_ip = ip_m.group(1) if ip_m else None
        ext_id = f"CISCO-{hostname.upper()}"

        asset = AssetRecord(
            external_id=ext_id,
            name=hostname,
            asset_type="router",
            vendor="Cisco",
            model="IOS/IOS-XE Node",
            os_version=os_ver,
            mgmt_ip=mgmt_ip,
            metadata={"source_file": context.filename, "parser": self.metadata.name},
        )

        audit_findings: list[AuditFinding] = []
        crypto_findings: list[CryptoFinding] = []

        if re.search(r"transport input[^\n]*\b(telnet|all)\b", raw_content, re.IGNORECASE):
            audit_findings.append(
                AuditFinding(
                    rule_id="QDX-NET-001",
                    asset_external_id=ext_id,
                    category="cleartext_management",
                    severity="critical",
                    title="Telnet enabled on VTY lines",
                    description="VTY lines allow cleartext Telnet management sessions.",
                    remediation="Configure 'transport input ssh' on all line vty blocks.",
                    evidence={"match": "transport input telnet/all"},
                )
            )

        if re.search(r"^ip http server\b", raw_content, re.MULTILINE) and not re.search(
            r"^no ip http server\b", raw_content, re.MULTILINE
        ):
            audit_findings.append(
                AuditFinding(
                    rule_id="QDX-NET-002",
                    asset_external_id=ext_id,
                    category="cleartext_management",
                    severity="high",
                    title="Unencrypted HTTP management server enabled",
                    description="Plaintext HTTP server exposes credentials and config sessions.",
                    remediation="Disable with 'no ip http server' and restrict HTTPS to mgmt VRF.",
                    evidence={"directive": "ip http server"},
                )
            )

        snmp_matches = re.findall(
            r"^snmp-server community\s+(\S+)\s+(RO|RW)", raw_content, re.MULTILINE
        )
        if snmp_matches:
            has_default = any(c.lower() in ("public", "private") for c, _ in snmp_matches)
            has_rw = any(mode == "RW" for _, mode in snmp_matches)
            sev: Severity = "critical" if (has_default or has_rw) else "high"
            audit_findings.append(
                AuditFinding(
                    rule_id="QDX-NET-003",
                    asset_external_id=ext_id,
                    category="legacy_snmp",
                    severity=sev,
                    title="Legacy SNMPv1/v2c community string configured",
                    description="Community-based SNMP lacks encryption and strong authentication.",
                    remediation="Migrate to SNMPv3 authPriv (AES-256 + SHA-256) with mgmt ACL.",
                    evidence={"communities_count": len(snmp_matches), "rw_present": has_rw},
                )
            )

        ssh_m = re.search(r"^ip ssh version\s+(\d+)", raw_content, re.MULTILINE)
        if ssh_m and ssh_m.group(1) == "1":
            audit_findings.append(
                AuditFinding(
                    rule_id="QDX-NET-004",
                    asset_external_id=ext_id,
                    category="weak_ssh",
                    severity="high",
                    title="SSH version 1 enabled",
                    description="SSHv1 is cryptographically broken and vulnerable to interception.",
                    remediation="Enforce 'ip ssh version 2' and disable fallback.",
                    evidence={"ssh_version": "1"},
                )
            )

        if "service password-encryption" not in raw_content:
            audit_findings.append(
                AuditFinding(
                    rule_id="QDX-NET-005",
                    asset_external_id=ext_id,
                    category="credential_hygiene",
                    severity="medium",
                    title="Password encryption service not enabled",
                    description="Local secrets may appear in cleartext in configuration backups.",
                    remediation="Enable 'service password-encryption' and use type 8/9 secrets.",
                    evidence={"missing": "service password-encryption"},
                )
            )

        # Cryptographic / PQC inventory (CBOM)
        if ssh_m or "crypto key" in raw_content:
            rsa_m = re.search(r"modulus\s+(\d+)", raw_content)
            bits = int(rsa_m.group(1)) if rsa_m else 2048
            crypto_findings.append(
                CryptoFinding(
                    asset_external_id=ext_id,
                    protocol="SSH",
                    algorithm=f"RSA-{bits}",
                    key_size_bits=bits,
                    pqc_status="quantum_vulnerable",
                    severity="critical" if bits < 2048 else "high",
                    remediation="Upgrade to >=2048/Ed25519 now and plan hybrid ML-KEM transition.",
                    raw_evidence={"vendor": "Cisco", "key_bits": bits},
                )
            )

        if re.search(r"^crypto isakmp policy|^crypto ikev2 proposal", raw_content, re.MULTILINE):
            crypto_findings.append(
                CryptoFinding(
                    asset_external_id=ext_id,
                    protocol="IPsec IKE",
                    algorithm="DH-Group14-RSA2048",
                    key_size_bits=2048,
                    pqc_status="quantum_vulnerable",
                    severity="high",
                    remediation="Plan RFC 9370 hybrid post-quantum key exchange for IKEv2.",
                    raw_evidence={"vendor": "Cisco", "detected": "ipsec_ike"},
                )
            )

        return AdapterResult(
            adapter_name=self.metadata.name,
            adapter_version=self.metadata.version,
            assets=[asset],
            crypto_findings=crypto_findings,
            audit_findings=audit_findings,
        )