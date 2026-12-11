"""Minimal reference adapter used to validate the Plugin SDK end-to-end."""

from __future__ import annotations

import re
from typing import ClassVar

from qordex_adapters.pqc import classify_algorithm, quantum_vulnerable_finding
from qordex_adapters.sdk import (
    AdapterMetadata,
    AdapterResult,
    AssetRecord,
    AuditFinding,
    BaseAdapter,
    CryptoFinding,
    ParseContext,
)


class ReferenceManifestAdapter(BaseAdapter):
    """Parses simple '# QORDEX-MANIFEST' offline files for SDK verification."""

    metadata: ClassVar[AdapterMetadata] = AdapterMetadata(
        name="reference-manifest",
        version="0.1.0",
        vendor="Generic",
        supported_os=("Qordex-Manifest-v1",),
        capabilities=("offline_config_parse", "cbom_extract"),
    )

    def can_handle(self, raw_content: str, filename: str | None = None) -> bool:
        return raw_content.lstrip().startswith("# QORDEX-MANIFEST")

    def parse_offline(self, raw_content: str, context: ParseContext) -> AdapterResult:
        kv: dict[str, str] = {}
        for line in raw_content.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key, value = stripped.split("=", 1)
            kv[key.strip().lower()] = value.strip()

        ext_id = kv.get("external_id", "REF-ASSET-01")
        asset = AssetRecord(
            external_id=ext_id,
            name=kv.get("hostname", ext_id),
            asset_type=kv.get("asset_type", "router"),
            vendor=kv.get("vendor", "Generic"),
            model=kv.get("model", "Reference-Node"),
            os_version=kv.get("os_version"),
            mgmt_ip=kv.get("mgmt_ip"),
            metadata={"source_file": context.filename},
        )

        crypto_findings: list[CryptoFinding] = []
        ssh_algo = kv.get("ssh_algo")
        if ssh_algo:
            size_m = re.search(r"(\d{3,5})", ssh_algo)
            bits = int(size_m.group(1)) if size_m else None
            if classify_algorithm(ssh_algo) is not None:
                crypto_findings.append(
                    quantum_vulnerable_finding(
                        asset_external_id=ext_id,
                        protocol="SSH",
                        algorithm=ssh_algo,
                        key_size_bits=bits,
                        evidence_level="observed",
                        raw_evidence={"ssh_algo": ssh_algo},
                    )
                )
            else:
                is_pqc = re.search(r"ML-?KEM|ML-?DSA|SLH-?DSA", ssh_algo, re.IGNORECASE)
                crypto_findings.append(
                    CryptoFinding(
                        asset_external_id=ext_id,
                        protocol="SSH",
                        algorithm=ssh_algo,
                        key_size_bits=bits,
                        pqc_status="pqc_ready" if is_pqc else "unknown",
                        severity="info" if is_pqc else "medium",
                        remediation="Compliant with PQC baseline" if is_pqc
                        else "Unrecognized algorithm: classify it manually.",
                        evidence_level="observed",
                        raw_evidence={"ssh_algo": ssh_algo},
                    )
                )

        audit_findings: list[AuditFinding] = []
        if kv.get("telnet_enabled", "false").lower() == "true":
            audit_findings.append(
                AuditFinding(
                    rule_id="QDX-NET-001",
                    asset_external_id=ext_id,
                    category="cleartext_management",
                    severity="critical",
                    title="Telnet management interface enabled",
                    description="Cleartext Telnet exposes credentials and session traffic.",
                    remediation="Disable Telnet and enforce SSHv2 with key-based authentication.",
                    evidence={"telnet_enabled": True},
                )
            )

        return AdapterResult(
            adapter_name=self.metadata.name,
            adapter_version=self.metadata.version,
            assets=[asset],
            crypto_findings=crypto_findings,
            audit_findings=audit_findings,
        )