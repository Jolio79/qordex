"""Canonical Pydantic v2 data contracts aligned with Qordex PostGIS schema."""

from __future__ import annotations

import hashlib
from datetime import UTC, date, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]
PqcStatus = Literal["quantum_vulnerable", "hybrid_transition", "pqc_ready", "unknown"]
IpoeOutcome = Literal["allowed", "denied", "dry_run_ok", "failed"]
# observed: the value was read in the artifact; inferred: a vendor default or
# a deduction, to confirm on the device; unknown: not visible in the artifact.
EvidenceLevel = Literal["observed", "inferred", "unknown"]
Capability = Literal[
    "offline_config_parse",
    "cbom_extract",
    "topology_discover",
    "live_read_only",
]


def compute_sha256(payload: str | bytes) -> str:
    """Return a prefixed SHA-256 hex digest for IPOE evidence integrity."""
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


class AssetRecord(BaseModel):
    external_id: str
    name: str
    asset_type: str
    vendor: str | None = None
    model: str | None = None
    os_version: str | None = None
    mgmt_ip: str | None = None
    h3_index: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class LinkRecord(BaseModel):
    external_id: str
    name: str
    link_type: str
    src_external_id: str
    dst_external_id: str
    capacity_mbps: float | None = None
    length_km: float | None = None
    srlg_group: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class CryptoFinding(BaseModel):
    asset_external_id: str
    protocol: str
    algorithm: str
    key_size_bits: int | None = None
    pqc_status: PqcStatus
    severity: Severity
    remediation: str
    evidence_level: EvidenceLevel = "unknown"
    pqc_deprecated_after: date | None = None
    pqc_disallowed_after: date | None = None
    pqc_reference: str | None = None
    raw_evidence: dict[str, Any] = Field(default_factory=dict)


class AuditFinding(BaseModel):
    rule_id: str
    asset_external_id: str
    category: str
    severity: Severity
    title: str
    description: str
    remediation: str
    evidence_level: EvidenceLevel = "observed"
    evidence: dict[str, Any] = Field(default_factory=dict)


class IpoeEvent(BaseModel):
    event_time: datetime = Field(default_factory=lambda: datetime.now(UTC))
    actor_identity: str
    policy_ref: str
    action_type: str
    target_ref: str | None = None
    outcome: IpoeOutcome
    evidence_hash: str
    details: dict[str, Any] = Field(default_factory=dict)


class AdapterResult(BaseModel):
    adapter_name: str
    adapter_version: str
    assets: list[AssetRecord] = Field(default_factory=list)
    links: list[LinkRecord] = Field(default_factory=list)
    crypto_findings: list[CryptoFinding] = Field(default_factory=list)
    audit_findings: list[AuditFinding] = Field(default_factory=list)
    ipoe_events: list[IpoeEvent] = Field(default_factory=list)