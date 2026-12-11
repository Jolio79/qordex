"""Unit tests for the Qordex Python Plugin SDK (PL05)."""

from __future__ import annotations

import pytest

from qordex_adapters.plugins.reference import ReferenceManifestAdapter
from qordex_adapters.sdk import (
    AdapterNotFoundError,
    AdapterRegistrationError,
    AdapterRegistry,
    ParseContext,
    compute_sha256,
)

SAMPLE_MANIFEST = """
# QORDEX-MANIFEST
external_id=RTR-TEST-01
hostname=Core-Test-Router
asset_type=router
vendor=ZTE
model=ZXR10 M6000-S 8S Plus
os_version=ZXROS V6.0
mgmt_ip=10.20.0.10
ssh_algo=RSA-2048
telnet_enabled=true
""".strip()


def test_entrypoint_discovery_and_auto_parse() -> None:
    registry = AdapterRegistry()
    loaded = registry.discover_entrypoints()
    assert loaded >= 1

    ctx = ParseContext(
        actor_identity="pytest-auditor",
        policy_ref="ROE-TEST-01",
        filename="zte_sample.manifest",
    )
    result = registry.parse_auto(SAMPLE_MANIFEST, context=ctx)

    assert result.adapter_name == "reference-manifest"
    assert len(result.assets) == 1
    assert result.assets[0].vendor == "ZTE"
    assert len(result.crypto_findings) == 1
    assert result.crypto_findings[0].pqc_status == "quantum_vulnerable"
    assert len(result.audit_findings) == 1
    assert result.audit_findings[0].rule_id == "QDX-NET-001"

    # Verify automatic IPOE evidence hash integrity
    assert len(result.ipoe_events) == 1
    ev = result.ipoe_events[0]
    assert ev.actor_identity == "pytest-auditor"
    assert ev.policy_ref == "ROE-TEST-01"
    assert ev.evidence_hash == compute_sha256(SAMPLE_MANIFEST)


def test_duplicate_registration_rejected_unless_replace() -> None:
    registry = AdapterRegistry()
    registry.register(ReferenceManifestAdapter)

    with pytest.raises(AdapterRegistrationError):
        registry.register(ReferenceManifestAdapter)

    registry.register(ReferenceManifestAdapter, replace=True)
    assert len(registry.list_adapters()) == 1


def test_unknown_artifact_raises_not_found() -> None:
    registry = AdapterRegistry()
    registry.register(ReferenceManifestAdapter)

    with pytest.raises(AdapterNotFoundError):
        registry.parse_auto("unrecognized vendor config text")