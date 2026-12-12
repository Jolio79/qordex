"""Multi-vendor offline parser tests for Qordex PL06."""

from __future__ import annotations

from pathlib import Path

import pytest

from qordex_adapters.sdk import AdapterRegistry, ParseContext

SYNTH_CONFIG_DIR = Path(__file__).resolve().parents[2] / "data" / "synthetic" / "configs"


def _build_registry() -> AdapterRegistry:
    registry = AdapterRegistry()
    registry.discover_entrypoints()
    return registry


def test_all_five_adapters_discovered_via_entrypoints() -> None:
    registry = _build_registry()
    names = {meta.name for meta in registry.list_adapters()}
    assert {
        "reference-manifest",
        "cisco-ios",
        "huawei-vrp",
        "mikrotik-routeros",
        "zte-zxros",
    }.issubset(names)


@pytest.mark.parametrize(
    ("filename", "expected_adapter", "expected_vendor", "expected_ip", "min_findings"),
    [
        ("cisco_core_rtr.cfg", "cisco-ios", "Cisco", "10.20.0.10", 5),
        ("huawei_agg_ne40e.cfg", "huawei-vrp", "Huawei", "10.20.0.20", 4),
        ("mikrotik_edge_ccr.rsc", "mikrotik-routeros", "MikroTik", "10.20.0.30", 4),
        ("zte_pe_m6000s.cfg", "zte-zxros", "ZTE", "10.20.0.40", 3),
    ],
)
def test_auto_detect_and_audit_synthetic_configs(
    filename: str,
    expected_adapter: str,
    expected_vendor: str,
    expected_ip: str,
    min_findings: int,
) -> None:
    registry = _build_registry()
    raw = (SYNTH_CONFIG_DIR / filename).read_text(encoding="utf-8")
    ctx = ParseContext(actor_identity="pytest-pl06", policy_ref="ROE-SYNTH-06", filename=filename)

    result = registry.parse_auto(raw, context=ctx)

    assert result.adapter_name == expected_adapter
    assert len(result.assets) == 1
    assert result.assets[0].vendor == expected_vendor
    assert result.assets[0].mgmt_ip == expected_ip
    assert len(result.audit_findings) >= min_findings
    assert any(f.rule_id == "QDX-NET-001" for f in result.audit_findings)
    assert len(result.crypto_findings) >= 1
    assert any(c.pqc_status == "quantum_vulnerable" for c in result.crypto_findings)
    assert all(c.pqc_status in ("quantum_vulnerable", "unknown") for c in result.crypto_findings)
    assert len(result.ipoe_events) == 1
    assert result.ipoe_events[0].evidence_hash.startswith("sha256:")


def test_hardened_cisco_config_has_no_critical_findings() -> None:
    hardened = """
    version 17.12
    service timestamps log datetime msec
    service password-encryption
    hostname Hardened-Edge-01
    interface Loopback0
     ip address 10.20.99.1 255.255.255.255
    no ip http server
    ip ssh version 2
    line vty 0 4
     transport input ssh
    """.strip()
    registry = _build_registry()
    result = registry.parse_auto(hardened, context=ParseContext(filename="hardened.cfg"))

    assert result.adapter_name == "cisco-ios"
    assert not any(f.severity == "critical" for f in result.audit_findings)
    assert len(result.audit_findings) == 0