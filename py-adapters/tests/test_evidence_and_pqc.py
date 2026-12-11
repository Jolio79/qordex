"""Regression tests: no invented key sizes, one PQC calendar, no silent loss."""

from __future__ import annotations

import textwrap
from datetime import date
from pathlib import Path

import pytest

from qordex_adapters.cli import read_artifact
from qordex_adapters.pqc import classify_algorithm, load_policy
from qordex_adapters.sdk import (
    AdapterMetadata,
    AdapterRegistry,
    AdapterResult,
    BaseAdapter,
    IpoeEvent,
    ParseContext,
)
from qordex_adapters.storage import MissingDatabaseUrlError, resolve_db_url


def _registry() -> AdapterRegistry:
    reg = AdapterRegistry()
    reg.discover_entrypoints()
    return reg


@pytest.mark.parametrize(
    "algorithm",
    ["RSA-2048", "RSA-3072", "RSA-4096", "ECDSA-P384", "Ed25519", "DH-MODP-3072", "ECDH-P521"],
)
def test_every_classical_size_has_the_same_ir8547_deadlines(algorithm: str) -> None:
    entry = classify_algorithm(algorithm)
    assert entry is not None
    assert entry.deprecated_after == date(2030, 12, 31)
    assert entry.disallowed_after == date(2035, 12, 31)


@pytest.mark.parametrize("algorithm", ["ML-KEM-768", "X25519MLKEM768", "ML-DSA-65"])
def test_post_quantum_algorithms_are_not_flagged(algorithm: str) -> None:
    assert classify_algorithm(algorithm) is None


def test_policy_file_names_its_source() -> None:
    policy = load_policy()
    assert policy["reference"] == "NIST IR 8547"
    assert policy["reference_url"].startswith("https://csrc.nist.gov/")


def test_ssh_key_size_is_not_invented_when_absent() -> None:
    cfg = """
    version 17.9
    service timestamps log datetime msec
    hostname Edge-NoKey
    ip ssh version 2
    line vty 0 4
     transport input ssh
    """
    res = _registry().parse_auto(textwrap.dedent(cfg), ParseContext(filename="nokey.cfg"))
    ssh = [c for c in res.crypto_findings if c.protocol == "SSH"]
    assert len(ssh) == 1
    assert ssh[0].key_size_bits is None
    assert ssh[0].evidence_level == "inferred"
    assert "2048" not in ssh[0].algorithm


def test_ssh_key_size_read_from_config_is_observed() -> None:
    cfg = """
    service timestamps log datetime msec
    hostname Edge-Key
    ip ssh version 2
    crypto key generate rsa modulus 3072
    """
    res = _registry().parse_auto(textwrap.dedent(cfg), ParseContext(filename="key.cfg"))
    ssh = [c for c in res.crypto_findings if c.protocol == "SSH"][0]
    assert ssh.key_size_bits == 3072
    assert ssh.evidence_level == "observed"
    # A bigger RSA key is still quantum-vulnerable on the same calendar.
    assert ssh.pqc_status == "quantum_vulnerable"
    assert ssh.pqc_disallowed_after == date(2035, 12, 31)
    assert ">=2048" not in ssh.remediation


def test_ike_group_is_read_not_assumed() -> None:
    cfg = """
    service timestamps log datetime msec
    hostname Vpn-Edge
    ip ssh version 2
    crypto isakmp policy 10
     encryption aes 256
     authentication pre-share
     group 19
    """
    res = _registry().parse_auto(textwrap.dedent(cfg), ParseContext(filename="vpn.cfg"))
    ike = [c for c in res.crypto_findings if c.protocol.startswith("IPsec")]
    assert len(ike) == 1
    assert ike[0].algorithm == "ECDH-P256"
    assert ike[0].evidence_level == "observed"
    assert ike[0].raw_evidence["authentication"] == "pre-share"


def test_huawei_netconf_does_not_claim_an_algorithm() -> None:
    cfg = """
    sysname Agg-01
    stelnet server enable
    netconf
    """
    res = _registry().parse_auto(textwrap.dedent(cfg), ParseContext(filename="hw.cfg"))
    netconf = [c for c in res.crypto_findings if c.protocol == "NETCONF/SSH"][0]
    assert netconf.pqc_status == "unknown"
    assert netconf.key_size_bits is None


class _SelfLoggingAdapter(BaseAdapter):
    metadata = AdapterMetadata(name="self-logging", version="0.0.1", vendor="Test")

    def can_handle(self, raw_content: str, filename: str | None = None) -> bool:
        return True

    def parse_offline(self, raw_content: str, context: ParseContext) -> AdapterResult:
        return AdapterResult(
            adapter_name="self-logging",
            adapter_version="0.0.1",
            ipoe_events=[
                IpoeEvent(
                    actor_identity="plugin",
                    policy_ref="whatever",
                    action_type="plugin_note",
                    outcome="allowed",
                    evidence_hash="sha256:not-the-input",
                )
            ],
        )


def test_engine_event_is_written_even_when_adapter_logs_its_own() -> None:
    res = _SelfLoggingAdapter().run_offline("payload", ParseContext(actor_identity="me"))
    assert len(res.ipoe_events) == 2
    engine = res.ipoe_events[0]
    assert engine.action_type == "offline_parse"
    assert engine.actor_identity == "me"
    assert engine.details["adapter_events_count"] == 1


def test_no_database_url_means_no_default_password(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("QORDEX_DB_URL", raising=False)
    with pytest.raises(MissingDatabaseUrlError):
        resolve_db_url()
    monkeypatch.setenv("QORDEX_DB_URL", "postgresql://u:p@db/x")
    assert resolve_db_url() == "postgresql://u:p@db/x"


def test_non_utf8_export_keeps_every_byte(tmp_path: Path) -> None:
    f = tmp_path / "legacy.cfg"
    f.write_bytes("hostname R\xe9seau-01\n".encode("latin-1"))
    text, encoding = read_artifact(f)
    assert "Réseau-01" in text
    assert encoding.startswith("latin-1")
