"""Single source of truth for post-quantum deadlines.

Every adapter used to write its own remediation text, with advice such as
"upgrade to >=2048-bit keys", which suggests that a bigger RSA key is a
post-quantum answer. It is not: NIST IR 8547 deprecates RSA, ECDSA, EdDSA,
DH and ECDH of every size after 2030 and disallows them after 2035. The dates
and targets live in ``policy.json`` so they can be reviewed and updated in one
place, with their source.
"""

from __future__ import annotations

import json
import re
from datetime import date
from functools import lru_cache
from importlib import resources
from typing import Any

from pydantic import BaseModel

from qordex_adapters.sdk.models import CryptoFinding, EvidenceLevel, Severity


class PqcPolicyEntry(BaseModel):
    family: str
    kind: str
    deprecated_after: date
    disallowed_after: date
    classical_min_bits: int
    target: str
    reference: str


@lru_cache(maxsize=1)
def load_policy() -> dict[str, Any]:
    raw = resources.files("qordex_adapters.pqc").joinpath("policy.json").read_text("utf-8")
    data: dict[str, Any] = json.loads(raw)
    return data


_FAMILY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ECDH", re.compile(r"\b(ECDH|X25519|X448|ECP-?\d+|GROUP ?(19|20|21))\b", re.I)),
    ("EDDSA", re.compile(r"\b(ED25519|ED448|EDDSA)\b", re.I)),
    ("ECDSA", re.compile(r"\b(ECDSA|P-?256|P-?384|P-?521)\b", re.I)),
    ("DSA", re.compile(r"\bDSA\b", re.I)),
    ("DH", re.compile(r"\b(DH|DIFFIE|MODP|GROUP ?\d+)\b", re.I)),
    ("RSA", re.compile(r"\bRSA", re.I)),
)


def classify_algorithm(algorithm: str) -> PqcPolicyEntry | None:
    """Return the IR 8547 entry for a quantum-vulnerable algorithm, or None."""
    if re.search(r"ML-?KEM|ML-?DSA|SLH-?DSA|KYBER|DILITHIUM", algorithm, re.I):
        return None
    policy = load_policy()
    for family, pattern in _FAMILY_PATTERNS:
        if pattern.search(algorithm):
            fam = policy["families"][family]
            return PqcPolicyEntry(
                family=family,
                kind=fam["kind"],
                deprecated_after=date.fromisoformat(fam["deprecated_after"]),
                disallowed_after=date.fromisoformat(fam["disallowed_after"]),
                classical_min_bits=fam["classical_min_bits"],
                target=policy["targets"][fam["kind"]],
                reference=policy["reference"],
            )
    return None


def quantum_vulnerable_finding(
    *,
    asset_external_id: str,
    protocol: str,
    algorithm: str,
    key_size_bits: int | None,
    evidence_level: EvidenceLevel,
    raw_evidence: dict[str, Any],
    severity: Severity | None = None,
) -> CryptoFinding:
    """Build a CryptoFinding whose deadlines and remediation come from the policy file."""
    entry = classify_algorithm(algorithm)
    if entry is None:
        raise ValueError(f"{algorithm!r} is not a known quantum-vulnerable family")

    below_classical_min = key_size_bits is not None and key_size_bits < entry.classical_min_bits
    if severity is None:
        severity = "critical" if below_classical_min else "high"

    steps: list[str] = []
    if below_classical_min:
        steps.append(
            f"{key_size_bits}-bit key is already below the classical minimum "
            f"({entry.classical_min_bits} bits): replace it now."
        )
    steps.append(
        f"{entry.family} is quantum-vulnerable at every key size: deprecated after "
        f"{entry.deprecated_after.isoformat()}, disallowed after "
        f"{entry.disallowed_after.isoformat()} ({entry.reference}). "
        f"Plan the move to {entry.target}."
    )
    if evidence_level != "observed":
        steps.append("Value not read in the artifact: confirm it on the device.")

    return CryptoFinding(
        asset_external_id=asset_external_id,
        protocol=protocol,
        algorithm=algorithm,
        key_size_bits=key_size_bits,
        pqc_status="quantum_vulnerable",
        severity=severity,
        remediation=" ".join(steps),
        evidence_level=evidence_level,
        pqc_deprecated_after=entry.deprecated_after,
        pqc_disallowed_after=entry.disallowed_after,
        pqc_reference=entry.reference,
        raw_evidence=raw_evidence,
    )
