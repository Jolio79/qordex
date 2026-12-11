"""Tests for Qordex offline audit CLI and JSON/Markdown report exports (PL07)."""

from __future__ import annotations

import json
from pathlib import Path

from qordex_adapters.cli import main, run_audit_path

SYNTH_CONFIG_DIR = Path(__file__).resolve().parents[2] / "data" / "synthetic" / "configs"


def test_cli_scans_synthetic_directory_and_writes_reports(tmp_path: Path) -> None:
    json_out = tmp_path / "audit_report.json"
    md_out = tmp_path / "audit_report.md"

    exit_code = main(
        [
            str(SYNTH_CONFIG_DIR),
            "--actor",
            "pytest-cli",
            "--policy",
            "ROE-PL07-TEST",
            "--json-out",
            str(json_out),
            "--md-out",
            str(md_out),
        ]
    )

    assert exit_code == 0
    assert json_out.exists()
    assert md_out.exists()

    payload = json.loads(json_out.read_text(encoding="utf-8"))
    summary = payload["summary"]
    assert summary["files_scanned"] == 4
    assert summary["files_skipped"] == 0
    assert summary["assets_count"] == 4
    assert summary["audit_findings_count"] >= 16
    assert summary["pqc_vulnerable_count"] >= 4

    md_text = md_out.read_text(encoding="utf-8")
    assert "# Qordex Offline Infrastructure & PQC Audit Report" in md_text
    assert "QDX-NET-001" in md_text
    assert "IPOE Chain of Custody" in md_text
    assert "sha256:" in md_text


def test_unrecognized_file_is_gracefully_skipped(tmp_path: Path) -> None:
    unknown_file = tmp_path / "mystery.txt"
    unknown_file.write_text("just some unrelated plain text", encoding="utf-8")

    report = run_audit_path(tmp_path)
    assert report.summary.files_scanned == 0
    assert report.summary.files_skipped == 1
    assert report.skipped[0].filename == "mystery.txt"