"""Command-line interface for Qordex offline multi-vendor audits (PL07)."""

from __future__ import annotations

import argparse
import os
from collections.abc import Sequence
from pathlib import Path

from qordex_adapters.reporting import (
    AuditRunReport,
    SkippedFile,
    build_report,
    write_reports,
)
from qordex_adapters.sdk import AdapterNotFoundError, AdapterRegistry, AdapterResult, ParseContext
from qordex_adapters.storage import DEFAULT_DB_URL, PostgresStore

SUPPORTED_SUFFIXES = {".cfg", ".conf", ".txt", ".rsc", ".manifest"}


def collect_target_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        return sorted(
            p
            for p in target.rglob("*")
            if p.is_file() and p.suffix.lower() in SUPPORTED_SUFFIXES
        )
    raise FileNotFoundError(f"Target path does not exist: {target}")


def run_audit_path(
    target: Path,
    *,
    actor_identity: str = "qordex-cli-local",
    policy_ref: str = "ROE-OFFLINE-DEFAULT",
    registry: AdapterRegistry | None = None,
) -> AuditRunReport:
    reg = registry
    if reg is None:
        reg = AdapterRegistry()
        reg.discover_entrypoints()

    files = collect_target_files(target)
    results: list[AdapterResult] = []
    skipped: list[SkippedFile] = []

    for filepath in files:
        raw = filepath.read_text(encoding="utf-8", errors="ignore")
        ctx = ParseContext(
            actor_identity=actor_identity,
            policy_ref=policy_ref,
            filename=filepath.name,
        )
        try:
            results.append(reg.parse_auto(raw, context=ctx))
        except AdapterNotFoundError as exc:
            skipped.append(SkippedFile(filename=filepath.name, reason=str(exc)))

    return build_report(
        actor_identity=actor_identity,
        policy_ref=policy_ref,
        target_path=str(target),
        results=results,
        skipped=skipped,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qordex-audit",
        description="Run Qordex offline multi-vendor security & PQC audits.",
    )
    parser.add_argument(
        "target",
        type=Path,
        help="Path to a configuration file or directory of offline exports.",
    )
    parser.add_argument(
        "--actor",
        default="qordex-cli-local",
        help="Actor identity recorded in IPOE audit logs.",
    )
    parser.add_argument(
        "--policy",
        default="ROE-OFFLINE-DEFAULT",
        help="Rules of Engagement / policy reference recorded in IPOE logs.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional output path for the canonical JSON audit report.",
    )
    parser.add_argument(
        "--md-out",
        type=Path,
        default=None,
        help="Optional output path for the executive Markdown audit report.",
    )
    parser.add_argument(
        "--persist",
        action="store_true",
        help="Persist audited assets, findings, CBOM and IPOE events to PostGIS.",
    )
    parser.add_argument(
        "--db-url",
        default=os.getenv("QORDEX_DB_URL", DEFAULT_DB_URL),
        help="PostgreSQL connection URL (used only with --persist).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = run_audit_path(
        args.target,
        actor_identity=args.actor,
        policy_ref=args.policy,
    )
    write_reports(report, json_out=args.json_out, md_out=args.md_out)

    s = report.summary
    print(
        f"Qordex Audit Complete | files={s.files_scanned} skipped={s.files_skipped} "
        f"assets={s.assets_count} findings={s.audit_findings_count} "
        f"(critical={s.findings_by_severity.get('critical', 0)}, "
        f"high={s.findings_by_severity.get('high', 0)}) "
        f"pqc_vulnerable={s.pqc_vulnerable_count}"
    )

    if args.persist:
        store = PostgresStore(dsn=args.db_url)
        db_stats = store.save_results(report.results)
        print(f"PostGIS Persistence OK | {db_stats}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())