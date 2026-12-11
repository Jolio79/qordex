"""PostgreSQL / PostGIS persistence layer for Qordex adapter results."""

from __future__ import annotations

import os

import psycopg
from psycopg.rows import TupleRow
from psycopg.types.json import Jsonb

from qordex_adapters.sdk.models import AdapterResult

DB_URL_ENV = "QORDEX_DB_URL"


class MissingDatabaseUrlError(RuntimeError):
    """Raised when no connection URL is configured. No password lives in the code."""


class OrphanFindingError(LookupError):
    """Raised when a finding points to an asset that exists neither in the run nor in the DB."""


def resolve_db_url(explicit: str | None = None) -> str:
    """Return the connection URL from the argument or the QORDEX_DB_URL variable."""
    url = explicit or os.environ.get(DB_URL_ENV)
    if not url:
        raise MissingDatabaseUrlError(
            f"No database URL: pass --db-url or set {DB_URL_ENV} "
            "(see infra/.env.example). There is no built-in default password."
        )
    return url


class PostgresStore:
    """Persists AdapterResult objects into Qordex PostGIS canonical tables."""

    def __init__(self, dsn: str | None = None) -> None:
        self.dsn = resolve_db_url(dsn)

    @staticmethod
    def _asset_id(cur: psycopg.Cursor[TupleRow], cache: dict[str, str], ext_id: str) -> str:
        """Find an asset in this run, then in the database; never drop a finding silently."""
        if ext_id in cache:
            return cache[ext_id]
        cur.execute("SELECT id::text FROM assets WHERE external_id = %s", (ext_id,))
        row = cur.fetchone()
        if row is None:
            raise OrphanFindingError(
                f"Finding references unknown asset '{ext_id}': nothing was written "
                "for this run (transaction rolled back)."
            )
        cache[ext_id] = str(row[0])
        return cache[ext_id]

    def save_results(self, results: list[AdapterResult]) -> dict[str, int]:
        counts = {
            "assets_upserted": 0,
            "audit_findings_inserted": 0,
            "crypto_findings_inserted": 0,
            "ipoe_events_inserted": 0,
        }

        with psycopg.connect(self.dsn) as conn:
            with conn.cursor() as cur:
                for res in results:
                    asset_id_map: dict[str, str] = {}

                    for asset in res.assets:
                        cur.execute(
                            """
                            INSERT INTO assets (
                                external_id, name, asset_type, vendor, model,
                                os_version, mgmt_ip, h3_index, metadata
                            )
                            VALUES (
                                %s, %s, %s, %s, %s,
                                %s, %s::inet, %s, %s
                            )
                            ON CONFLICT (external_id) DO UPDATE SET
                                name = EXCLUDED.name,
                                vendor = COALESCE(EXCLUDED.vendor, assets.vendor),
                                model = COALESCE(EXCLUDED.model, assets.model),
                                os_version = COALESCE(EXCLUDED.os_version, assets.os_version),
                                mgmt_ip = COALESCE(EXCLUDED.mgmt_ip, assets.mgmt_ip),
                                metadata = assets.metadata || EXCLUDED.metadata,
                                updated_at = NOW()
                            RETURNING id::text
                            """,
                            (
                                asset.external_id,
                                asset.name,
                                asset.asset_type,
                                asset.vendor,
                                asset.model,
                                asset.os_version,
                                asset.mgmt_ip,
                                asset.h3_index,
                                Jsonb(asset.metadata),
                            ),
                        )
                        row = cur.fetchone()
                        if row is not None:
                            asset_id_map[asset.external_id] = str(row[0])
                            counts["assets_upserted"] += 1

                    for finding in res.audit_findings:
                        aid = self._asset_id(cur, asset_id_map, finding.asset_external_id)
                        cur.execute(
                            """
                            INSERT INTO audit_findings (
                                asset_id, rule_id, category, severity,
                                title, description, remediation, evidence_level, evidence
                            )
                            VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                aid,
                                finding.rule_id,
                                finding.category,
                                finding.severity,
                                finding.title,
                                finding.description,
                                finding.remediation,
                                finding.evidence_level,
                                Jsonb(finding.evidence),
                            ),
                        )
                        counts["audit_findings_inserted"] += 1

                    for cf in res.crypto_findings:
                        aid = self._asset_id(cur, asset_id_map, cf.asset_external_id)
                        cur.execute(
                            """
                            INSERT INTO crypto_findings (
                                asset_id, protocol, algorithm, key_size_bits,
                                pqc_status, severity, remediation, evidence_level,
                                pqc_deprecated_after, pqc_disallowed_after, pqc_reference,
                                raw_evidence
                            )
                            VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                aid,
                                cf.protocol,
                                cf.algorithm,
                                cf.key_size_bits,
                                cf.pqc_status,
                                cf.severity,
                                cf.remediation,
                                cf.evidence_level,
                                cf.pqc_deprecated_after,
                                cf.pqc_disallowed_after,
                                cf.pqc_reference,
                                Jsonb(cf.raw_evidence),
                            ),
                        )
                        counts["crypto_findings_inserted"] += 1

                    for ev in res.ipoe_events:
                        cur.execute(
                            """
                            INSERT INTO ipoe_audit_log (
                                event_time, actor_identity, policy_ref,
                                action_type, target_ref, outcome,
                                evidence_hash, details
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                ev.event_time,
                                ev.actor_identity,
                                ev.policy_ref,
                                ev.action_type,
                                ev.target_ref,
                                ev.outcome,
                                ev.evidence_hash,
                                Jsonb(ev.details),
                            ),
                        )
                        counts["ipoe_events_inserted"] += 1
            conn.commit()
        return counts