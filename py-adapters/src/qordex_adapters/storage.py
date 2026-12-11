"""PostgreSQL / PostGIS persistence layer for Qordex adapter results."""

from __future__ import annotations

import psycopg
from psycopg.types.json import Jsonb

from qordex_adapters.sdk.models import AdapterResult

DEFAULT_DB_URL = "postgresql://qordex:qordex_dev_local@127.0.0.1:5432/qordex"


class PostgresStore:
    """Persists AdapterResult objects into Qordex PostGIS canonical tables."""

    def __init__(self, dsn: str = DEFAULT_DB_URL) -> None:
        self.dsn = dsn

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
                        aid = asset_id_map.get(finding.asset_external_id)
                        if aid is None:
                            continue
                        cur.execute(
                            """
                            INSERT INTO audit_findings (
                                asset_id, rule_id, category, severity,
                                title, description, remediation, evidence
                            )
                            VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                aid,
                                finding.rule_id,
                                finding.category,
                                finding.severity,
                                finding.title,
                                finding.description,
                                finding.remediation,
                                Jsonb(finding.evidence),
                            ),
                        )
                        counts["audit_findings_inserted"] += 1

                    for cf in res.crypto_findings:
                        aid = asset_id_map.get(cf.asset_external_id)
                        if aid is None:
                            continue
                        cur.execute(
                            """
                            INSERT INTO crypto_findings (
                                asset_id, protocol, algorithm, key_size_bits,
                                pqc_status, severity, remediation, raw_evidence
                            )
                            VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                aid,
                                cf.protocol,
                                cf.algorithm,
                                cf.key_size_bits,
                                cf.pqc_status,
                                cf.severity,
                                cf.remediation,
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