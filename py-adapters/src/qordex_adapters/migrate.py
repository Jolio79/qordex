"""Versioned SQL migrations for the Qordex database (qordex-migrate).

docker-entrypoint-initdb.d only runs on an empty volume, so any schema change
made after the first start never reached an existing database. This runner
applies infra/migrations/NNNN_*.sql in order, once each, records them in
schema_migrations with a checksum, and refuses to continue if an applied file
was edited afterwards.

It uses psycopg, already a dependency, so it adds nothing to install.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from qordex_adapters.storage import MissingDatabaseUrlError, resolve_db_url

MIGRATION_RE = re.compile(r"^(\d{4})_[a-z0-9_]+\.sql$")
LOCK_KEY = 0x51D0_0001  # pg_advisory_lock key: one migrator at a time
DEFAULT_DIR = Path(__file__).resolve().parents[3] / "infra" / "migrations"


class MigrationError(RuntimeError):
    """Raised when migrations are inconsistent with what the database recorded."""


@dataclass(frozen=True)
class Migration:
    version: str
    name: str
    sql: str
    checksum: str


def discover(directory: Path) -> list[Migration]:
    """Return migrations sorted by version; reject gaps in naming and duplicates."""
    found: dict[str, Migration] = {}
    for path in sorted(directory.glob("*.sql")):
        m = MIGRATION_RE.match(path.name)
        if not m:
            raise MigrationError(f"Unexpected file name in {directory}: {path.name}")
        version = m.group(1)
        if version in found:
            raise MigrationError(f"Two migrations share version {version}")
        sql = path.read_bytes().decode("utf-8-sig")
        checksum = hashlib.sha256(sql.encode("utf-8")).hexdigest()
        found[version] = Migration(version, path.name, sql, checksum)
    return [found[v] for v in sorted(found)]


def plan(migrations: list[Migration], applied: dict[str, str]) -> list[Migration]:
    """Return what is left to apply; fail if an applied file changed or disappeared."""
    by_version = {m.version: m for m in migrations}
    for version, checksum in applied.items():
        mig = by_version.get(version)
        if mig is None:
            raise MigrationError(f"Database has migration {version}, which is missing here")
        if checksum != "baseline" and checksum != mig.checksum:
            raise MigrationError(
                f"{mig.name} was edited after it was applied: add a new migration instead"
            )
    return [m for m in migrations if m.version not in applied]


def run(db_url: str, directory: Path, *, baseline: str | None, dry_run: bool) -> list[str]:
    import psycopg

    migrations = discover(directory)
    with psycopg.connect(db_url, autocommit=True) as conn:
        conn.execute("SELECT pg_advisory_lock(%s)", (LOCK_KEY,))
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version     TEXT PRIMARY KEY,
                    name        TEXT NOT NULL,
                    checksum    TEXT NOT NULL,
                    applied_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
                """
            )
            rows = conn.execute("SELECT version, checksum FROM schema_migrations").fetchall()
            applied = {str(v): str(c) for v, c in rows}

            if baseline is not None:
                if applied:
                    raise MigrationError("--baseline is only for a database with no history")
                for mig in migrations:
                    if mig.version <= baseline:
                        conn.execute(
                            "INSERT INTO schema_migrations (version, name, checksum) "
                            "VALUES (%s, %s, 'baseline')",
                            (mig.version, mig.name),
                        )
                        applied[mig.version] = "baseline"

            todo = plan(migrations, applied)
            done: list[str] = []
            for mig in todo:
                if dry_run:
                    done.append(mig.name)
                    continue
                with conn.transaction():
                    conn.execute(mig.sql)
                    conn.execute(
                        "INSERT INTO schema_migrations (version, name, checksum) "
                        "VALUES (%s, %s, %s)",
                        (mig.version, mig.name, mig.checksum),
                    )
                done.append(mig.name)
            return done
        finally:
            conn.execute("SELECT pg_advisory_unlock(%s)", (LOCK_KEY,))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="qordex-migrate", description="Apply Qordex SQL migrations in order."
    )
    parser.add_argument("--db-url", default=None, help="Defaults to $QORDEX_DB_URL.")
    parser.add_argument("--dir", type=Path, default=DEFAULT_DIR, help="Migrations folder.")
    parser.add_argument(
        "--baseline",
        default=None,
        metavar="VERSION",
        help="Mark migrations up to VERSION as already applied (database created by the "
        "old init scripts: use --baseline 0003).",
    )
    parser.add_argument("--dry-run", action="store_true", help="List what would run.")
    args = parser.parse_args(argv)
    try:
        url = resolve_db_url(args.db_url)
        done = run(url, args.dir, baseline=args.baseline, dry_run=args.dry_run)
    except (MissingDatabaseUrlError, MigrationError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    verb = "Would apply" if args.dry_run else "Applied"
    print(f"{verb} {len(done)} migration(s): {', '.join(done) or 'none, up to date'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
