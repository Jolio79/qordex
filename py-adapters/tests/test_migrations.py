"""Migration discovery and planning (no database needed)."""

from __future__ import annotations

from pathlib import Path

import pytest

from qordex_adapters.migrate import DEFAULT_DIR, MigrationError, discover, plan


def test_repository_migrations_are_ordered_and_named() -> None:
    migs = discover(DEFAULT_DIR)
    assert [m.version for m in migs][:4] == ["0001", "0002", "0003", "0004"]
    assert "CREATE EXTENSION IF NOT EXISTS h3" in migs[3].sql
    assert not migs[0].sql.startswith("﻿")


def test_plan_skips_applied_and_baselined(tmp_path: Path) -> None:
    for name in ("0001_a.sql", "0002_b.sql", "0003_c.sql"):
        (tmp_path / name).write_text("SELECT 1;", encoding="utf-8")
    migs = discover(tmp_path)
    todo = plan(migs, {"0001": migs[0].checksum, "0002": "baseline"})
    assert [m.name for m in todo] == ["0003_c.sql"]


def test_edited_migration_is_refused(tmp_path: Path) -> None:
    (tmp_path / "0001_a.sql").write_text("SELECT 2;", encoding="utf-8")
    migs = discover(tmp_path)
    with pytest.raises(MigrationError, match="edited"):
        plan(migs, {"0001": "0" * 64})


def test_bad_file_name_is_refused(tmp_path: Path) -> None:
    (tmp_path / "1_schema.sql").write_text("SELECT 1;", encoding="utf-8")
    with pytest.raises(MigrationError):
        discover(tmp_path)
