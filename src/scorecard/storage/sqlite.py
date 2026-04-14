"""SQLite storage for scorecard reports."""

from __future__ import annotations

import json
from pathlib import Path

import aiosqlite

from scorecard.models.report import ScorecardReport

_DEFAULT_DB = Path.home() / ".scorecard" / "reports.db"

_CREATE = """
CREATE TABLE IF NOT EXISTS reports (
    report_id TEXT PRIMARY KEY,
    asset_type TEXT NOT NULL,
    identifier TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    config_version TEXT NOT NULL,
    created_at TEXT NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reports_asset
ON reports (asset_type, identifier, created_at DESC);
"""


async def _ensure(path: Path | None = None) -> Path:
    p = path or _DEFAULT_DB
    p.parent.mkdir(parents=True, exist_ok=True)
    async with aiosqlite.connect(str(p)) as db:
        await db.executescript(_CREATE)
    return p


async def save_report(report: ScorecardReport, db_path: Path | None = None) -> None:
    p = await _ensure(db_path)
    async with aiosqlite.connect(str(p)) as db:
        await db.execute(
            "INSERT OR REPLACE INTO reports (report_id, asset_type, identifier, display_name, config_version, created_at, payload) VALUES (?,?,?,?,?,?,?)",
            (report.report_id, report.asset_type.value, report.identifier,
             report.display_name, report.config_version,
             report.created_at.isoformat(), report.model_dump_json()),
        )
        await db.commit()


async def get_report(report_id: str, db_path: Path | None = None) -> ScorecardReport | None:
    p = await _ensure(db_path)
    async with aiosqlite.connect(str(p)) as db:
        cur = await db.execute("SELECT payload FROM reports WHERE report_id = ?", (report_id,))
        row = await cur.fetchone()
        return ScorecardReport.model_validate_json(row[0]) if row else None


async def get_history(asset_type: str, identifier: str, limit: int = 10, db_path: Path | None = None) -> list[ScorecardReport]:
    p = await _ensure(db_path)
    async with aiosqlite.connect(str(p)) as db:
        cur = await db.execute(
            "SELECT payload FROM reports WHERE asset_type=? AND identifier=? ORDER BY created_at DESC LIMIT ?",
            (asset_type, identifier, limit),
        )
        return [ScorecardReport.model_validate_json(r[0]) for r in await cur.fetchall()]
