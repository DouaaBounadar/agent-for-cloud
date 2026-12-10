"""Historique local des scans et comparaisons dans une base SQLite."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime, timezone
from os import PathLike
from pathlib import Path
from typing import Any

from .diff_engine import build_item_key, compute_diff, compute_item_signature, summarize_diff
from .loader import normalize_finding, summarize_findings


_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL UNIQUE,
    scanned_at TEXT NOT NULL,
    source_label TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    finding_count INTEGER NOT NULL CHECK (finding_count >= 0),
    resource_count INTEGER NOT NULL CHECK (resource_count >= 0)
);

CREATE TABLE IF NOT EXISTS scan_findings (
    scan_id TEXT NOT NULL,
    finding_index INTEGER NOT NULL CHECK (finding_index >= 0),
    item_key TEXT NOT NULL,
    signature TEXT NOT NULL,
    normalized_json TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    PRIMARY KEY (scan_id, finding_index),
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scan_findings_key
    ON scan_findings(scan_id, item_key);

CREATE TABLE IF NOT EXISTS scan_comparisons (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    comparison_id TEXT NOT NULL UNIQUE,
    baseline_scan_id TEXT NOT NULL,
    current_scan_id TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    diff_json TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    FOREIGN KEY (baseline_scan_id) REFERENCES scans(scan_id),
    FOREIGN KEY (current_scan_id) REFERENCES scans(scan_id)
);
"""

_SCAN_COLUMNS = (
    "scan_id, scanned_at, source_label, fingerprint, finding_count, resource_count"
)


def _database_path(db_path: str | PathLike[str]) -> Path:
    """Résout le chemin de base et crée son dossier parent si nécessaire."""
    path = Path(db_path).expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


@contextmanager
def _connection(db_path: str | PathLike[str]) -> Iterator[sqlite3.Connection]:
    path = _database_path(db_path)
    connection = sqlite3.connect(path, timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        connection.executescript(_SCHEMA)
        yield connection
    finally:
        connection.close()


def _json_text(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        default=str,
        separators=(",", ":"),
    )


def _scan_fingerprint(items: Sequence[Any]) -> str:
    """Hache les signatures triées ; l'ordre du fichier ne change pas l'empreinte."""
    signatures = sorted(compute_item_signature(item) for item in items)
    payload = json.dumps(signatures, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def initialize_history_db(db_path: str | PathLike[str]) -> Path:
    """Crée le schéma SQLite local et retourne le chemin résolu de la base."""
    path = _database_path(db_path)
    with _connection(path):
        pass
    return path


def record_scan(
    db_path: str | PathLike[str],
    findings: Sequence[Any],
    source_label: str | None = None,
) -> dict[str, Any]:
    """Enregistre un scan et le compare au scan le plus récemment enregistré.

    Le scan et sa comparaison éventuelle sont insérés dans une même transaction.
    Les constats bruts sont conservés pour permettre de recalculer un diff.
    """
    if isinstance(findings, (str, bytes)):
        raise TypeError("findings doit être une séquence de constats, pas du texte.")
    items = list(findings)
    if source_label is None:
        label = "local"
    elif not source_label.strip():
        raise ValueError("source_label ne peut pas être vide.")
    else:
        label = source_label.strip()

    normalized_findings = [
        normalize_finding(item, index)
        for index, item in enumerate(items)
    ]
    resource_count = summarize_findings(normalized_findings)["unique_resources"]
    fingerprint = _scan_fingerprint(items)
    scan_id = uuid.uuid4().hex
    scanned_at = datetime.now(timezone.utc).isoformat(timespec="microseconds")

    comparison: dict[str, Any] | None = None
    previous_scan_id: str | None = None

    with _connection(db_path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            previous = connection.execute(
                "SELECT scan_id FROM scans ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            if previous is not None:
                previous_scan_id = str(previous["scan_id"])
                previous_items = [
                    json.loads(row["raw_json"])
                    for row in connection.execute(
                        """
                        SELECT raw_json FROM scan_findings
                        WHERE scan_id = ? ORDER BY finding_index
                        """,
                        (previous_scan_id,),
                    )
                ]
                diff_result = compute_diff(previous_items, items)
                diff_summary = summarize_diff(diff_result)

            connection.execute(
                """
                INSERT INTO scans (
                    scan_id, scanned_at, source_label, fingerprint,
                    finding_count, resource_count
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    scanned_at,
                    label,
                    fingerprint,
                    len(items),
                    resource_count,
                ),
            )

            finding_rows = []
            for index, (item, normalized) in enumerate(
                zip(items, normalized_findings)
            ):
                normalized_without_raw = {
                    key: value for key, value in normalized.items() if key != "raw"
                }
                finding_rows.append(
                    (
                        scan_id,
                        index,
                        build_item_key(item),
                        compute_item_signature(item),
                        _json_text(normalized_without_raw),
                        _json_text(item),
                    )
                )
            connection.executemany(
                """
                INSERT INTO scan_findings (
                    scan_id, finding_index, item_key, signature,
                    normalized_json, raw_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                finding_rows,
            )

            if previous_scan_id is not None:
                comparison_id = uuid.uuid4().hex
                comparison = {
                    "comparison_id": comparison_id,
                    "baseline_scan_id": previous_scan_id,
                    "current_scan_id": scan_id,
                    "created_at": scanned_at,
                    "diff_result": diff_result,
                    "diff_summary": diff_summary,
                }
                connection.execute(
                    """
                    INSERT INTO scan_comparisons (
                        comparison_id, baseline_scan_id, current_scan_id,
                        created_at, diff_json, summary_json
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        comparison_id,
                        previous_scan_id,
                        scan_id,
                        scanned_at,
                        _json_text(diff_result),
                        _json_text(diff_summary),
                    ),
                )
            connection.commit()
        except Exception:
            connection.rollback()
            raise

    return {
        "scan": {
            "scan_id": scan_id,
            "scanned_at": scanned_at,
            "source_label": label,
            "fingerprint": fingerprint,
            "finding_count": len(items),
            "resource_count": resource_count,
        },
        "previous_scan_id": previous_scan_id,
        "comparison": comparison,
    }


def load_scan(
    db_path: str | PathLike[str],
    scan_id: str,
) -> dict[str, Any] | None:
    """Recharge les métadonnées et constats bruts/normalisés d'un scan stocké."""
    with _connection(db_path) as connection:
        scan = connection.execute(
            f"SELECT {_SCAN_COLUMNS} FROM scans WHERE scan_id = ?",
            (scan_id,),
        ).fetchone()
        if scan is None:
            return None

        findings = [
            {
                "index": int(row["finding_index"]),
                "key": str(row["item_key"]),
                "signature": str(row["signature"]),
                "normalized": json.loads(row["normalized_json"]),
                "raw": json.loads(row["raw_json"]),
            }
            for row in connection.execute(
                """
                SELECT finding_index, item_key, signature, normalized_json, raw_json
                FROM scan_findings
                WHERE scan_id = ?
                ORDER BY finding_index
                """,
                (scan_id,),
            )
        ]
    result = dict(scan)
    result["findings"] = findings
    return result


def list_scans(
    db_path: str | PathLike[str],
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Retourne les métadonnées des scans, du plus récent au plus ancien."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("limit doit être un entier strictement positif.")
    with _connection(db_path) as connection:
        rows = connection.execute(
            f"SELECT {_SCAN_COLUMNS} FROM scans ORDER BY sequence DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def list_comparisons(
    db_path: str | PathLike[str],
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Retourne l'historique des comparaisons, du plus récent au plus ancien."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("limit doit être un entier strictement positif.")
    with _connection(db_path) as connection:
        rows = connection.execute(
            """
            SELECT comparison_id, baseline_scan_id, current_scan_id, created_at,
                   diff_json, summary_json
            FROM scan_comparisons
            ORDER BY sequence DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [
        {
            "comparison_id": str(row["comparison_id"]),
            "baseline_scan_id": str(row["baseline_scan_id"]),
            "current_scan_id": str(row["current_scan_id"]),
            "created_at": str(row["created_at"]),
            "diff_result": json.loads(row["diff_json"]),
            "diff_summary": json.loads(row["summary_json"]),
        }
        for row in rows
    ]
