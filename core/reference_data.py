"""Chargement et validation des référentiels locaux CIS et NVD."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]
REFERENCE_DIR = PROJECT_ROOT / "data" / "references"
DEFAULT_CIS_REFERENCE_PATH = REFERENCE_DIR / "cis_benchmark.json"
DEFAULT_NVD_INDEX_PATH = REFERENCE_DIR / "nvd_index.json"

_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_VALID_SEVERITIES = {"INFO", "LOW", "MEDIUM", "MODERATE", "HIGH", "CRITICAL"}


def _read_document(path: str | Path | None, default_path: Path, label: str) -> dict[str, Any]:
    reference_path = Path(path).expanduser() if path is not None else default_path
    try:
        document = json.loads(reference_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Référentiel {label} JSON invalide : {reference_path}") from exc
    if not isinstance(document, dict):
        raise ValueError(f"Le référentiel {label} doit contenir un objet JSON.")
    return document


def load_cis_reference(path: str | Path | None = None) -> dict[str, Any]:
    """Charge le catalogue CIS local et construit un index par identifiant de règle."""
    document = _read_document(path, DEFAULT_CIS_REFERENCE_PATH, "CIS")
    metadata = document.get("metadata")
    controls = document.get("controls")
    if not isinstance(metadata, Mapping) or not isinstance(controls, list):
        raise ValueError("Le référentiel CIS doit fournir metadata et controls.")

    rules: dict[str, dict[str, Any]] = {}
    for control in controls:
        if not isinstance(control, Mapping):
            raise ValueError("Chaque contrôle CIS doit être un objet JSON.")
        required = ("benchmark", "control_id", "title", "description", "service")
        if any(not isinstance(control.get(key), str) or not control[key].strip() for key in required):
            raise ValueError("Un contrôle CIS ne contient pas tous ses champs requis.")
        severity = str(control.get("base_severity", "INFO")).upper()
        if severity not in _VALID_SEVERITIES:
            raise ValueError(f"Gravité CIS invalide : {severity}.")
        adjustment = control.get("risk_adjustment", 0)
        if isinstance(adjustment, bool) or not isinstance(adjustment, int) or adjustment < 0:
            raise ValueError("risk_adjustment CIS doit être un entier positif ou nul.")
        rule_ids = control.get("rule_ids")
        if not isinstance(rule_ids, list) or not rule_ids or not all(
            isinstance(rule_id, str) and rule_id.strip() for rule_id in rule_ids
        ):
            raise ValueError("Chaque contrôle CIS doit contenir au moins un rule_id.")

        entry = {
            "kind": "specific",
            "benchmark": control["benchmark"],
            "benchmark_version": control.get("benchmark_version"),
            "control_id": control["control_id"],
            "matches": [
                {
                    "benchmark": control.get(
                        "benchmark_id",
                        f"CIS-{control.get('benchmark_version', '')}".rstrip("-"),
                    ),
                    "control_id": control["control_id"],
                }
            ],
            "title": control["title"],
            "description": control["description"],
            "service": control["service"],
            "base_severity": severity,
            "risk_adjustment": adjustment,
            "source": "local_cis_reference",
            "catalog_version": metadata.get("catalog_version"),
        }
        for rule_id in rule_ids:
            rules[rule_id.casefold()] = dict(entry)

    return {
        "metadata": dict(metadata),
        "controls": controls,
        "rules": rules,
    }


def load_nvd_index(path: str | Path | None = None) -> dict[str, Any]:
    """Charge l'index NVD hors ligne sans compléter les entrées absentes."""
    document = _read_document(path, DEFAULT_NVD_INDEX_PATH, "NVD")
    metadata = document.get("metadata")
    entries = document.get("entries")
    if not isinstance(metadata, Mapping) or not isinstance(entries, Mapping):
        raise ValueError("L'index NVD doit fournir metadata et entries.")

    normalized_entries: dict[str, dict[str, Any]] = {}
    for cve_id, entry in entries.items():
        if not isinstance(cve_id, str) or not _CVE_PATTERN.fullmatch(cve_id):
            raise ValueError(f"Identifiant CVE invalide dans l'index NVD : {cve_id!r}.")
        if not isinstance(entry, Mapping):
            raise ValueError(f"L'entrée {cve_id} de l'index NVD doit être un objet.")
        normalized_entries[cve_id.upper()] = dict(entry)

    return {
        "metadata": dict(metadata),
        "entries": normalized_entries,
    }
