"""Comparaison déterministe d'états d'audit JSON, entièrement locale."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any


_IDENTIFIER_PATHS = (
    "finding_uid",
    "id",
    "uid",
    "arn",
    "resource_id",
    "check_id",
    "finding_info.finding_uid",
    "finding_info.uid",
    "finding_info.id",
    "resources.0.uid",
    "resources.0.id",
    "resources.0.arn",
    "resources.0.resource_id",
    "Resources.0.Id",
    "resource.uid",
    "resource.id",
    "resource.arn",
    "resource.resource_id",
    "finding.uid",
    "finding.id",
    "raw.finding_uid",
    "raw.id",
    "raw.uid",
    "raw.arn",
    "raw.resource_id",
    "raw.check_id",
    "raw.resources.0.uid",
    "raw.resources.0.id",
    "raw.resources.0.arn",
    "raw.finding_info.uid",
)


def _mapping_value(mapping: Mapping[str, Any], key: str) -> Any:
    """Recherche une clé de mapping sans tenir compte de la casse."""
    if key in mapping:
        return mapping[key]
    normalized_key = key.casefold()
    for candidate, value in mapping.items():
        if isinstance(candidate, str) and candidate.casefold() == normalized_key:
            return value
    return None


def _path_value(item: Any, path: str) -> Any:
    """Résout un chemin pointé qui peut traverser des objets et des listes."""
    if not isinstance(item, Mapping):
        return None

    direct_value = _mapping_value(item, path)
    if direct_value is not None:
        return direct_value

    current: Any = item
    for part in path.split("."):
        if isinstance(current, Mapping):
            current = _mapping_value(current, part)
        elif isinstance(current, (list, tuple)) and part.isdigit():
            index = int(part)
            if index >= len(current):
                return None
            current = current[index]
        else:
            return None
        if current is None:
            return None
    return current


def _canonical_json(item: Any) -> str:
    """Sérialise une valeur avec un ordre de clés et un encodage stables."""
    return json.dumps(
        item,
        sort_keys=True,
        ensure_ascii=False,
        default=str,
        separators=(",", ":"),
    )


def compute_item_signature(item: Any) -> str:
    """Calcule l'empreinte SHA-256 de la représentation canonique d'un élément."""
    canonical_item = _canonical_json(item).encode("utf-8")
    return hashlib.sha256(canonical_item).hexdigest()


def build_item_key(item: Any) -> str:
    """Construit une clé d'identité à partir des identifiants connus ou du contenu.

    Les identifiants sont recherchés par ordre de priorité. Si aucun n'est
    présent, l'empreinte de l'élément fournit une clé stable indépendante de sa
    position dans le scan.
    """
    for path in _IDENTIFIER_PATHS:
        value = _path_value(item, path)
        if value is None or value == "" or isinstance(value, (Mapping, list, tuple)):
            continue
        return f"{path}:{_canonical_json(value)}"

    return f"fallback:{compute_item_signature(item)}"


def _group_by_key(items: Sequence[Any]) -> dict[str, list[Any]]:
    """Regroupe les éléments par clé, en conservant les éventuels doublons."""
    grouped: dict[str, list[Any]] = {}
    for item in items:
        grouped.setdefault(build_item_key(item), []).append(item)
    for group in grouped.values():
        group.sort(key=compute_item_signature)
    return grouped


def _group_by_signature(items: Sequence[Any]) -> dict[str, list[Any]]:
    """Regroupe des éléments d'une même clé selon leur état canonique."""
    grouped: dict[str, list[Any]] = {}
    for item in items:
        grouped.setdefault(compute_item_signature(item), []).append(item)
    return grouped


def compute_diff(
    baseline_items: Sequence[Any],
    current_items: Sequence[Any],
) -> dict[str, list[dict[str, Any]]]:
    """Compare deux scans et retourne les éléments ajoutés, retirés ou modifiés.

    Les résultats sont triés par clé et par signature pour ne pas dépendre de
    l'ordre des éléments dans les fichiers source. Les entrées ayant une même
    clé sont conservées et appariées de façon déterministe.
    """
    baseline_by_key = _group_by_key(baseline_items)
    current_by_key = _group_by_key(current_items)

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    modified: list[dict[str, Any]] = []

    all_keys = sorted(set(baseline_by_key) | set(current_by_key))
    for key in all_keys:
        baseline_by_signature = _group_by_signature(baseline_by_key.get(key, []))
        current_by_signature = _group_by_signature(current_by_key.get(key, []))

        # Les états identiques sont appariés en premier, y compris les doublons.
        for signature in sorted(set(baseline_by_signature) & set(current_by_signature)):
            exact_matches = min(
                len(baseline_by_signature[signature]),
                len(current_by_signature[signature]),
            )
            del baseline_by_signature[signature][:exact_matches]
            del current_by_signature[signature][:exact_matches]

        remaining_baseline = [
            item
            for signature in sorted(baseline_by_signature)
            for item in baseline_by_signature[signature]
        ]
        remaining_current = [
            item
            for signature in sorted(current_by_signature)
            for item in current_by_signature[signature]
        ]
        paired_count = min(len(remaining_baseline), len(remaining_current))

        for index in range(paired_count):
            modified.append(
                {
                    "key": key,
                    "baseline": remaining_baseline[index],
                    "current": remaining_current[index],
                }
            )
        for item in remaining_baseline[paired_count:]:
            removed.append({"key": key, "baseline": item})
        for item in remaining_current[paired_count:]:
            added.append({"key": key, "current": item})

    return {"added": added, "removed": removed, "modified": modified}


def summarize_diff(diff_result: Mapping[str, Sequence[Mapping[str, Any]]]) -> dict[str, Any]:
    """Retourne les compteurs de changements et les clés modifiées."""
    added_count = len(diff_result.get("added", ()))
    removed_count = len(diff_result.get("removed", ()))
    modified_entries = diff_result.get("modified", ())
    modified_count = len(modified_entries)

    return {
        "added_count": added_count,
        "removed_count": removed_count,
        "modified_count": modified_count,
        "total_changes": added_count + removed_count + modified_count,
        "modified_keys": sorted(
            {
                str(entry["key"])
                for entry in modified_entries
                if "key" in entry
            }
        ),
    }