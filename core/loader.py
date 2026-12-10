"""Chargement et normalisation locale de résultats d'audit cloud au format JSON."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from os import PathLike
from pathlib import Path
from typing import Any, Union


_FINDING_COLLECTION_KEYS = ("findings", "results", "data", "items")


def load_scan_json(file_path: Union[str, PathLike[str]]) -> list[Any]:
    """Charge des résultats JSON et les retourne sous forme de liste d'éléments.

    Les formats acceptés sont une liste, un objet enveloppant une liste sous une
    clé courante, ou un objet unique. Cette fonction n'effectue aucun appel AWS.

    Raises:
        FileNotFoundError: si le fichier n'existe pas.
        ValueError: si le JSON est invalide ou sa structure racine non prise en charge.
    """
    path = Path(file_path)
    try:
        with path.open("r", encoding="utf-8") as scan_file:
            payload = json.load(scan_file)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Fichier JSON introuvable : {path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"JSON invalide dans {path} (ligne {exc.lineno}, colonne {exc.colno}) : "
            f"{exc.msg}"
        ) from exc
    except UnicodeDecodeError as exc:
        raise ValueError(f"Le fichier {path} n'est pas encodé en UTF-8 valide.") from exc

    if isinstance(payload, list):
        return payload

    if isinstance(payload, dict):
        for key in _FINDING_COLLECTION_KEYS:
            if key not in payload:
                continue
            collection = payload[key]
            if isinstance(collection, list):
                return collection
            if isinstance(collection, dict):
                return [collection]
            raise ValueError(
                f"La clé '{key}' dans {path} doit contenir une liste ou un objet."
            )
        return [payload]

    raise ValueError(
        f"Structure JSON non prise en charge dans {path} : "
        "la racine doit être une liste ou un objet."
    )


def _mapping_value(mapping: Mapping[str, Any], key: str) -> Any:
    """Recherche une clé sans tenir compte de la casse."""
    if key in mapping:
        return mapping[key]
    normalized_key = key.casefold()
    for candidate, value in mapping.items():
        if isinstance(candidate, str) and candidate.casefold() == normalized_key:
            return value
    return None


def _path_value(item: Any, path: str) -> Any:
    """Résout un chemin pointé, y compris les indices de listes."""
    if not isinstance(item, Mapping):
        return None

    # Certains exports fournissent les chemins imbriqués sous forme de clés.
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


def _first_value(item: Any, paths: Sequence[str]) -> Any:
    """Retourne la première valeur trouvée qui n'est ni absente ni vide."""
    for path in paths:
        value = _path_value(item, path)
        if value is not None and value != "":
            return value
    return None


def normalize_finding(item: Any, index: int) -> dict[str, Any]:
    """Normalise un résultat d'audit sans supposer sa structure exacte.

    Les valeurs absentes sont représentées par ``None`` et l'élément d'origine
    est toujours conservé dans ``raw``.
    """
    resource_id = _first_value(
        item,
        (
            "resource_id",
            "resource_uid",
            "resources.0.uid",
            "resources.0.id",
            "Resources.0.Id",
            "finding_info.resource_id",
            "finding_info.uid",
            "resource.uid",
            "resource.id",
            "resource",
            "uid",
            "id",
        ),
    )
    if isinstance(resource_id, Mapping):
        resource_id = _first_value(resource_id, ("uid", "id", "arn", "name"))

    service = _first_value(
        item,
        (
            "service",
            "service_name",
            "service.name",
            "resources.0.group.name",
            "resource.group.name",
            "product",
            "product_name",
        ),
    )
    if isinstance(service, Mapping):
        service = _first_value(service, ("name", "service", "product"))

    region = _first_value(
        item,
        (
            "region",
            "aws_region",
            "region_name",
            "resources.0.region",
            "Resources.0.Region",
            "resource.region",
        ),
    )
    if isinstance(region, Mapping):
        region = _first_value(region, ("name", "region", "id"))

    return {
        "index": index,
        "resource_id": resource_id,
        "service": service,
        "region": region,
        "check_id": _first_value(
            item,
            (
                "check_id",
                "checkId",
                "rule_id",
                "control_id",
                "metadata.event_code",
                "generator_id",
                "GeneratorId",
                "finding_info.check_id",
                "finding_info.uid",
            ),
        ),
        "status": _first_value(
            item,
            (
                "status_code",
                "compliance.status",
                "Compliance.Status",
                "status",
                "state",
            ),
        ),
        "raw": item,
    }


def _summary_values(findings: Sequence[Mapping[str, Any]], field: str) -> list[str]:
    """Construit une liste triée de valeurs présentes pour un champ."""
    values = {
        str(value)
        for finding in findings
        if (value := finding.get(field)) is not None and value != ""
    }
    return sorted(values)


def summarize_findings(findings: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Produit un résumé compact des résultats normalisés."""
    resources = {
        str(resource_id)
        for finding in findings
        if (resource_id := finding.get("resource_id")) is not None
        and resource_id != ""
    }

    sample_keys: list[str] = []
    if findings:
        raw = findings[0].get("raw")
        if isinstance(raw, Mapping):
            sample_keys = sorted(str(key) for key in raw.keys())

    return {
        "total_items": len(findings),
        "unique_resources": len(resources),
        "services": _summary_values(findings, "service"),
        "regions": _summary_values(findings, "region"),
        "sample_keys": sample_keys,
    }