"""Synthèse locale et déterministe des changements et constats notables."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from copy import deepcopy
from typing import Any

from core.diff_engine import build_item_key, compute_item_signature
from core.enrichers import extract_nvd_context, get_cis_reference
from core.loader import normalize_finding


_CHANGE_TYPES = ("added", "removed", "modified")
_SEVERITY_RANK = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def _mapping_value(mapping: Mapping[str, Any], key: str) -> Any:
    if key in mapping:
        return mapping[key]
    normalized_key = key.casefold()
    for candidate, value in mapping.items():
        if isinstance(candidate, str) and candidate.casefold() == normalized_key:
            return value
    return None


def _path_value(item: Any, path: str) -> Any:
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


def _text(value: Any) -> str | None:
    if value is None or isinstance(value, (Mapping, list, tuple, set)):
        return None
    result = str(value).strip()
    return result or None


def _first_text(item: Mapping[str, Any], paths: Sequence[str]) -> str | None:
    sources = [item]
    raw = item.get("raw")
    if isinstance(raw, Mapping):
        sources.append(raw)
    for source in sources:
        for path in paths:
            result = _text(_path_value(source, path))
            if result is not None:
                return result
    return None


def _score(finding: Mapping[str, Any]) -> int | None:
    value = finding.get("risk_score")
    if isinstance(value, bool):
        return None
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    if not 0 <= score <= 100:
        return None
    return int(score)


def _severity(finding: Mapping[str, Any]) -> str:
    value = _text(finding.get("severity_level"))
    if value is not None and value.upper() in _SEVERITY_RANK:
        return value.upper()
    score = _score(finding)
    if score is None:
        return "INFO"
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    if score >= 10:
        return "LOW"
    return "INFO"


def _status_rank(finding: Mapping[str, Any]) -> int:
    normalized = normalize_finding(finding, 0)
    status = _text(normalized.get("status"))
    return {"PASS": 0, "WARN": 1, "FAIL": 2}.get(status.upper() if status else "", -1)


def _cis_family(reference: Any) -> str | None:
    if not isinstance(reference, Mapping):
        return None
    for key in ("service", "family", "cis_family"):
        family = _text(reference.get(key))
        if family is not None:
            return family.casefold()
    return None


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple, set)):
        return []
    return sorted({text for item in value if (text := _text(item)) is not None})


def _finding_summary(
    finding: Mapping[str, Any],
    key: str,
    change_type: str | None = None,
    is_drifted: bool = False,
) -> dict[str, Any]:
    normalized = normalize_finding(finding, 0)
    cis_reference = finding.get("cis_reference")
    if not isinstance(cis_reference, Mapping):
        cis_reference = get_cis_reference(finding)
    cis_reference_copy = deepcopy(dict(cis_reference)) if isinstance(cis_reference, Mapping) else None

    nvd_context = finding.get("nvd_context")
    if not isinstance(nvd_context, Mapping):
        nvd_context = extract_nvd_context(finding)
    nvd_summary = {
        "detected_cves": _string_list(
            nvd_context.get("detected_cves", nvd_context.get("cves", []))
        ),
        "enriched_cves": _string_list(nvd_context.get("enriched_cves", [])),
        "unmatched_cves": _string_list(nvd_context.get("unmatched_cves", [])),
        "incomplete_cves": _string_list(nvd_context.get("incomplete_cves", [])),
        "synthetic_cves": _string_list(nvd_context.get("synthetic_cves", [])),
    }

    summary: dict[str, Any] = {
        "key": key,
        "change_type": change_type,
        "resource_id": _text(normalized.get("resource_id")),
        "name": _first_text(
            finding,
            (
                "resource_name",
                "resources.0.name",
                "resource.name",
                "resources.0.data.metadata.name",
                "resources.0.data.metadata.user",
                "name",
            ),
        ),
        "title": _first_text(
            finding,
            ("finding_info.title", "title", "message", "status_detail"),
        ),
        "service": _text(normalized.get("service")) or "unknown",
        "region": _text(normalized.get("region")),
        "check_id": _text(normalized.get("check_id")),
        "status": _text(normalized.get("status")),
        "risk_score": _score(finding),
        "severity_level": _severity(finding),
        "is_drifted": is_drifted or finding.get("is_drifted") is True,
        "cis_reference": cis_reference_copy,
        "cis_family": _cis_family(cis_reference),
        "nvd_context": nvd_summary,
    }
    return summary


def _entries(diff_result: Mapping[str, Any], change_type: str) -> list[Mapping[str, Any]]:
    entries = diff_result.get(change_type, ())
    if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)):
        return []
    return [entry for entry in entries if isinstance(entry, Mapping)]


def _enriched_index(
    enriched_findings: Sequence[Mapping[str, Any]] | None,
) -> dict[str, list[Mapping[str, Any]]]:
    indexed: dict[str, list[Mapping[str, Any]]] = {}
    if enriched_findings is None:
        return indexed
    for finding in enriched_findings:
        if isinstance(finding, Mapping):
            normalized = normalize_finding(finding, 0)
            keys = [build_item_key(finding)]
            resource_id = _text(normalized.get("resource_id"))
            check_id = _text(normalized.get("check_id"))
            if resource_id is not None or check_id is not None:
                keys.append(f"resource:{resource_id or ''}|check:{check_id or ''}")
            for key in set(keys):
                indexed.setdefault(key, []).append(finding)
    for values in indexed.values():
        values.sort(
            key=lambda finding: (
                _text(normalize_finding(finding, 0).get("check_id")) or "",
                compute_item_signature(finding),
            )
        )
    return indexed


def _match_enriched(
    finding: Mapping[str, Any],
    key: str,
    enriched_index: Mapping[str, Sequence[Mapping[str, Any]]],
) -> Mapping[str, Any] | None:
    candidates = enriched_index.get(key, ())
    if not candidates:
        candidates = enriched_index.get(build_item_key(finding), ())
    normalized = normalize_finding(finding, 0)
    if not candidates:
        resource_id = _text(normalized.get("resource_id"))
        check_id = _text(normalized.get("check_id"))
        if resource_id is not None or check_id is not None:
            alias = f"resource:{resource_id or ''}|check:{check_id or ''}"
            candidates = enriched_index.get(alias, ())
    if not candidates:
        return None
    check_id = _text(normalized.get("check_id"))
    if check_id is not None:
        for candidate in candidates:
            candidate_check_id = _text(normalize_finding(candidate, 0).get("check_id"))
            if candidate_check_id == check_id:
                return candidate
    return candidates[0]


def _is_notable(finding: Mapping[str, Any], summary: Mapping[str, Any]) -> bool:
    status = _text(summary.get("status"))
    nvd = summary.get("nvd_context", {})
    has_cve = isinstance(nvd, Mapping) and bool(nvd.get("detected_cves"))
    return (
        (_score(finding) or 0) > 0
        or _SEVERITY_RANK.get(str(summary.get("severity_level")), 0)
        >= _SEVERITY_RANK["MEDIUM"]
        or (status is not None and status.upper() in {"FAIL", "WARN"})
        or has_cve
    )


def _is_drifted(
    change_type: str,
    baseline: Mapping[str, Any] | None,
    current: Mapping[str, Any],
    enriched: Mapping[str, Any] | None,
) -> bool:
    if current.get("is_drifted") is True or (enriched is not None and enriched.get("is_drifted") is True):
        return True
    current_score = _score(enriched or current)
    if change_type == "added":
        status = _text(normalize_finding(current, 0).get("status"))
        return (current_score or 0) > 0 or (status is not None and status.upper() in {"FAIL", "WARN"})
    if change_type != "modified" or baseline is None:
        return False

    baseline_score = _score(baseline)
    if current_score is not None and baseline_score is not None:
        if current_score > baseline_score:
            return True
        if current_score < baseline_score:
            return False
    return _status_rank(current) > _status_rank(baseline)


def _group_counts() -> dict[str, int]:
    return {"added": 0, "removed": 0, "modified": 0, "drifts": 0, "notable": 0}


def _merge_priority(
    items: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for item in items:
        key = _text(item.get("key"))
        if key is None:
            continue
        previous = merged.get(key)
        if previous is None:
            merged[key] = dict(item)
            continue
        previous_score = previous.get("risk_score")
        current_score = item.get("risk_score")
        if isinstance(current_score, int) and (
            not isinstance(previous_score, int) or current_score > previous_score
        ):
            previous.update(item)
        previous["is_drifted"] = bool(previous.get("is_drifted")) or bool(
            item.get("is_drifted")
        )
        if previous.get("change_type") is None and item.get("change_type") is not None:
            previous["change_type"] = item["change_type"]
    return sorted(
        merged.values(),
        key=lambda item: (
            -int(item.get("risk_score") or 0),
            -_SEVERITY_RANK.get(str(item.get("severity_level")), 0),
            not bool(item.get("is_drifted")),
            str(item.get("key", "")).casefold(),
        ),
    )


def run_analyste(
    diff_result: Mapping[str, Any] | None = None,
    enriched_findings: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Résume les changements, dérives à risque et constats notables.

    Les références CIS déjà fournies sont conservées sans créer de numéro de
    contrôle. Les CVE sont résumées depuis ``nvd_context`` ou détectées hors ligne.
    """
    diff = diff_result if isinstance(diff_result, Mapping) else {}
    changes = {change_type: _entries(diff, change_type) for change_type in _CHANGE_TYPES}
    change_counts = {change_type: len(changes[change_type]) for change_type in _CHANGE_TYPES}
    enriched_index = _enriched_index(enriched_findings)

    by_service: dict[str, dict[str, int]] = {}
    by_cis_family: dict[str, dict[str, int]] = {}
    drift_summaries: list[dict[str, Any]] = []
    modification_summaries: list[dict[str, Any]] = []
    notable_summaries: list[dict[str, Any]] = []
    priority_candidates: list[Mapping[str, Any]] = []
    changed_keys: set[str] = set()

    for change_type in _CHANGE_TYPES:
        for entry in changes[change_type]:
            key = _text(entry.get("key"))
            source_field = "baseline" if change_type == "removed" else "current"
            source = entry.get(source_field)
            if not isinstance(source, Mapping):
                continue
            if key is None:
                key = build_item_key(source)
            enriched = (
                _match_enriched(source, key, enriched_index)
                if change_type != "removed"
                else None
            )
            finding = enriched or source
            baseline = entry.get("baseline")
            baseline_finding = baseline if isinstance(baseline, Mapping) else None
            drifted = _is_drifted(
                change_type,
                baseline_finding,
                source,
                enriched,
            )
            summary = _finding_summary(finding, key, change_type, drifted)
            notable = _is_notable(finding, summary)
            summary["is_notable"] = notable
            changed_keys.add(key)

            service = str(summary["service"])
            service_counts = by_service.setdefault(service, _group_counts())
            service_counts[change_type] += 1
            family = _cis_family(summary.get("cis_reference"))
            if family is not None:
                family_counts = by_cis_family.setdefault(family, _group_counts())
                family_counts[change_type] += 1

            if drifted:
                drift_summaries.append(summary)
                service_counts["drifts"] += 1
                if family is not None:
                    by_cis_family[family]["drifts"] += 1
                priority_candidates.append(summary)
            if notable:
                service_counts["notable"] += 1
                if family is not None:
                    by_cis_family[family]["notable"] += 1
                notable_summaries.append(summary)
                priority_candidates.append(summary)
            if change_type == "modified":
                modification_summaries.append(summary)

    if enriched_findings is not None:
        for finding in enriched_findings:
            if not isinstance(finding, Mapping):
                continue
            key = build_item_key(finding)
            summary = _finding_summary(finding, key)
            if not _is_notable(finding, summary):
                continue
            summary["is_notable"] = True
            notable_summaries.append(summary)
            if key not in changed_keys:
                service_counts = by_service.setdefault(
                    str(summary["service"]), _group_counts()
                )
                service_counts["notable"] += 1
                family = summary.get("cis_family")
                if isinstance(family, str):
                    by_cis_family.setdefault(family, _group_counts())["notable"] += 1
            priority_candidates.append(summary)

    drifts = _merge_priority(drift_summaries)
    modifications = sorted(
        modification_summaries,
        key=lambda item: (str(item["key"]).casefold(), str(item["key"])),
    )
    notable_findings = _merge_priority(notable_summaries)
    priority_findings = _merge_priority(priority_candidates)

    return {
        "total_changes": sum(change_counts.values()),
        "change_counts": change_counts,
        "modified_keys": sorted(
            {
                str(item["key"])
                for item in modifications
            }
        ),
        "drifts": drifts,
        "modifications": modifications,
        "notable_findings": notable_findings,
        "priority_findings": priority_findings,
        "by_cis_family": {
            key: by_cis_family[key]
            for key in sorted(by_cis_family)
        },
        "by_service": {
            key: by_service[key]
            for key in sorted(by_service)
        },
    }