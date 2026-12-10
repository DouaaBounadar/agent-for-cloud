"""Classement local des constats par risque, gravité et dérive."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from hashlib import sha256
from math import isfinite
from typing import Any

from core.diff_engine import build_item_key
from core.loader import normalize_finding


_SEVERITY_RANK = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}
_SEVERITY_SCORE = {
    "INFO": 0,
    "LOW": 10,
    "MEDIUM": 35,
    "HIGH": 60,
    "CRITICAL": 80,
}


def _text(value: Any) -> str | None:
    if value is None or isinstance(value, (Mapping, list, tuple, set)):
        return None
    result = str(value).strip()
    return result or None


def _path_value(item: Any, path: str) -> Any:
    if not isinstance(item, Mapping):
        return None
    current: Any = item
    for part in path.split("."):
        if isinstance(current, Mapping):
            current = current.get(part)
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


def _first_text(finding: Mapping[str, Any], paths: Sequence[str]) -> str | None:
    sources = [finding]
    raw = finding.get("raw")
    if isinstance(raw, Mapping):
        sources.append(raw)
    for source in sources:
        for path in paths:
            value = _text(_path_value(source, path))
            if value is not None:
                return value
    return None


def _risk_score(finding: Mapping[str, Any]) -> int | None:
    value = finding.get("risk_score")
    if isinstance(value, bool):
        return None
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    if not isfinite(score) or not 0 <= score <= 100:
        return None
    return int(score)


def _severity(finding: Mapping[str, Any], score: int | None) -> str:
    value = _text(finding.get("severity_level"))
    if value is not None and value.upper() in _SEVERITY_RANK:
        return value.upper()
    if score is not None:
        if score >= 80:
            return "CRITICAL"
        if score >= 60:
            return "HIGH"
        if score >= 35:
            return "MEDIUM"
        if score >= 10:
            return "LOW"
    return "INFO"


def _candidate_identity(
    finding: Mapping[str, Any],
    normalized: Mapping[str, Any],
) -> str:
    supplied_key = _text(finding.get("key") or finding.get("finding_key"))
    base_key = supplied_key or build_item_key(finding)
    check_id = _text(normalized.get("check_id"))
    if check_id is not None and not supplied_key:
        return f"{base_key}|check:{check_id}"
    return base_key


def _candidate_items(findings_or_analysis: Any) -> list[tuple[Mapping[str, Any], str | None]]:
    if isinstance(findings_or_analysis, Mapping):
        if any(
            key in findings_or_analysis
            for key in ("risk_score", "severity_level", "status", "status_code", "resource_id")
        ):
            return [(findings_or_analysis, None)]

        selected_priorities = findings_or_analysis.get("priority_findings")
        if isinstance(selected_priorities, Sequence) and not isinstance(
            selected_priorities, (str, bytes)
        ) and selected_priorities:
            fields = ("priority_findings",)
        else:
            fields = ("priority_items", "drifts", "notable_findings", "findings", "items")

        result: list[tuple[Mapping[str, Any], str | None]] = []
        for field in fields:
            values = findings_or_analysis.get(field, ())
            if not isinstance(values, Sequence) or isinstance(values, (str, bytes)):
                continue
            for value in values:
                if not isinstance(value, Mapping):
                    continue
                change_type = _text(value.get("change_type"))
                candidate = value
                if isinstance(value.get("current"), Mapping):
                    candidate = dict(value["current"])
                    candidate.setdefault("key", value.get("key"))
                    change_type = change_type or "modified"
                elif isinstance(value.get("baseline"), Mapping):
                    candidate = dict(value["baseline"])
                    candidate.setdefault("key", value.get("key"))
                    change_type = change_type or "removed"
                result.append((candidate, change_type))
        if result:
            return result
        if any(key in findings_or_analysis for key in ("added", "removed", "modified")):
            for change_type in ("added", "removed", "modified"):
                values = findings_or_analysis.get(change_type, ())
                if not isinstance(values, Sequence) or isinstance(values, (str, bytes)):
                    continue
                for value in values:
                    if not isinstance(value, Mapping):
                        continue
                    candidate_field = "baseline" if change_type == "removed" else "current"
                    candidate = value.get(candidate_field)
                    if isinstance(candidate, Mapping):
                        entry = dict(candidate)
                        entry.setdefault("key", value.get("key"))
                        result.append((entry, change_type))
            return result
        return []

    if isinstance(findings_or_analysis, Sequence) and not isinstance(
        findings_or_analysis, (str, bytes)
    ):
        return [
            (item, _text(item.get("change_type")))
            for item in findings_or_analysis
            if isinstance(item, Mapping)
        ]
    return []


def _priority_reason(
    finding: Mapping[str, Any],
    score: int | None,
    severity: str,
    is_drifted: bool,
) -> str:
    parts = []
    if is_drifted:
        parts.append("dérive de sécurité confirmée")
    if score is not None:
        parts.append(f"score {score}/100")
    else:
        parts.append("score indisponible")
    parts.append(f"gravité {severity}")
    status = _text(finding.get("status"))
    if status is None:
        status = _text(normalize_finding(finding, 0).get("status"))
    if status is not None and status.upper() in {"FAIL", "WARN"}:
        parts.append(f"contrôle {status.upper()}")

    cis_reference = finding.get("cis_reference")
    if isinstance(cis_reference, Mapping) and cis_reference.get("kind") == "specific":
        matches = cis_reference.get("matches", ())
        if isinstance(matches, Sequence) and not isinstance(matches, (str, bytes)):
            labels = [
                f"{match.get('benchmark')} {match.get('control_id')}".strip()
                for match in matches
                if isinstance(match, Mapping)
                and (match.get("benchmark") or match.get("control_id"))
            ]
            if labels:
                parts.append(f"référence CIS exacte {', '.join(sorted(set(labels)))}")

    nvd_context = finding.get("nvd_context")
    if isinstance(nvd_context, Mapping):
        enriched_cves = nvd_context.get("enriched_cves", ())
        unmatched_cves = nvd_context.get("unmatched_cves", ())
        synthetic_cves = nvd_context.get("synthetic_cves", ())
        if isinstance(enriched_cves, Sequence) and not isinstance(
            enriched_cves, (str, bytes)
        ) and enriched_cves:
            parts.append(
                "CVE présentes dans l'index NVD local : "
                + ", ".join(sorted(str(cve) for cve in enriched_cves))
            )
        elif isinstance(synthetic_cves, Sequence) and not isinstance(
            synthetic_cves, (str, bytes)
        ) and synthetic_cves:
            parts.append(
                "CVE synthétiques de fixture, sans données NVD réelles : "
                + ", ".join(sorted(str(cve) for cve in synthetic_cves))
            )
        elif isinstance(unmatched_cves, Sequence) and not isinstance(
            unmatched_cves, (str, bytes)
        ) and unmatched_cves:
            parts.append("CVE détectée(s), absente(s) de l'index NVD local")
    return "; ".join(parts) + "."


def _build_alerts(
    priority_items: Sequence[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    alerts = []
    for fallback_priority, item in enumerate(priority_items, start=1):
        severity = _severity(item, _risk_score(item))
        is_drifted = item.get("is_drifted") is True
        if severity not in {"CRITICAL", "HIGH"} and not is_drifted:
            continue

        key = _text(item.get("key")) or f"priority:{fallback_priority}"
        change_type = _text(item.get("change_type"))
        is_new = is_drifted and change_type == "added"
        alert_type = (
            "new_security_drift"
            if is_new
            else "security_drift"
            if is_drifted
            else "high_risk_finding"
        )
        title = _first_text(item, ("title", "check_id", "service")) or "Constat prioritaire"
        action_required = (
            "Confirmer le changement, l'exposition et le propriétaire avant de "
            "soumettre une correction au processus de changement."
            if is_drifted
            else "Confirmer la portée et l'exposition, puis faire examiner le "
            "constat par le propriétaire de la ressource."
        )
        alerts.append(
            {
                "alert_id": sha256(key.encode("utf-8")).hexdigest()[:16],
                "alert_type": alert_type,
                "priority": item.get("priority", fallback_priority),
                "severity_level": severity,
                "risk_score": _risk_score(item),
                "title": title,
                "service": _text(item.get("service")) or "unknown",
                "resource_id": _text(item.get("resource_id")),
                "status": _text(item.get("status")),
                "change_type": change_type,
                "is_drifted": is_drifted,
                "is_new": is_new,
                "reason": _priority_reason(
                    item,
                    _risk_score(item),
                    severity,
                    is_drifted,
                ),
                "action_required": action_required,
            }
        )

    summary = {
        "total": len(alerts),
        "critical": sum(item["severity_level"] == "CRITICAL" for item in alerts),
        "high": sum(item["severity_level"] == "HIGH" for item in alerts),
        "drifts": sum(item["is_drifted"] for item in alerts),
        "new_drifts": sum(item["is_new"] for item in alerts),
    }
    return alerts, summary


def run_evaluateur(findings_or_analysis: Any) -> dict[str, Any]:
    """Trie les constats et dérives, du plus urgent au moins urgent."""
    candidates = _candidate_items(findings_or_analysis)
    unique: dict[str, dict[str, Any]] = {}

    for candidate, change_type in candidates:
        normalized = normalize_finding(candidate, 0)
        key = _candidate_identity(candidate, normalized)
        score = _risk_score(candidate)
        severity = _severity(candidate, score)
        is_drifted = candidate.get("is_drifted") is True
        status = _text(normalized.get("status"))
        item = {
            "key": key,
            "change_type": change_type or _text(candidate.get("change_type")),
            "resource_id": _text(normalized.get("resource_id")),
            "name": _first_text(
                candidate,
                (
                    "name",
                    "resource_name",
                    "resources.0.name",
                    "resource.name",
                ),
            ),
            "title": _first_text(
                candidate,
                ("title", "finding_info.title", "message", "status_detail"),
            ),
            "service": _text(normalized.get("service")) or "unknown",
            "region": _text(normalized.get("region")),
            "check_id": _text(normalized.get("check_id")),
            "status": status,
            "risk_score": score,
            "severity_level": severity,
            "is_drifted": is_drifted,
            "cis_reference": candidate.get("cis_reference"),
            "nvd_context": candidate.get("nvd_context"),
        }
        item["priority_reason"] = _priority_reason(item, score, severity, is_drifted)
        previous = unique.get(key)
        item_urgency = (
            score if score is not None else _SEVERITY_SCORE[severity],
            _SEVERITY_RANK[severity],
            is_drifted,
        )
        previous_urgency = (
            previous["risk_score"]
            if previous is not None and previous["risk_score"] is not None
            else (
                _SEVERITY_SCORE[previous["severity_level"]]
                if previous is not None
                else -1
            ),
            _SEVERITY_RANK[previous["severity_level"]] if previous is not None else -1,
            previous["is_drifted"] if previous is not None else False,
        )
        if previous is None or item_urgency > previous_urgency:
            unique[key] = item

    ordered = sorted(
        unique.values(),
        key=lambda item: (
            -(
                item["risk_score"]
                if item["risk_score"] is not None
                else _SEVERITY_SCORE[item["severity_level"]]
            ),
            -_SEVERITY_RANK[item["severity_level"]],
            not item["is_drifted"],
            str(item["key"]).casefold(),
            str(item["title"] or "").casefold(),
        ),
    )
    severity_counts = {severity: 0 for severity in _SEVERITY_RANK}
    for item in ordered:
        severity_counts[item["severity_level"]] += 1

    priority_items = []
    for index, item in enumerate(ordered, start=1):
        priority_item = dict(item)
        priority_item["priority"] = index
        priority_items.append(priority_item)

    alerts, alert_summary = _build_alerts(priority_items)
    return {
        "total_items": len(priority_items),
        "drifted_count": sum(1 for item in priority_items if item["is_drifted"]),
        "severity_counts": severity_counts,
        "priority_items": priority_items,
        "alert_summary": alert_summary,
        "alerts": alerts,
    }