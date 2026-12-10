"""Enrichissement déterministe de constats d'audit AWS, sans accès réseau."""

from __future__ import annotations

import json
import re
from collections.abc import Collection, Mapping, Sequence
from typing import Any

from .diff_engine import build_item_key, compute_item_signature
from .loader import _mapping_value, _path_value, normalize_finding


_CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CIS_BENCHMARK_PATTERN = re.compile(r"^CIS-\d+(?:\.\d+)*$", re.IGNORECASE)
_IDENTIFIER_PATHS = (
    "finding_uid",
    "finding_info.finding_uid",
    "finding_info.uid",
    "metadata.event_code",
    "event_code",
    "id",
    "uid",
    "arn",
    "resource_id",
    "check_id",
    "rule_id",
    "control_id",
    "raw.finding_uid",
    "raw.finding_info.uid",
    "raw.id",
    "raw.uid",
    "raw.arn",
    "raw.resource_id",
    "raw.check_id",
    "raw.resources.0.uid",
)
_CIS_REFERENCES = {
    "iam": "gestion des identités et des accès IAM",
    "s3": "sécurité du stockage Amazon S3",
    "ec2": "sécurité des ressources Amazon EC2",
    "rds": "sécurité des bases Amazon RDS",
    "kms": "gestion des clés AWS KMS",
    "cloudtrail": "journalisation AWS CloudTrail",
}
_SERVICE_WEIGHTS = {
    "iam": 5,
    "s3": 5,
    "ec2": 3,
    "rds": 3,
    "kms": 3,
    "cloudtrail": 3,
}
_NVD_SEVERITY_WEIGHTS = {
    "CRITICAL": 40,
    "HIGH": 30,
    "MEDIUM": 20,
    "MODERATE": 20,
    "LOW": 10,
}


def _finding_text(finding: Any) -> str:
    """Aplatie la structure pour rechercher titres, identifiants et mots-clés."""
    if isinstance(finding, str):
        return finding.casefold()
    return json.dumps(
        finding,
        ensure_ascii=False,
        default=str,
    ).casefold()


def _service_name(finding: Mapping[str, Any]) -> str:
    """Réutilise l'extraction de service partagée du chargeur JSON."""
    service = normalize_finding(finding, 0).get("service")
    if service is not None and str(service).strip():
        return str(service).strip().casefold()
    resource_type = _path_value(finding, "resources.0.type")
    if resource_type is None:
        resource_type = _path_value(finding, "raw.resources.0.type")
    return str(resource_type or "").strip().casefold()


def _service_family(service: str) -> str | None:
    """Normalise les noms usuels AWS sans déduire un service d'un mot vague."""
    compact = re.sub(r"[^a-z0-9]", "", service.casefold())
    aliases = {
        "iam": ("iam", "awsiam", "amazoniam"),
        "s3": ("s3", "awss3", "amazons3", "amazonsimplestorageservice"),
        "ec2": ("ec2", "awsec2", "amazonec2"),
        "rds": ("rds", "awsrds", "amazonrds"),
        "kms": ("kms", "awskms", "amazonkms"),
        "cloudtrail": ("cloudtrail", "awscloudtrail", "amazoncloudtrail"),
    }
    for family, family_aliases in aliases.items():
        if compact in family_aliases or compact.startswith(family_aliases[1:]):
            return family
    return None


def _control_text(finding: Mapping[str, Any]) -> str:
    """Construit un texte ciblé à partir des champs descriptifs du constat."""
    paths = (
        "check_id",
        "rule_id",
        "control_id",
        "metadata.event_code",
        "finding_info.title",
        "finding_info.desc",
        "title",
        "message",
        "status_detail",
        "description",
        "risk_details",
        "resources.0.type",
    )
    parts = [
        json.dumps(value, ensure_ascii=False, default=str)
        for path in paths
        if (value := _path_value(finding, path)) is not None
    ]
    return " ".join(parts).casefold()


def _flatten_control_ids(value: Any) -> list[str]:
    """Convertit uniquement les identifiants de contrôle explicitement fournis."""
    if isinstance(value, (str, int)) and not isinstance(value, bool):
        text = str(value).strip()
        return [text] if text else []
    if isinstance(value, (list, tuple)):
        return [
            control_id
            for item in value
            for control_id in _flatten_control_ids(item)
        ]
    if isinstance(value, Mapping):
        identifiers: list[str] = []
        for key in ("control_id", "control", "id", "controls", "references"):
            nested = _mapping_value(value, key)
            if nested is not None:
                identifiers.extend(_flatten_control_ids(nested))
        return identifiers
    return []


def _explicit_cis_reference(finding: Mapping[str, Any]) -> dict[str, Any] | None:
    """Construit une référence précise uniquement depuis des métadonnées fournies."""
    existing = _path_value(finding, "cis_reference")
    if isinstance(existing, Mapping) and existing:
        reference = dict(existing)
        reference.setdefault("kind", "specific")
        reference.setdefault("source", "finding.cis_reference")
        return reference

    for path in (
        "unmapped.compliance",
        "compliance",
        "raw.unmapped.compliance",
    ):
        compliance = _path_value(finding, path)
        if not isinstance(compliance, Mapping):
            continue
        matches: list[dict[str, str]] = []
        for benchmark, control_values in compliance.items():
            if not isinstance(benchmark, str) or not _CIS_BENCHMARK_PATTERN.fullmatch(
                benchmark
            ):
                continue
            matches.extend(
                {"benchmark": benchmark.upper(), "control_id": control_id}
                for control_id in _flatten_control_ids(control_values)
            )
        if matches:
            unique_matches = {
                (match["benchmark"], match["control_id"]): match
                for match in matches
            }
            return {
                "kind": "specific",
                "source": path,
                "matches": [
                    unique_matches[key] for key in sorted(unique_matches)
                ],
            }

    direct_ids = []
    for path in ("cis_control_id", "cis_controls"):
        direct_ids.extend(_flatten_control_ids(_path_value(finding, path)))
    if direct_ids:
        return {
            "kind": "specific",
            "source": "finding.cis_control_id",
            "matches": [{"control_id": value} for value in sorted(set(direct_ids))],
        }
    return None


def _cis_family(finding: Mapping[str, Any]) -> str | None:
    """Identifie d'abord le service, puis utilise des indices de contrôle précis."""
    family = _service_family(_service_name(finding))
    if family is not None:
        return family

    control_text = _control_text(finding)
    control_hints = (
        (r"\biam\b|\bidentity and access management\b|\bmfa\b|\bmulti-factor\b|\broot user\b", "iam"),
        (r"\bs3\b|\bs3 bucket\b|\bbucket public access\b", "s3"),
        (r"\brds\b|\bamazon relational database service\b", "rds"),
        (r"\bec2\b|\bsecurity group\b", "ec2"),
        (r"\bkms\b|\bkey management service\b", "kms"),
        (r"\bcloudtrail\b", "cloudtrail"),
    )
    for pattern, family in control_hints:
        if re.search(pattern, control_text):
            return family
    return None


def get_cis_reference(
    finding: Mapping[str, Any],
    cis_lookup: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Retourne une référence CIS précise ou générique, sans inventer de contrôle.

    Les IDs CIS ne sont retournés que s'ils figurent explicitement dans le constat.
    Une famille de service produit uniquement une référence ``kind=generic``.
    Le catalogue local peut ajouter des métadonnées à une correspondance exacte.
    """
    if not isinstance(finding, Mapping):
        return None

    specific_reference = _explicit_cis_reference(finding)
    if isinstance(cis_lookup, Mapping):
        explicit_matches_value = (
            specific_reference.get("matches", [])
            if specific_reference is not None
            else []
        )
        explicit_matches = set()
        if isinstance(explicit_matches_value, (list, tuple)):
            explicit_matches = {
                (
                    str(match.get("benchmark", "")).casefold(),
                    str(match.get("control_id", "")).casefold(),
                )
                for match in explicit_matches_value
                if isinstance(match, Mapping)
            }
        catalog_matches: list[dict[str, Any]] = []

        for identifier in _finding_identifiers(finding):
            entry = _lookup_entry(cis_lookup, identifier)
            if entry is None:
                continue
            value = entry[1]
            if not isinstance(value, Mapping):
                if specific_reference is None:
                    return {
                        "kind": "specific",
                        "source": "cis_lookup",
                        "matched_finding_id": identifier,
                        "reference": value,
                    }
                continue

            candidate = dict(value)
            candidate_matches = candidate.get("matches", [])
            if isinstance(candidate_matches, list):
                pairs = {
                    (
                        str(match.get("benchmark", "")).casefold(),
                        str(match.get("control_id", "")).casefold(),
                    )
                    for match in candidate_matches
                    if isinstance(match, Mapping)
                }
            else:
                pairs = set()
            if specific_reference is not None:
                if explicit_matches.intersection(pairs):
                    catalog_matches.append(candidate)
                continue

            candidate.setdefault("kind", "specific")
            candidate.setdefault("source", "cis_lookup")
            return candidate

        if specific_reference is not None:
            if catalog_matches:
                enriched_reference = dict(specific_reference)
                enriched_reference["controls"] = catalog_matches
                enriched_reference["catalog_version"] = catalog_matches[0].get(
                    "catalog_version"
                )
                if len(catalog_matches) == 1:
                    for key in (
                        "title",
                        "description",
                        "service",
                        "base_severity",
                        "risk_adjustment",
                    ):
                        enriched_reference.setdefault(key, catalog_matches[0].get(key))
                enriched_reference["catalog_source"] = "local_cis_reference"
                return enriched_reference
            return specific_reference

        family = _cis_family(finding)
        if family is not None:
            for key in (family, _service_name(finding)):
                entry = _lookup_entry(cis_lookup, key)
                if entry is None:
                    continue
                value = entry[1]
                if isinstance(value, Mapping):
                    reference = dict(value)
                    reference.setdefault("kind", "generic")
                    reference.setdefault("source", "cis_lookup")
                    reference.setdefault("service", family)
                    return reference
                return {
                    "kind": "generic",
                    "source": "cis_lookup",
                    "benchmark": "CIS AWS Foundations Benchmark",
                    "service": family,
                    "reference": value,
                }

    if specific_reference is not None:
        return specific_reference

    family = _cis_family(finding)
    if family is None:
        return None
    return {
        "kind": "generic",
        "benchmark": "CIS AWS Foundations Benchmark",
        "service": family,
        "reference": _CIS_REFERENCES[family],
    }


def _finding_identifiers(finding: Mapping[str, Any]) -> list[str]:
    """Récupère les identifiants utilisables pour consulter un index local."""
    identifiers: list[str] = []
    for path in _IDENTIFIER_PATHS:
        value = _path_value(finding, path)
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            text = str(value).strip()
            if text and text not in identifiers:
                identifiers.append(text)
    return identifiers


def _lookup_entry(lookup: Mapping[str, Any], key: str) -> tuple[str, Any] | None:
    """Trouve une entrée d'index local avec une comparaison insensible à la casse."""
    value = _mapping_value(lookup, key)
    if value is not None:
        for candidate in lookup:
            if isinstance(candidate, str) and candidate.casefold() == key.casefold():
                return candidate, value
    return None


def extract_nvd_context(
    finding: Mapping[str, Any],
    nvd_lookup: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Extrait les CVE et rattache uniquement les données NVD de l'index local.

    ``cves`` reste l'alias des CVE détectées pour compatibilité. Les listes
    ``enriched_cves``, ``unmatched_cves`` et ``incomplete_cves`` distinguent
    explicitement détection, absence d'entrée et entrée locale inutilisable.
    """
    if not isinstance(finding, Mapping):
        finding = {}

    text = _finding_text(finding)
    cves = sorted({match.upper() for match in _CVE_PATTERN.findall(text)})
    identifiers = list(cves)
    identifiers.extend(
        identifier
        for identifier in _finding_identifiers(finding)
        if identifier.casefold()
        not in {candidate.casefold() for candidate in identifiers}
    )

    matches: dict[str, Any] = {}
    enriched_cves: set[str] = set()
    incomplete_cves: set[str] = set()
    synthetic_cves: set[str] = set()
    identifier_records: list[tuple[str, Any]] = []
    if isinstance(nvd_lookup, Mapping):
        for identifier in identifiers:
            entry = _lookup_entry(nvd_lookup, identifier)
            if entry is not None:
                lookup_key, value = entry
                result_key = (
                    identifier.upper()
                    if _CVE_PATTERN.fullmatch(identifier)
                    else lookup_key
                )
                matches[result_key] = value
                if _CVE_PATTERN.fullmatch(identifier):
                    if isinstance(value, Mapping) and value.get("synthetic_fixture") is True:
                        synthetic_cves.add(identifier.upper())
                        enriched_cves.discard(identifier.upper())
                        incomplete_cves.discard(identifier.upper())
                    elif isinstance(value, Mapping) and value:
                        enriched_cves.add(identifier.upper())
                        synthetic_cves.discard(identifier.upper())
                        incomplete_cves.discard(identifier.upper())
                    else:
                        synthetic_cves.discard(identifier.upper())
                        incomplete_cves.add(identifier.upper())
                else:
                    identifier_records.append((identifier, value))

    for _, value in identifier_records:
        referenced_cves = {
            match.upper() for match in _CVE_PATTERN.findall(_finding_text(value))
        }
        linked_cves = referenced_cves.intersection(cves)
        if not referenced_cves and len(cves) == 1:
            linked_cves = {cves[0]}
        for cve in linked_cves:
            matches.setdefault(cve, value)
            if isinstance(value, Mapping) and value.get("synthetic_fixture") is True:
                synthetic_cves.add(cve)
                enriched_cves.discard(cve)
                incomplete_cves.discard(cve)
            elif isinstance(value, Mapping) and value:
                enriched_cves.add(cve)
                synthetic_cves.discard(cve)
                incomplete_cves.discard(cve)
            elif cve not in enriched_cves:
                synthetic_cves.discard(cve)
                incomplete_cves.add(cve)

    return {
        "cves": cves,
        "detected_cves": cves,
        "enriched_cves": sorted(enriched_cves),
        "unmatched_cves": sorted(
            set(cves) - enriched_cves - incomplete_cves - synthetic_cves
        ),
        "incomplete_cves": sorted(incomplete_cves),
        "synthetic_cves": sorted(synthetic_cves),
        "matches": matches,
    }


def _iter_mappings(value: Any):
    """Parcourt récursivement les mappings d'un contexte local."""
    if isinstance(value, Mapping):
        yield value
        for child in value.values():
            yield from _iter_mappings(child)
    elif isinstance(value, (list, tuple)):
        for child in value:
            yield from _iter_mappings(child)


def _nvd_risk_points(
    nvd_context: Mapping[str, Any] | None,
) -> tuple[int, str | None, bool]:
    """Utilise le CVSS maximal; la sévérité n'est qu'un fallback."""
    if not isinstance(nvd_context, Mapping) or not nvd_context:
        return 0, None, False

    cvss_scores: list[float] = []
    severities: list[str] = []
    score_keys = {
        "cvss_score",
        "cvss_v3_score",
        "base_score",
        "basescore",
        "score",
    }
    severity_keys = {
        "severity",
        "base_severity",
        "baseseverity",
        "cvss_severity",
    }
    for mapping in _iter_mappings(nvd_context):
        for key, value in mapping.items():
            normalized_key = str(key).casefold().replace("-", "_")
            if normalized_key in score_keys:
                try:
                    candidate = float(value)
                except (TypeError, ValueError):
                    continue
                if not isinstance(value, bool) and 0 <= candidate <= 10:
                    cvss_scores.append(candidate)
            elif normalized_key in severity_keys:
                severity = str(value).strip().upper()
                if severity:
                    severities.append(severity)

    if cvss_scores:
        cvss_score = max(cvss_scores)
        return round(cvss_score * 5), f"CVSS {cvss_score:g}", True

    severity_points = [
        _NVD_SEVERITY_WEIGHTS[severity]
        for severity in severities
        if severity in _NVD_SEVERITY_WEIGHTS
    ]
    if severity_points:
        return max(severity_points), "sévérité NVD sans CVSS exploitable", True
    return 0, None, False


def _finding_severity_points(finding: Mapping[str, Any]) -> tuple[int, str | None]:
    """Utilise la sévérité déclarée par l'outil seulement en fallback local."""
    severity = _path_value(finding, "severity")
    if isinstance(severity, Mapping):
        severity = (
            _mapping_value(severity, "label")
            or _mapping_value(severity, "name")
            or _mapping_value(severity, "severity")
        )
    normalized = str(severity or "").strip().upper()
    if normalized in _NVD_SEVERITY_WEIGHTS:
        return _NVD_SEVERITY_WEIGHTS[normalized], normalized
    return 0, None


def _cis_severity_points(cis_reference: Any) -> tuple[int, str | None]:
    """Utilise la gravité CIS locale en dernier recours, sans cumul de sévérités."""
    if not isinstance(cis_reference, Mapping) or cis_reference.get("kind") != "specific":
        return 0, None
    controls = cis_reference.get("controls")
    candidates = controls if isinstance(controls, (list, tuple)) else [cis_reference]
    points = [
        _NVD_SEVERITY_WEIGHTS[str(control.get("base_severity", "")).upper()]
        for control in candidates
        if isinstance(control, Mapping)
        and str(control.get("base_severity", "")).upper() in _NVD_SEVERITY_WEIGHTS
    ]
    if not points:
        return 0, None
    maximum = max(points)
    severity = next(
        name for name, value in _NVD_SEVERITY_WEIGHTS.items() if value == maximum
    )
    return maximum, severity


def _cis_risk_adjustment(cis_reference: Any) -> int:
    """Additionne une seule fois les ajustements positifs explicitement catalogués."""
    if not isinstance(cis_reference, Mapping) or cis_reference.get("kind") != "specific":
        return 0
    controls = cis_reference.get("controls")
    candidates = controls if isinstance(controls, (list, tuple)) else [cis_reference]
    seen: set[tuple[str, str]] = set()
    adjustment = 0
    for control in candidates:
        if not isinstance(control, Mapping):
            continue
        identity = (
            str(control.get("benchmark", "")).casefold(),
            str(control.get("control_id", "")).casefold(),
        )
        if identity in seen:
            continue
        seen.add(identity)
        value = control.get("risk_adjustment", 0)
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            adjustment += value
    return adjustment


def _status_state(finding: Mapping[str, Any]) -> str | None:
    """Interprète les codes de résultat, notamment le status_code OCSF/Prowler."""
    for path in (
        "status_code",
        "status",
        "state",
        "compliance.status",
        "Compliance.Status",
    ):
        value = _path_value(finding, path)
        if isinstance(value, Mapping):
            value = _mapping_value(value, "status")
        normalized = str(value or "").strip().upper()
        if normalized in {"FAIL", "FAILED", "KO", "FAILURE"}:
            return "FAIL"
        if normalized in {"PASS", "PASSED", "OK", "SUCCESS"}:
            return "PASS"
        if normalized in {"WARN", "WARNING"}:
            return "WARN"
    return None


def _security_texts(finding: Mapping[str, Any]) -> list[str]:
    """Retourne des champs descriptifs ciblés, sans sérialiser les tags arbitraires."""
    paths = (
        "message",
        "status_detail",
        "title",
        "description",
        "finding_info.title",
        "finding_info.desc",
        "metadata.event_code",
        "check_id",
        "rule_id",
        "control_id",
        "risk_details",
    )
    return [
        json.dumps(value, ensure_ascii=False, default=str).casefold()
        for path in paths
        if (value := _path_value(finding, path)) is not None
    ]


def _bool_value(value: Any) -> bool | None:
    """Convertit uniquement les valeurs booléennes explicites."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().casefold()
        if normalized in {"true", "yes", "enabled", "active", "1"}:
            return True
        if normalized in {"false", "no", "disabled", "inactive", "0"}:
            return False
    return None


def _first_path_value(finding: Mapping[str, Any], paths: Sequence[str]) -> Any:
    for path in paths:
        value = _path_value(finding, path)
        if value is not None and value != "":
            return value
    return None


def _resource_path_values(finding: Mapping[str, Any], paths: Sequence[str]) -> list[Any]:
    """Lit les mêmes propriétés sur chaque ressource d'un constat OCSF."""
    resources = _path_value(finding, "resources")
    if resources is None:
        resources = _path_value(finding, "raw.resources")
    if isinstance(resources, Mapping):
        resources = [resources]
    if not isinstance(resources, (list, tuple)):
        return []
    return [
        value
        for resource in resources
        for path in paths
        if (value := _path_value(resource, path)) is not None
    ]


def _public_access_state(finding: Mapping[str, Any]) -> str:
    """Retourne ``secure``, ``unsafe`` ou ``unknown`` pour l'accès public."""
    unsafe_patterns = (
        r"\bpublicly accessible\b",
        r"\bpublic(?:ly)? exposed\b",
        r"\b(?:accessible|exposed) (?:to )?(?:the )?public\b",
        r"\bpublic access (?:is )?(?:enabled|allowed|unrestricted)\b",
        r"\b(?:allow|allows|permitted|permits)\b.{0,30}\bpublic access\b",
        r"\bpublic access is not blocked\b",
        r"\bopen to (?:the )?public\b",
        r"\bdoes not have block public access\b",
        r"\bblock public access (?:is )?(?:disabled|not enabled|not configured|missing)\b",
        r"\bpublic access block (?:is )?(?:disabled|not enabled|not configured|missing)\b",
        r"\b(?:bucket|resource|database|object) is public\b",
    )
    safe_patterns = (
        r"\bnot publicly accessible\b",
        r"\bnot public\b",
        r"\bno public access\b",
        r"\bpublic access (?:is )?blocked\b",
        r"\bblock public access (?:is )?enabled\b",
        r"\bpublic access block (?:is )?enabled\b",
        r"\bpublic access is disabled\b",
        r"\b(?:bucket|resource|object) is private\b",
    )
    saw_secure_evidence = False
    for text in _security_texts(finding):
        if any(re.search(pattern, text) for pattern in safe_patterns):
            saw_secure_evidence = True
        remaining_text = text
        for pattern in safe_patterns:
            remaining_text = re.sub(pattern, " ", remaining_text)
        if any(re.search(pattern, remaining_text) for pattern in unsafe_patterns):
            return "unsafe"

    exposure_paths = (
        "publicly_accessible",
        "is_public",
        "public_access_enabled",
    )
    exposure_values = [
        _path_value(finding, path) for path in exposure_paths
    ] + _resource_path_values(
        finding,
        (
            "publicly_accessible",
            "is_public",
            "public_access_enabled",
            "data.publicly_accessible",
            "data.is_public",
            "data.public_access_enabled",
        ),
    )
    for raw_value in exposure_values:
        value = _bool_value(raw_value)
        if value is True:
            return "unsafe"
        if value is False:
            saw_secure_evidence = True
    block_values = [
        _path_value(finding, "block_public_access"),
        *_resource_path_values(
            finding,
            ("block_public_access", "data.block_public_access"),
        ),
    ]
    for block_value in block_values:
        block_state = _bool_value(block_value)
        if block_state is False:
            return "unsafe"
        if block_state is True:
            saw_secure_evidence = True
    return "secure" if saw_secure_evidence else "unknown"


def _mfa_state(finding: Mapping[str, Any]) -> str:
    """Retourne l'état MFA explicite sans traiter une simple mention comme un risque."""
    unsafe_patterns = (
        r"\bmfa (?:is )?(?:disabled|inactive|not enabled|not required|missing)\b",
        r"\b(?:no|without) mfa\b",
        r"\bmulti[- ]factor authentication (?:is )?(?:disabled|not enabled|not required|missing)\b",
        r"\broot account (?:does not|doesn't) have mfa\b",
    )
    if any(
        re.search(pattern, text)
        for text in _security_texts(finding)
        for pattern in unsafe_patterns
    ):
        return "unsafe"

    safe_patterns = (
        r"\bmfa (?:is )?(?:enabled|active|required)\b",
        r"\bmulti[- ]factor authentication (?:is )?(?:enabled|active|required)\b",
    )
    saw_secure_evidence = any(
        re.search(pattern, text)
        for text in _security_texts(finding)
        for pattern in safe_patterns
    )
    control_text = _control_text(finding)
    if re.search(r"\bmfa\b|multi[- ]factor|multifactor", control_text):
        values = [
            _path_value(finding, "mfa_enabled"),
            _path_value(finding, "mfa_active"),
            *_resource_path_values(
                finding,
                (
                    "mfa_enabled",
                    "mfa_active",
                    "data.mfa_enabled",
                    "data.mfa_active",
                    "data.metadata.mfa_enabled",
                    "data.metadata.mfa_active",
                ),
            ),
        ]
        for value in values:
            state = _bool_value(value)
            if state is False:
                return "unsafe"
            if state is True:
                saw_secure_evidence = True
    return "secure" if saw_secure_evidence else "unknown"


def _encryption_state(finding: Mapping[str, Any]) -> str:
    """Retourne l'état du chiffrement uniquement sur preuve explicite."""
    unsafe_patterns = (
        r"\bunencrypted\b",
        r"\bnot encrypted\b",
        r"\bwithout encryption\b",
        r"\bno encryption\b",
        r"\bdoes not have (?:server[- ]side )?encryption\b",
        r"\bencryption (?:is )?(?:disabled|off|not enabled|not configured|missing)\b",
    )
    if any(
        re.search(pattern, text)
        for text in _security_texts(finding)
        for pattern in unsafe_patterns
    ):
        return "unsafe"

    safe_patterns = (
        r"\bencrypted at rest\b",
        r"\bencryption (?:is )?enabled\b",
        r"\b(?:bucket|storage|volume|database) is encrypted\b",
        r"\bis encrypted\b",
        r"\bencrypted\b",
    )
    saw_secure_evidence = any(
        re.search(pattern, text)
        for text in _security_texts(finding)
        for pattern in safe_patterns
    )
    control_text = _control_text(finding)
    if re.search(r"\bencrypt(?:ed|ion)?\b", control_text):
        values = [
            _path_value(finding, "encrypted"),
            _path_value(finding, "encryption_enabled"),
            *_resource_path_values(
                finding,
                (
                    "encrypted",
                    "encryption_enabled",
                    "data.encrypted",
                    "data.encryption_enabled",
                    "data.metadata.encrypted",
                    "data.metadata.encryption_enabled",
                ),
            ),
        ]
        for value in values:
            state = _bool_value(value)
            if state is False:
                return "unsafe"
            if state is True:
                saw_secure_evidence = True
    return "secure" if saw_secure_evidence else "unknown"


def _has_root_usage_risk(finding: Mapping[str, Any]) -> bool:
    unsafe_patterns = (
        r"\broot (?:user|account)\b.{0,80}\b(?:used|accessed|active|logged in)\b",
        r"\b(?:used|accessed|active|logged in)\b.{0,80}\broot (?:user|account)\b",
    )
    safe_phrases = ("wasn't accessed", "was not accessed", "not accessed", "not used")
    for text in _security_texts(finding):
        if any(phrase in text for phrase in safe_phrases):
            continue
        if any(re.search(pattern, text) for pattern in unsafe_patterns):
            return True
    return False


def _tag_value(finding: Mapping[str, Any], names: Sequence[str]) -> Any:
    """Lit une valeur d'environnement/classification explicitement portée par un tag."""
    normalized_names = {
        re.sub(r"[^a-z0-9]", "", name.casefold()) for name in names
    }
    for path in (
        "tags",
        "resources.0.tags",
        "resources.0.data.tags",
        "resources.0.data.metadata.tags",
    ):
        tags = _path_value(finding, path)
        if isinstance(tags, Mapping):
            for key, value in tags.items():
                if (
                    isinstance(key, str)
                    and re.sub(r"[^a-z0-9]", "", key.casefold()) in normalized_names
                    and value is not None
                ):
                    return value
        elif isinstance(tags, (list, tuple)):
            for tag in tags:
                if not isinstance(tag, Mapping):
                    continue
                key = _mapping_value(tag, "key") or _mapping_value(tag, "name")
                if (
                    isinstance(key, str)
                    and re.sub(r"[^a-z0-9]", "", key.casefold())
                    in normalized_names
                ):
                    value = _mapping_value(tag, "value")
                    if value is not None:
                        return value
    return None


def _context_value(finding: Mapping[str, Any], kind: str) -> Any:
    paths = {
        "environment": (
            "environment",
            "env",
            "deployment_environment",
            "resources.0.environment",
        ),
        "data_sensitivity": (
            "data_sensitivity",
            "data_classification",
            "classification",
            "sensitivity",
            "resources.0.data_sensitivity",
            "resources.0.data_classification",
        ),
        "resource_importance": (
            "resource_importance",
            "asset_importance",
            "asset_criticality",
            "business_criticality",
            "criticality",
            "importance",
            "resources.0.importance",
            "resources.0.criticality",
        ),
    }
    names = {
        "environment": ("environment", "env"),
        "data_sensitivity": (
            "data_sensitivity",
            "data_classification",
            "classification",
            "sensitivity",
        ),
        "resource_importance": (
            "resource_importance",
            "asset_importance",
            "asset_criticality",
            "business_criticality",
            "importance",
            "criticality",
        ),
    }
    value = _first_path_value(finding, paths[kind])
    if value is None:
        value = _tag_value(finding, names[kind])
    if isinstance(value, Mapping):
        for key in ("value", "name", "level", "classification", "environment"):
            nested = _mapping_value(value, key)
            if nested is not None:
                return nested
    return value


def _severity_for_score(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    if score >= 10:
        return "LOW"
    return "INFO"


def _risk_assessment(
    finding: Mapping[str, Any],
    nvd_context: Mapping[str, Any] | None = None,
    is_drifted: bool = False,
    cis_reference: Any = None,
) -> dict[str, Any]:
    """Calcule le score et conserve les contributions et inconnues explicables."""
    if not isinstance(finding, Mapping):
        finding = {}

    score = 0
    factors: list[dict[str, Any]] = []
    unknown_context: list[str] = []

    def add_factor(name: str, points: int, evidence: str) -> None:
        nonlocal score
        if points > 0:
            factors.append(
                {"factor": name, "points": points, "evidence": evidence}
            )
            score += points

    status = _status_state(finding)
    if status == "FAIL":
        add_factor("failed_check", 25, "Le statut normalisé du contrôle est FAIL.")
    elif status == "WARN":
        add_factor("warning_check", 10, "Le statut normalisé du contrôle est WARN.")
    elif status is None:
        unknown_context.append("status inconnu ou absent")
    else:
        factors.append(
            {"factor": "passed_check", "points": 0, "evidence": "Le contrôle est PASS."}
        )

    public_state = _public_access_state(finding)
    mfa_state = _mfa_state(finding)
    encryption_state = _encryption_state(finding)
    root_usage = _has_root_usage_risk(finding)
    configuration_states = {
        "control": {
            "FAIL": "unsafe",
            "PASS": "secure",
        }.get(status, "unknown"),
        "public_access": public_state,
        "mfa": mfa_state,
        "encryption": encryption_state,
    }
    add_factor(
        "public_exposure",
        20 if public_state == "unsafe" else 0,
        "Une exposition publique non bloquée est explicitement décrite.",
    )
    add_factor(
        "mfa_disabled",
        15 if mfa_state == "unsafe" else 0,
        "MFA est explicitement désactivé ou absent.",
    )
    add_factor(
        "encryption_disabled",
        15 if encryption_state == "unsafe" else 0,
        "Le chiffrement est explicitement absent ou désactivé.",
    )
    add_factor(
        "root_usage",
        10 if root_usage else 0,
        "Une utilisation active du compte root est explicitement décrite.",
    )

    nvd_points, nvd_evidence, nvd_available = _nvd_risk_points(nvd_context)
    if nvd_available:
        factors.append(
            {
                "factor": "nvd",
                "points": nvd_points,
                "evidence": nvd_evidence or "Score NVD explicite.",
            }
        )
        score += nvd_points
    elif score > 0:
        source_points, source_severity = _finding_severity_points(finding)
        if source_points:
            add_factor(
                "finding_severity",
                source_points,
                f"Sévérité de l'outil source : {source_severity}.",
            )
        else:
            cis_points, cis_severity = _cis_severity_points(cis_reference)
            add_factor(
                "cis_base_severity",
                cis_points,
                f"Gravité de base du contrôle CIS local : {cis_severity}.",
            )
    risk_present = score > 0

    service = _service_name(finding)
    service_family = _service_family(service)
    if service_family is None:
        unknown_context.append("service AWS inconnu ou absent")
    elif risk_present:
        add_factor(
            "service",
            _SERVICE_WEIGHTS[service_family],
            f"Impact contextuel du service AWS {service_family}.",
        )

    if risk_present:
        environment = _context_value(finding, "environment")
        if environment is None:
            unknown_context.append("environnement inconnu ou absent")
        else:
            normalized_environment = str(environment).strip().casefold()
            if normalized_environment in {"prod", "production", "prd"}:
                add_factor(
                    "production_environment",
                    8,
                    "L'environnement est explicitement identifié comme production.",
                )
            elif normalized_environment in {"staging", "stage", "preprod"}:
                add_factor(
                    "staging_environment",
                    4,
                    "L'environnement est explicitement identifié comme préproduction.",
                )

        sensitivity = _context_value(finding, "data_sensitivity")
        if sensitivity is None:
            unknown_context.append("sensibilité des données inconnue ou absente")
        else:
            normalized_sensitivity = str(sensitivity).strip().casefold()
            if normalized_sensitivity in {
                "restricted",
                "secret",
                "confidential",
                "sensitive",
                "high",
                "critical",
                "pii",
                "phi",
                "pci",
                "regulated",
            }:
                add_factor(
                    "sensitive_data",
                    10,
                    f"Classification explicitement sensible : {normalized_sensitivity}.",
                )
            elif normalized_sensitivity in {"internal", "medium"}:
                add_factor(
                    "internal_data",
                    5,
                    f"Classification explicitement interne : {normalized_sensitivity}.",
                )

        importance = _context_value(finding, "resource_importance")
        if importance is None:
            unknown_context.append("importance de la ressource inconnue ou absente")
        else:
            normalized_importance = str(importance).strip().casefold()
            importance_points = {
                "critical": 10,
                "high": 7,
                "medium": 4,
            }.get(normalized_importance, 0)
            add_factor(
                "resource_importance",
                importance_points,
                f"Importance explicitement déclarée : {normalized_importance}.",
            )

    if is_drifted:
        add_factor(
            "security_drift",
            10,
            "Le changement a été confirmé comme augmentation du risque.",
        )
    if risk_present:
        add_factor(
            "cis_control_adjustment",
            _cis_risk_adjustment(cis_reference),
            "Ajustement explicitement configuré dans le catalogue CIS local.",
        )

    if not nvd_available:
        detected_cves = (
            nvd_context.get("detected_cves", nvd_context.get("cves", []))
            if isinstance(nvd_context, Mapping)
            else []
        )
        enriched_cves = (
            nvd_context.get("enriched_cves", [])
            if isinstance(nvd_context, Mapping)
            else []
        )
        unmatched_cves = (
            nvd_context.get("unmatched_cves", [])
            if isinstance(nvd_context, Mapping)
            else []
        )
        incomplete_cves = (
            nvd_context.get("incomplete_cves", [])
            if isinstance(nvd_context, Mapping)
            else []
        )
        synthetic_cves = (
            nvd_context.get("synthetic_cves", [])
            if isinstance(nvd_context, Mapping)
            else []
        )
        if detected_cves:
            if unmatched_cves:
                unknown_context.append("CVE absente de l'index NVD local")
            elif incomplete_cves:
                unknown_context.append("entrée NVD locale incomplète")
            elif synthetic_cves:
                unknown_context.append(
                    "CVE synthétique de fixture, sans donnée NVD réelle"
                )
            elif enriched_cves:
                unknown_context.append(
                    "entrée NVD locale sans CVSS/sévérité exploitable"
                )
            else:
                unknown_context.append("CVE détectée sans données NVD exploitables")
        elif isinstance(nvd_context, Mapping) and nvd_context.get("matches"):
            unknown_context.append(
                "entrée NVD locale sans CVSS/sévérité exploitable"
            )
        else:
            unknown_context.append("données NVD absentes")

    uncapped_score = score
    score = max(0, min(100, uncapped_score))
    return {
        "score": score,
        "uncapped_score": uncapped_score,
        "severity_level": _severity_for_score(score),
        "factors": factors,
        "unknown_context": sorted(set(unknown_context)),
        "configuration_states": configuration_states,
        "formula": "somme des facteurs documentés, bornée à [0, 100]",
    }


def compute_risk_score(
    finding: Mapping[str, Any],
    cis_reference: Any = None,
    nvd_context: Mapping[str, Any] | None = None,
    is_drifted: bool = False,
) -> tuple[int, str]:
    """Retourne le score borné et sa sévérité, sans pénaliser une config sûre.

    Barème : contrôle FAIL +25, WARN +10; exposition publique +20; MFA désactivé
    +15; chiffrement désactivé +15; usage actif de root +10. Un CVSS valide vaut
    CVSS×5 (maximum 50); si aucun CVSS n'est disponible, la sévérité NVD ajoute
    CRITICAL +40, HIGH +30, MEDIUM +20 ou LOW +10. La sévérité de l'outil source
    sert de dernier recours uniquement si aucun CVSS/sévérité NVD n'existe.
    Ces indicateurs de gravité ne sont jamais cumulés.
    Une famille de service ajoute IAM/S3 +5 ou EC2/RDS/KMS/CloudTrail +3,
    uniquement lorsqu'un risque est déjà établi. Production ajoute +8,
    préproduction +4; données sensibles +10/interne +5; importance critique +10,
    élevée +7 ou moyenne +4. Une dérive confirmée ajoute +10. Chaque signal n'est
    compté qu'une fois, les inconnues ne reçoivent aucun point et le total est
    borné à 0–100. Seuils : INFO 0–9, LOW 10–34, MEDIUM 35–59, HIGH 60–79,
    CRITICAL 80–100.
    """
    assessment = _risk_assessment(
        finding,
        nvd_context,
        is_drifted,
        cis_reference,
    )
    return assessment["score"], assessment["severity_level"]


def _cis_lookup_reference(
    finding: Mapping[str, Any],
    cis_lookup: Mapping[str, Any] | None,
) -> Any:
    """Résout une correspondance cataloguée ou retombe sur l'extraction existante."""
    return get_cis_reference(finding, cis_lookup)


def enrich_finding(
    finding: Mapping[str, Any],
    nvd_lookup: Mapping[str, Any] | None = None,
    cis_lookup: Mapping[str, Any] | None = None,
    is_drifted: bool = False,
) -> dict[str, Any]:
    """Retourne une copie enrichie d'un constat, sans modifier l'entrée."""
    if not isinstance(finding, Mapping):
        finding = {"raw": finding}

    enriched = dict(finding)
    cis_reference = _cis_lookup_reference(finding, cis_lookup)
    nvd_context = extract_nvd_context(finding, nvd_lookup)
    assessment = _risk_assessment(
        finding,
        nvd_context=nvd_context,
        is_drifted=is_drifted,
        cis_reference=cis_reference,
    )
    enriched.update(
        {
            "cis_reference": cis_reference,
            "nvd_context": nvd_context,
            "risk_score": assessment["score"],
            "severity_level": assessment["severity_level"],
            "risk_score_explanation": {
                "formula": assessment["formula"],
                "factors": assessment["factors"],
                "unknown_context": assessment["unknown_context"],
                "configuration_states": assessment["configuration_states"],
                "uncapped_score": assessment["uncapped_score"],
                "score_was_capped": assessment["score"] != assessment["uncapped_score"],
            },
            "is_drifted": is_drifted,
        }
    )
    return enriched


def _confirmed_drift_keys(
    drift_data: Collection[str] | Mapping[str, Any] | None,
    nvd_lookup: Mapping[str, Any] | None,
) -> set[str]:
    """Confirme uniquement les ajouts ou changements qui augmentent le score."""
    if not isinstance(drift_data, Mapping) or not any(
        name in drift_data for name in ("added", "modified", "removed")
    ):
        if isinstance(drift_data, Collection) and not isinstance(
            drift_data, (str, bytes)
        ):
            return {key for key in drift_data if isinstance(key, str)}
        return set()

    confirmed: set[str] = set()
    added_entries = drift_data.get("added", ())
    modified_entries = drift_data.get("modified", ())
    for entry in added_entries if isinstance(added_entries, Sequence) else ():
        if not isinstance(entry, Mapping):
            continue
        current = entry.get("current")
        if not isinstance(current, Mapping):
            continue
        current_assessment = _risk_assessment(
            current, extract_nvd_context(current, nvd_lookup)
        )
        if current_assessment["score"] > 0:
            key = entry.get("key")
            confirmed.add(key if isinstance(key, str) else build_item_key(current))
            confirmed.add(build_item_key(current))

    for entry in modified_entries if isinstance(modified_entries, Sequence) else ():
        if not isinstance(entry, Mapping):
            continue
        baseline = entry.get("baseline")
        current = entry.get("current")
        if not isinstance(baseline, Mapping) or not isinstance(current, Mapping):
            continue
        baseline_score = _risk_assessment(
            baseline, extract_nvd_context(baseline, nvd_lookup)
        )["score"]
        current_score = _risk_assessment(
            current, extract_nvd_context(current, nvd_lookup)
        )["score"]
        if current_score > baseline_score:
            key = entry.get("key")
            confirmed.add(key if isinstance(key, str) else build_item_key(current))
            confirmed.add(build_item_key(current))
    return confirmed


def enrich_findings(
    findings: Sequence[Mapping[str, Any]],
    nvd_lookup: Mapping[str, Any] | None = None,
    cis_lookup: Mapping[str, Any] | None = None,
    drifted_keys: Collection[str] | Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Enrichit les constats dans un ordre stable.

    ``drifted_keys`` accepte soit des clés explicitement confirmées par l'appelant,
    soit le dictionnaire produit par ``compute_diff``. Dans ce dernier cas, une
    modification n'est une dérive que si son score de risque augmente.
    """
    drifted = _confirmed_drift_keys(drifted_keys, nvd_lookup)
    ordered_findings = sorted(
        findings,
        key=lambda finding: (
            build_item_key(finding),
            compute_item_signature(finding),
        ),
    )

    enriched_findings: list[dict[str, Any]] = []
    for finding in ordered_findings:
        finding_key = build_item_key(finding)
        identifiers = (
            _finding_identifiers(finding) if isinstance(finding, Mapping) else []
        )
        is_drifted = finding_key in drifted or any(
            identifier in drifted for identifier in identifiers
        )
        enriched_findings.append(
            enrich_finding(
                finding,
                nvd_lookup=nvd_lookup,
                cis_lookup=cis_lookup,
                is_drifted=is_drifted,
            )
        )
    return enriched_findings