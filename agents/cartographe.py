"""Inventaire local et déterministe des ressources issues de constats d'audit."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from copy import deepcopy
import json
from typing import Any


_RESOURCE_ID_PATHS = (
    "resources.0.uid",
    "resources.0.arn",
    "resources.0.id",
    "Resources.0.Id",
    "resource.uid",
    "resource.arn",
    "resource.id",
    "resource.resource_id",
    "resource",
)
_RESOURCE_ID_FIELDS = ("resource_id", "resource_uid", "resourceId", "ResourceId")
_NAME_PATHS = (
    "resource_name",
    "resources.0.name",
    "Resources.0.Name",
    "resources.0.data.metadata.name",
    "resources.0.data.metadata.user",
    "resource.name",
    "resource.data.metadata.name",
    "resource.data.metadata.user",
)
_SERVICE_PATHS = (
    "service",
    "service_name",
    "resources.0.group.name",
    "resource.group.name",
    "product_name",
)
_REGION_PATHS = (
    "region",
    "aws_region",
    "region_name",
    "resources.0.region",
    "Resources.0.Region",
    "resource.region",
    "cloud.region",
)
_ASSET_ATTRIBUTES = {
    "availability_zone",
    "block_public_acls",
    "block_public_policy",
    "data_classification",
    "description",
    "encryption_algorithm",
    "encrypted",
    "engine",
    "environment",
    "group_name",
    "ignore_public_acls",
    "importance",
    "ingress_rules",
    "instance_type",
    "mfa_enabled",
    "publicly_accessible",
    "public_access_blocked",
    "publicly_exposed",
    "restrict_public_buckets",
    "state",
    "storage_encrypted",
    "subnet_id",
    "user_name",
    "vpc_id",
}


def _mapping_value(mapping: Mapping[str, Any], key: str) -> Any:
    """Lit une clé de mapping sans tenir compte de la casse."""
    if key in mapping:
        return mapping[key]
    normalized_key = key.casefold()
    for candidate, value in mapping.items():
        if isinstance(candidate, str) and candidate.casefold() == normalized_key:
            return value
    return None


def _path_value(item: Any, path: str) -> Any:
    """Résout un chemin pointé dans des mappings et des listes."""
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


def _as_text(value: Any, nested_keys: Sequence[str]) -> str | None:
    """Convertit une valeur simple en texte et extrait les objets usuels."""
    if isinstance(value, Mapping):
        for key in nested_keys:
            nested_value = _mapping_value(value, key)
            if nested_value is not None:
                text = _as_text(nested_value, ())
                if text is not None:
                    return text
        return None
    if value is None or isinstance(value, (list, tuple, set)):
        return None
    text = str(value).strip()
    return text or None


def _first_text(
    sources: Sequence[Mapping[str, Any]],
    paths: Sequence[str],
    nested_keys: Sequence[str],
) -> str | None:
    """Retourne la première valeur textuelle présente parmi des chemins."""
    for source in sources:
        for path in paths:
            text = _as_text(_path_value(source, path), nested_keys)
            if text is not None:
                return text
    return None


def _sources(finding: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Retourne le constat et son objet brut, s'il est disponible."""
    sources = [finding]
    raw = finding.get("raw")
    if isinstance(raw, Mapping) and raw is not finding:
        sources.append(raw)
    return sources


def _resource_id(
    finding: Mapping[str, Any],
    sources: Sequence[Mapping[str, Any]],
) -> str | None:
    """Cherche un identifiant de ressource sans prendre l'UID du contrôle."""
    for source in sources:
        value = _first_text((source,), _RESOURCE_ID_PATHS, ("uid", "arn", "id"))
        if value is not None:
            return value

    raw_finding_uid = _first_text(
        sources,
        ("finding_info.uid", "finding_info.finding_uid"),
        ("uid", "id"),
    )
    for source in sources:
        value = _first_text((source,), _RESOURCE_ID_FIELDS, ("uid", "arn", "id"))
        if value is not None and value != raw_finding_uid:
            return value

    # Un uid/id racine n'est considéré comme ressource que si le constat
    # n'a pas de conteneur finding_info susceptible de fournir un UID de contrôle.
    for source in sources:
        if isinstance(_mapping_value(source, "finding_info"), Mapping):
            continue
        value = _first_text((source,), ("uid", "id"), ("uid", "arn", "id", "name"))
        if value is not None:
            return value
    return None


def _nested_resources(sources: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    resources = []
    for source in sources:
        for key in ("resources", "Resources"):
            value = _mapping_value(source, key)
            if isinstance(value, Mapping):
                resources.append(value)
            elif isinstance(value, (list, tuple)):
                resources.extend(item for item in value if isinstance(item, Mapping))
        value = _mapping_value(source, "resource")
        if isinstance(value, Mapping):
            resources.append(value)
    return resources


def _resource_descriptors(
    finding: Mapping[str, Any],
    sources: Sequence[Mapping[str, Any]],
    fallback_service: str,
    fallback_region: str | None,
) -> list[dict[str, Any]]:
    """Extrait toutes les ressources d'un constat, avec leurs relations sûres."""
    resources = _nested_resources(sources)
    descriptors: list[dict[str, Any]] = []

    def descriptor(
        resource: Mapping[str, Any],
        root_fallback: bool,
    ) -> dict[str, Any] | None:
        resource_id = _first_text(
            (resource,),
            (
                "uid",
                "arn",
                "id",
                "resource_id",
                "resourceId",
                "ResourceId",
                "Arn",
                "ARN",
            ),
            ("uid", "arn", "id"),
        )
        if resource_id is None and root_fallback:
            resource_id = _resource_id(finding, sources)
        name = _first_text(
            (resource,),
            (
                "name",
                "Name",
                "resource_name",
                "BucketName",
                "DBInstanceIdentifier",
                "InstanceId",
                "GroupName",
                "UserName",
                "RoleName",
                "TrailName",
            ),
            ("name", "id"),
        )
        if name is None and root_fallback:
            name = _first_text(sources, _NAME_PATHS + ("name",), ("name", "id"))
        service = _first_text(
            (resource,),
            ("service", "service_name", "group.name", "product_name"),
            ("name", "service", "id"),
        ) or fallback_service
        region = _first_text(
            (resource,),
            ("region", "aws_region", "region_name"),
            ("name", "region", "id"),
        ) or fallback_region
        resource_type = _first_text(
            (resource,),
            ("type", "resource_type", "resourceType", "ResourceType"),
            ("name", "type", "id"),
        )
        if resource_id is None and name is None:
            return None

        raw_attributes = _mapping_value(resource, "attributes")
        attributes = {}
        if isinstance(raw_attributes, Mapping):
            attributes = {
                str(key).casefold(): deepcopy(value)
                for key, value in raw_attributes.items()
                if isinstance(key, str) and key.casefold() in _ASSET_ATTRIBUTES
            }

        raw_relationships = (
            _mapping_value(resource, "relationships")
            or _mapping_value(resource, "related_resources")
            or ()
        )
        relationships = set()
        if isinstance(raw_relationships, Mapping):
            raw_relationships = [raw_relationships]
        if isinstance(raw_relationships, (list, tuple, set)):
            for relationship in raw_relationships:
                if not isinstance(relationship, Mapping):
                    continue
                relation_type = _as_text(
                    _mapping_value(relationship, "type"),
                    (),
                )
                related_id = _as_text(
                    _mapping_value(relationship, "resource_id")
                    or _mapping_value(relationship, "id")
                    or _mapping_value(relationship, "arn"),
                    (),
                )
                if relation_type is not None and related_id is not None:
                    relationships.add((relation_type, related_id))

        return {
            "resource_id": resource_id,
            "name": name,
            "service": service,
            "region": region,
            "type": resource_type,
            "attributes": attributes,
            "relationships": relationships,
        }

    if resources:
        for resource in resources:
            current = descriptor(resource, len(resources) == 1)
            if current is not None:
                descriptors.append(current)
    else:
        current = descriptor({}, True)
        if current is not None:
            descriptors.append(current)
    return descriptors


def _stable_value(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def _normal_label(value: str | None, unknown: str) -> str:
    """Normalise les libellés de service ou de statut."""
    return value.strip().casefold() if value and value.strip() else unknown


def run_cartographe(findings: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Construit un inventaire déterministe sans modifier les constats fournis.

    Les compteurs de service et de statut portent sur tous les constats.
    ``unique_resources`` ne compte que les ressources identifiées par un ID ou,
    à défaut, un nom de ressource. Un UID de ``finding_info`` seul n'est pas
    traité comme un identifiant de ressource.
    """
    by_service: dict[str, int] = {}
    by_status: dict[str, int] = {}
    grouped_resources: dict[str, dict[str, Any]] = {}

    for finding in findings:
        if not isinstance(finding, Mapping):
            finding = {}
        sources = _sources(finding)

        service = _normal_label(
            _first_text(sources, _SERVICE_PATHS, ("name", "service", "id")),
            "unknown",
        )
        status_value = _first_text(
            sources,
            ("status_code", "compliance.status", "status", "state"),
            ("code", "name", "status"),
        )
        status = _normal_label(status_value, "UNKNOWN").upper()
        region = _first_text(sources, _REGION_PATHS, ("name", "region", "id"))

        by_service[service] = by_service.get(service, 0) + 1
        by_status[status] = by_status.get(status, 0) + 1

        for descriptor in _resource_descriptors(
            finding,
            sources,
            service,
            region,
        ):
            resource_id = descriptor["resource_id"]
            name = descriptor["name"]
            resource_service = _normal_label(descriptor["service"], "unknown")
            resource_region = descriptor["region"]
            if resource_id is not None:
                resource_key = resource_id
            else:
                resource_key = (
                    f"name:{resource_service}:{resource_region or 'unknown'}:{name}"
                )

            resource = grouped_resources.setdefault(
                resource_key,
                {
                    "key": resource_key,
                    "resource_id": resource_id,
                    "names": set(),
                    "services": set(),
                    "regions": set(),
                    "statuses": set(),
                    "types": set(),
                    "attributes": {},
                    "relationships": set(),
                },
            )
            if name is not None:
                resource["names"].add(name)
            resource["services"].add(resource_service)
            if resource_region is not None:
                resource["regions"].add(resource_region)
            resource["statuses"].add(status)
            if descriptor["type"] is not None:
                resource["types"].add(descriptor["type"])
            for key, value in descriptor["attributes"].items():
                values = resource["attributes"].setdefault(key, {})
                values[_stable_value(value)] = deepcopy(value)
            resource["relationships"].update(descriptor["relationships"])

    resources = []
    for resource_key in sorted(grouped_resources, key=lambda value: (value.casefold(), value)):
        resource = grouped_resources[resource_key]
        names = sorted(resource["names"], key=lambda value: (value.casefold(), value))
        services = sorted(resource["services"], key=lambda value: (value.casefold(), value))
        regions = sorted(resource["regions"], key=lambda value: (value.casefold(), value))
        statuses = sorted(resource["statuses"])
        attributes = {}
        for key, values in sorted(resource["attributes"].items()):
            ordered_values = [values[stable_key] for stable_key in sorted(values)]
            attributes[key] = ordered_values[0] if len(ordered_values) == 1 else ordered_values
        resources.append(
            {
                "key": resource["key"],
                "resource_id": resource["resource_id"],
                "name": names[0] if names else None,
                "service": services[0] if services else "unknown",
                "region": regions[0] if regions else None,
                "statuses": statuses,
                "type": min(
                    resource["types"],
                    key=lambda value: (value.casefold(), value),
                )
                if resource["types"]
                else None,
                "attributes": attributes,
                "relationships": [
                    {"type": relation_type, "resource_id": related_id}
                    for relation_type, related_id in sorted(resource["relationships"])
                ],
            }
        )

    return {
        "total_findings": len(findings),
        "unique_resources": len(resources),
        "by_service": dict(sorted(by_service.items())),
        "by_status": dict(sorted(by_status.items())),
        "resources": resources,
    }