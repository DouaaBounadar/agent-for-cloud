"""Collecte locale et adaptateur Cloud à opérations explicitement en lecture seule."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Any, Iterator

from .loader import load_scan_json, normalize_finding


_READ_ONLY_PREFIXES = ("describe_", "get_", "head_", "list_", "lookup_")
_MUTATING_PREFIXES = (
    "create_",
    "delete_",
    "put_",
    "update_",
    "attach_",
    "detach_",
    "modify_",
    "authorize_",
    "revoke_",
    "start_",
    "stop_",
    "terminate_",
    "run_",
    "send_",
    "set_",
    "remove_",
    "enable_",
    "disable_",
    "tag_",
    "untag_",
)
_SENSITIVE_READ_OPERATIONS = {
    "get_log_events",
    "get_object",
    "get_query_results",
    "get_secret_value",
    "get_parameter",
    "get_parameter_history",
    "get_parameters",
    "get_parameters_by_path",
    "get_password_data",
    "get_session_token",
    "get_federation_token",
}

_RESOURCE_ID_FIELDS = {
    "s3": ("BucketName", "Name", "BucketArn", "Arn", "ARN"),
    "ec2": (
        "InstanceId",
        "GroupId",
        "VpcId",
        "SubnetId",
        "NetworkInterfaceId",
        "NetworkAclId",
        "RouteTableId",
        "NatGatewayId",
        "VpcPeeringConnectionId",
        "Arn",
        "ARN",
    ),
    "rds": (
        "DBInstanceArn",
        "DBClusterArn",
        "DBInstanceIdentifier",
        "DBClusterIdentifier",
        "Arn",
        "ARN",
    ),
    "iam": (
        "UserName",
        "RoleName",
        "GroupName",
        "PolicyName",
        "Arn",
        "ARN",
        "UserId",
        "RoleId",
        "GroupId",
        "PolicyId",
    ),
    "kms": ("KeyArn", "Arn", "ARN", "KeyId"),
    "cloudtrail": ("TrailARN", "Arn", "ARN", "Name"),
}
_RESOURCE_TYPES = {
    "BucketName": "s3_bucket",
    "Bucket": "s3_bucket",
    "Name": "s3_bucket",
    "BucketArn": "s3_bucket",
    "InstanceId": "ec2_instance",
    "GroupId": "ec2_security_group",
    "VpcId": "ec2_vpc",
    "SubnetId": "ec2_subnet",
    "NetworkInterfaceId": "ec2_network_interface",
    "NetworkAclId": "ec2_network_acl",
    "RouteTableId": "ec2_route_table",
    "NatGatewayId": "ec2_nat_gateway",
    "DBInstanceArn": "rds_instance",
    "DBInstanceIdentifier": "rds_instance",
    "DBClusterArn": "rds_cluster",
    "DBClusterIdentifier": "rds_cluster",
    "UserId": "iam_user",
    "UserName": "iam_user",
    "RoleId": "iam_role",
    "RoleName": "iam_role",
    "GroupName": "iam_group",
    "GroupId": "iam_group",
    "PolicyId": "iam_policy",
    "PolicyName": "iam_policy",
    "KeyArn": "kms_key",
    "KeyId": "kms_key",
    "TrailARN": "cloudtrail",
}
_NAME_FIELDS = (
    "BucketName",
    "Name",
    "DBInstanceIdentifier",
    "DBClusterIdentifier",
    "InstanceId",
    "GroupName",
    "UserName",
    "RoleName",
    "PolicyName",
    "TrailName",
    "KeyId",
)
_ATTRIBUTE_FIELDS = {
    "AvailabilityZone": "availability_zone",
    "DBInstanceStatus": "state",
    "Engine": "engine",
    "Encrypted": "encrypted",
    "InstanceType": "instance_type",
    "MFAEnabled": "mfa_enabled",
    "PubliclyAccessible": "publicly_accessible",
    "StorageEncrypted": "storage_encrypted",
    "VpcId": "vpc_id",
    "SubnetId": "subnet_id",
    "GroupName": "group_name",
    "GroupDescription": "description",
    "UserName": "user_name",
    "RoleName": "role_name",
    "State": "state",
    "TrailARN": "trail_arn",
}
_RELATION_FIELDS = {
    "VpcId": "vpc",
    "SubnetId": "subnet",
    "VpcSecurityGroups": "security_group",
    "SecurityGroups": "security_group",
    "NetworkInterfaces": "network_interface",
}
_REQUEST_RESOURCE_FIELDS = {
    "s3": ("Bucket", "BucketName", "Name"),
    "ec2": (
        "InstanceId",
        "GroupId",
        "VpcId",
        "SubnetId",
        "NetworkInterfaceId",
    ),
    "rds": ("DBInstanceIdentifier", "DBClusterIdentifier"),
    "iam": ("UserName", "RoleName", "GroupName", "PolicyName"),
    "kms": ("KeyId", "KeyArn"),
    "cloudtrail": ("TrailName", "Name"),
}
_TAG_ALLOWLIST = {
    "environment": "environment",
    "dataclassification": "data_classification",
    "businesscriticality": "importance",
}
_INGRESS_COLLECTION_KEYS = ("IpPermissions", "IngressRules", "ingress_rules")
_ACCESS_KEY_PATTERN = re.compile(r"^(?:AKIA|ASIA)[A-Z0-9]{16}$", re.IGNORECASE)
_SECRET_ASSIGNMENT_PATTERN = re.compile(
    r"(?i)\b(?:secret|password|token|access[_ -]?key)\b\s*[:=]\s*\S+"
)


class ReadOnlyViolationError(PermissionError):
    """Levée si une collecte demande une opération non autorisée en lecture."""


@dataclass(frozen=True)
class ReadOnlyOperation:
    """Décrit un appel de lecture unique sur un client de service injecté."""

    service: str
    operation: str
    parameters: Mapping[str, Any] = field(default_factory=dict)
    region: str | None = None


def collect_local_export(file_path: str | Path) -> list[dict[str, Any]]:
    """Charge un export JSON local et retourne des constats normalisés."""
    findings = load_scan_json(file_path)
    return [
        normalize_finding(finding, index)
        for index, finding in enumerate(findings)
    ]


def _validate_operation(operation: ReadOnlyOperation) -> None:
    if not isinstance(operation, ReadOnlyOperation):
        raise TypeError("Chaque opération doit être un ReadOnlyOperation.")
    if not isinstance(operation.service, str) or not operation.service.strip():
        raise ValueError("Le nom du service Cloud doit être une chaîne non vide.")
    if not isinstance(operation.operation, str) or not operation.operation.strip():
        raise ValueError("Le nom d'opération doit être une chaîne non vide.")
    if operation.region is not None and not isinstance(operation.region, str):
        raise TypeError("La région doit être une chaîne ou None.")
    method = operation.operation.casefold()
    if method in _SENSITIVE_READ_OPERATIONS:
        raise ReadOnlyViolationError(
            f"L'opération {operation.operation!r} lit des données secrètes et est refusée."
        )
    if method.startswith(_MUTATING_PREFIXES) or not method.startswith(_READ_ONLY_PREFIXES):
        raise ReadOnlyViolationError(
            f"L'opération {operation.operation!r} n'est pas autorisée en lecture seule."
        )
    if not isinstance(operation.parameters, Mapping):
        raise TypeError("Les paramètres d'une opération doivent être un mapping.")


def _service_client(
    client: Any,
    service: str,
    operation: str,
    region: str | None,
) -> Any:
    if isinstance(client, Mapping):
        if service not in client:
            raise ValueError(f"Aucun client injecté pour le service {service!r}.")
        return client[service]
    if callable(getattr(client, operation, None)):
        return client
    factory = getattr(client, "client", None)
    if callable(factory):
        if region is not None:
            return factory(service, region_name=region)
        return factory(service)
    raise TypeError(
        "Le client doit être un client de service, un mapping de clients ou "
        "une session avec une méthode client(service)."
    )


def _mapping_value(mapping: Mapping[str, Any], key: str) -> Any:
    if key in mapping:
        return mapping[key]
    folded = key.casefold()
    for candidate, value in mapping.items():
        if isinstance(candidate, str) and candidate.casefold() == folded:
            return value
    return None


def _iter_mappings(value: Any) -> Iterator[Mapping[str, Any]]:
    if isinstance(value, Mapping):
        yield value
        for key, child in value.items():
            if str(key).casefold() not in {"responsemetadata", "tags"}:
                yield from _iter_mappings(child)
    elif isinstance(value, (list, tuple)):
        for child in value:
            yield from _iter_mappings(child)


def _text(value: Any) -> str | None:
    if value is None or isinstance(value, (Mapping, list, tuple, set)):
        return None
    result = str(value).strip()
    return result or None


def _resource_id(
    resource: Mapping[str, Any],
    service: str,
) -> tuple[str | None, str | None]:
    fields = _RESOURCE_ID_FIELDS.get(service.casefold(), ("Arn", "ARN", "Id", "id", "uid"))
    for field_name in fields:
        value = _text(_mapping_value(resource, field_name))
        if value is not None:
            return value, _RESOURCE_TYPES.get(field_name)
    return None, None


def _safe_attributes(resource: Mapping[str, Any]) -> dict[str, Any]:
    attributes: dict[str, Any] = {}
    for source_name, target_name in _ATTRIBUTE_FIELDS.items():
        value = _mapping_value(resource, source_name)
        if isinstance(value, Mapping):
            value = _mapping_value(value, "Name") or _mapping_value(value, "name")
        if value is not None and not isinstance(value, (list, tuple, set)):
            attributes[target_name] = value

    public_block = _mapping_value(resource, "PublicAccessBlockConfiguration")
    if isinstance(public_block, Mapping):
        block_values = {
            "block_public_acls": _mapping_value(public_block, "BlockPublicAcls"),
            "ignore_public_acls": _mapping_value(public_block, "IgnorePublicAcls"),
            "block_public_policy": _mapping_value(public_block, "BlockPublicPolicy"),
            "restrict_public_buckets": _mapping_value(
                public_block,
                "RestrictPublicBuckets",
            ),
        }
        attributes.update(
            {
                key: value
                for key, value in block_values.items()
                if isinstance(value, bool)
            }
        )
        if all(isinstance(value, bool) for value in block_values.values()):
            attributes["public_access_blocked"] = all(block_values.values())

    encryption = _mapping_value(resource, "ServerSideEncryptionConfiguration")
    if isinstance(encryption, Mapping):
        rules = _mapping_value(encryption, "Rules")
        if isinstance(rules, (list, tuple)):
            for rule in rules:
                if not isinstance(rule, Mapping):
                    continue
                default = _mapping_value(rule, "ApplyServerSideEncryptionByDefault")
                if isinstance(default, Mapping):
                    algorithm = _text(_mapping_value(default, "SSEAlgorithm"))
                    if algorithm is not None:
                        attributes["encrypted"] = True
                        attributes["encryption_algorithm"] = algorithm
                        break

    if _text(_mapping_value(resource, "SerialNumber")) is not None and _text(
        _mapping_value(resource, "UserName")
    ) is not None:
        attributes["mfa_enabled"] = True

    tags = _mapping_value(resource, "Tags")
    if isinstance(tags, Mapping):
        tag_items = tags.items()
    elif isinstance(tags, (list, tuple)):
        tag_items = (
            (
                _mapping_value(tag, "Key") or _mapping_value(tag, "Name"),
                _mapping_value(tag, "Value"),
            )
            for tag in tags
            if isinstance(tag, Mapping)
        )
    else:
        tag_items = ()
    for key, value in tag_items:
        if not isinstance(key, str):
            continue
        target = _TAG_ALLOWLIST.get("".join(char for char in key.casefold() if char.isalnum()))
        safe_value = _text(value)
        if (
            target is not None
            and safe_value is not None
            and not _ACCESS_KEY_PATTERN.fullmatch(safe_value)
            and not _SECRET_ASSIGNMENT_PATTERN.search(safe_value)
        ):
            attributes[target] = safe_value

    ingress = _ingress_rules(resource)
    if ingress:
        attributes["ingress_rules"] = ingress
        attributes["publicly_exposed"] = any(
            source["public"]
            for rule in ingress
            for source in rule["sources"]
        )
    return attributes


def _ingress_rules(resource: Mapping[str, Any]) -> list[dict[str, Any]]:
    value = next(
        (
            _mapping_value(resource, key)
            for key in _INGRESS_COLLECTION_KEYS
            if _mapping_value(resource, key) is not None
        ),
        None,
    )
    if not isinstance(value, (list, tuple)):
        return []

    rules: list[dict[str, Any]] = []
    for raw_rule in value:
        if not isinstance(raw_rule, Mapping):
            continue
        sources = []
        for source_key, cidr_key in (
            ("IpRanges", "CidrIp"),
            ("Ipv6Ranges", "CidrIpv6"),
        ):
            ranges = _mapping_value(raw_rule, source_key)
            if not isinstance(ranges, (list, tuple)):
                continue
            for item in ranges:
                if not isinstance(item, Mapping):
                    continue
                cidr = _text(_mapping_value(item, cidr_key))
                if cidr is not None:
                    sources.append(
                        {
                            "cidr": cidr,
                            "public": cidr in {"0.0.0.0/0", "::/0"},
                        }
                    )
        rules.append(
            {
                "protocol": _text(_mapping_value(raw_rule, "IpProtocol")),
                "from_port": _mapping_value(raw_rule, "FromPort"),
                "to_port": _mapping_value(raw_rule, "ToPort"),
                "sources": sorted(
                    sources,
                    key=lambda source: (source["cidr"].casefold(), source["cidr"]),
                ),
            }
        )
    return rules


def _relationships(resource: Mapping[str, Any]) -> list[dict[str, str]]:
    relationships: set[tuple[str, str]] = set()
    for field_name, relation_type in _RELATION_FIELDS.items():
        value = _mapping_value(resource, field_name)
        values = value if isinstance(value, (list, tuple)) else [value]
        for item in values:
            if isinstance(item, Mapping):
                item_id = (
                    _mapping_value(item, "GroupId")
                    or _mapping_value(item, "VpcSecurityGroupId")
                    or _mapping_value(item, "NetworkInterfaceId")
                    or _mapping_value(item, "VpcId")
                    or _mapping_value(item, "SubnetId")
                    or _mapping_value(item, "UserName")
                )
            else:
                item_id = item
            text = _text(item_id)
            if text is not None:
                relationships.add((relation_type, text))
    serial_number = _text(_mapping_value(resource, "SerialNumber"))
    if serial_number is not None:
        relationships.add(("mfa_device", serial_number))
    return [
        {"type": relation_type, "resource_id": resource_id}
        for relation_type, resource_id in sorted(relationships)
    ]


def _project_resource(
    resource: Mapping[str, Any],
    service: str,
    region: str | None,
) -> dict[str, Any] | None:
    resource_id, resource_type = _resource_id(resource, service)
    if resource_id is None:
        return None
    name = next(
        (
            text
            for field_name in _NAME_FIELDS
            if (text := _text(_mapping_value(resource, field_name))) is not None
        ),
        None,
    )
    arn = next(
        (
            text
            for field_name in ("Arn", "ARN", "BucketArn", "KeyArn", "TrailARN")
            if (text := _text(_mapping_value(resource, field_name))) is not None
        ),
        None,
    )
    projected: dict[str, Any] = {
        "uid": resource_id,
        "type": resource_type or f"{service}_resource",
        "group": {"name": service},
        "attributes": _safe_attributes(resource),
        "relationships": _relationships(resource),
    }
    if name is not None:
        projected["name"] = name
    if arn is not None:
        projected["arn"] = arn
    if region is not None:
        projected["region"] = region
    return projected


def _project_request_context(
    response: Any,
    request: ReadOnlyOperation,
    service: str,
) -> dict[str, Any] | None:
    """Relie les réponses de configuration sans ID au paramètre de ressource."""
    for field_name in _REQUEST_RESOURCE_FIELDS.get(service, ()):
        resource_id = _text(_mapping_value(request.parameters, field_name))
        if resource_id is None:
            continue
        resource_type = _RESOURCE_TYPES.get(field_name, f"{service}_resource")
        name = resource_id
        projected = {
            "uid": resource_id,
            "type": resource_type,
            "group": {"name": service},
            "name": name,
            "attributes": _safe_attributes(response)
            if isinstance(response, Mapping)
            else {},
            "relationships": _relationships(response)
            if isinstance(response, Mapping)
            else [],
        }
        if request.region is not None:
            projected["region"] = request.region
        return projected
    return None


def collect_cloud_readonly(
    client: Any,
    operations: Sequence[ReadOnlyOperation],
) -> list[dict[str, Any]]:
    """Appelle uniquement les méthodes explicitement autorisées en lecture.

    Le client ou la session doit être fourni par l'appelant. Aucun client AWS,
    credential ou transport réseau n'est créé implicitement par ce module.
    Les réponses brutes ne sont jamais conservées : seuls des champs d'inventaire
    autorisés sont projetés dans les constats retournés.
    """
    requests = list(operations)
    for operation in requests:
        _validate_operation(operation)

    findings: list[dict[str, Any]] = []
    for request in requests:
        service = request.service.strip().casefold()
        service_client = _service_client(
            client,
            service,
            request.operation,
            request.region,
        )
        method = getattr(service_client, request.operation, None)
        if not callable(method):
            raise AttributeError(
                f"Le client {service!r} ne fournit pas {request.operation!r}."
            )
        response = method(**dict(request.parameters))
        resources = [
            projected
            for resource in _iter_mappings(response)
            if (projected := _project_resource(resource, service, request.region)) is not None
        ]
        if not resources:
            context_resource = _project_request_context(response, request, service)
            if context_resource is not None:
                resources.append(context_resource)
        unique_resources = {
            (resource["type"], resource["uid"]): resource
            for resource in resources
        }
        for resource in sorted(
            unique_resources.values(),
            key=lambda item: (item["uid"].casefold(), item["uid"]),
        ):
            findings.append(
                {
                    "service": service,
                    "check_id": f"inventory:{request.operation}",
                    "status_code": "INFO",
                    "collection_source": "injected_readonly_client",
                    "resources": [resource],
                }
            )
        if not unique_resources:
            findings.append(
                {
                    "service": service,
                    "check_id": f"inventory:{request.operation}",
                    "status_code": "INFO",
                    "collection_source": "injected_readonly_client",
                    "resources": [],
                }
            )
    return findings
