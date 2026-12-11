import json
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import boto3
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    OperationNotPageableError,
)

REGION = "eu-west-3"
OUTPUT_FILE = Path(__file__).resolve().parent / "aws_inventory_boto3.json"


def record_error(
    errors: list[dict[str, Any]],
    service: str,
    operation: str,
    error: Exception,
    resource: str | None = None,
) -> str:
    """Journalise les erreurs AWS avec leur contexte et retourne leur code."""
    if isinstance(error, ClientError):
        error_details = error.response.get("Error", {})
        code = str(error_details.get("Code", type(error).__name__))
        message = str(error_details.get("Message", str(error)))
    else:
        code = type(error).__name__
        message = str(error)
    errors.append({
        "service": service,
        "operation": operation,
        "resource": resource,
        "error_code": code,
        "error_type": type(error).__name__,
        "message": message,
    })
    return code


def safe_call(
    func: Callable[..., Any],
    service: str,
    operation: str,
    errors: list[dict[str, Any]],
    resource: str | None = None,
    ignore_codes: tuple[str, ...] = (),
    **kwargs: Any,
) -> tuple[Any | None, str | None]:
    """Exécute un appel AWS en lecture seule et capture les erreurs Botocore."""
    try:
        return func(**kwargs), None
    except (ClientError, BotoCoreError) as error:
        code = (
            str(error.response.get("Error", {}).get("Code", type(error).__name__))
            if isinstance(error, ClientError)
            else type(error).__name__
        )
        if code not in ignore_codes:
            record_error(errors, service, operation, error, resource=resource)
        return None, code


def _resource_hint(kwargs: Mapping[str, Any]) -> str | None:
    for key in (
        "UserName",
        "RoleName",
        "KeyId",
        "Bucket",
        "DetectorId",
        "FunctionName",
        "TopicArn",
        "QueueUrl",
        "apiId",
        "restApiId",
        "logGroupName",
    ):
        value = kwargs.get(key)
        if value is not None:
            return str(value)
    return None


_TOKEN_PAIRS = (
    ("NextToken", "NextToken"),
    ("nextToken", "nextToken"),
    ("NextMarker", "NextMarker"),
    ("Marker", "NextMarker"),
    ("Marker", "Marker"),
    ("Marker", "NextToken"),
    ("position", "position"),
    ("ContinuationToken", "ContinuationToken"),
)
_MANUAL_PAGE_SIZES: dict[tuple[str, str], tuple[str, Any]] = {
    ("apigateway", "get_rest_apis"): ("limit", 500),
    ("apigatewayv2", "get_apis"): ("MaxResults", "100"),
    ("guardduty", "list_detectors"): ("MaxResults", 50),
    ("s3", "list_buckets"): ("MaxBuckets", 1000),
    ("sqs", "list_queues"): ("MaxResults", 1000),
}


def _manual_pagination_config(
    client: Any,
    service: str,
    operation: str,
) -> tuple[str, str, str | None, Any] | None:
    """Déduit les jetons d'une API à partir du modèle Botocore installé."""
    service_model = getattr(getattr(client, "meta", None), "service_model", None)
    operation_names = getattr(service_model, "operation_names", ())
    operation_key = operation.replace("_", "").casefold()
    operation_name = next(
        (name for name in operation_names if name.casefold() == operation_key),
        None,
    )
    if service_model is None or operation_name is None:
        return None

    model = service_model.operation_model(operation_name)
    input_members = set(model.input_shape.members) if model.input_shape else set()
    output_members = set(model.output_shape.members) if model.output_shape else set()
    token_pair = next(
        (
            pair
            for pair in _TOKEN_PAIRS
            if pair[0] in input_members and pair[1] in output_members
        ),
        None,
    )
    if token_pair is None:
        return None

    page_size = _MANUAL_PAGE_SIZES.get((service, operation))
    if page_size is not None and page_size[0] not in input_members:
        page_size = None
    page_size_key, page_size_value = page_size or (None, None)
    return token_pair[0], token_pair[1], page_size_key, page_size_value


def _manual_paginate(
    client: Any,
    operation: str,
    result_key: str,
    service: str,
    errors: list[dict[str, Any]],
    resource: str | None,
    kwargs: dict[str, Any],
) -> list[Any] | None:
    """Suit manuellement les jetons standards si aucun paginator n'existe."""
    config = _manual_pagination_config(client, service, operation)
    method = getattr(client, operation, None)
    if not callable(method):
        record_error(
            errors,
            service,
            operation,
            RuntimeError("La méthode de l'opération est indisponible."),
            resource,
        )
        return None

    if config is None:
        page, error_code = safe_call(
            method,
            service,
            operation,
            errors,
            resource=resource,
            **kwargs,
        )
        if error_code is not None:
            return None
        if not isinstance(page, Mapping):
            record_error(
                errors,
                service,
                operation,
                TypeError("La réponse de l'API n'est pas un objet."),
                resource,
            )
            return None
        items = page.get(result_key)
        if items is None:
            return []
        if isinstance(items, Sequence) and not isinstance(items, (str, bytes)):
            return list(items)
        record_error(
            errors,
            service,
            operation,
            TypeError(f"Le champ {result_key} n'est pas une liste."),
            resource,
        )
        return None

    input_token, output_token, page_size_key, page_size = config
    request = dict(kwargs)
    if page_size_key is not None:
        request.setdefault(page_size_key, page_size)
    items: list[Any] = []
    seen_tokens: set[str] = set()

    while True:
        page, error_code = safe_call(
            method,
            service,
            operation,
            errors,
            resource=resource,
            **request,
        )
        if error_code is not None:
            return None
        if not isinstance(page, Mapping):
            record_error(
                errors,
                service,
                operation,
                TypeError("La réponse de pagination n'est pas un objet."),
                resource,
            )
            return None
        page_items = page.get(result_key, [])
        if isinstance(page_items, Sequence) and not isinstance(
            page_items, (str, bytes)
        ):
            items.extend(page_items)
        elif page_items:
            record_error(
                errors,
                service,
                operation,
                TypeError(f"Le champ {result_key} n'est pas une liste."),
                resource,
            )
            return None

        next_token = page.get(output_token)
        if not next_token:
            return items
        token = str(next_token)
        if token in seen_tokens or token == str(request.get(input_token, "")):
            record_error(
                errors,
                service,
                operation,
                RuntimeError("La pagination a retourné un jeton déjà utilisé."),
                resource,
            )
            return None
        seen_tokens.add(token)
        request[input_token] = next_token


def paginate(
    client: Any,
    operation: str,
    result_key: str,
    service: str,
    errors: list[dict[str, Any]],
    resource: str | None = None,
    **kwargs: Any,
) -> list[Any] | None:
    """Récupère toutes les pages, avec un repli à jetons si nécessaire."""
    resource = resource or _resource_hint(kwargs)
    try:
        paginator = client.get_paginator(operation)
    except OperationNotPageableError:
        return _manual_paginate(
            client,
            operation,
            result_key,
            service,
            errors,
            resource,
            kwargs,
        )
    except (ClientError, BotoCoreError) as error:
        record_error(errors, service, operation, error, resource)
        return None

    items: list[Any] = []
    try:
        for page in paginator.paginate(**kwargs):
            if not isinstance(page, Mapping):
                record_error(
                    errors,
                    service,
                    operation,
                    TypeError("La réponse de pagination n'est pas un objet."),
                    resource,
                )
                return None
            page_items = page.get(result_key, [])
            if isinstance(page_items, Sequence) and not isinstance(
                page_items, (str, bytes)
            ):
                items.extend(page_items)
            elif page_items is not None:
                record_error(
                    errors,
                    service,
                    operation,
                    TypeError(f"Le champ {result_key} n'est pas une liste."),
                    resource,
                )
                return None
        return items
    except (ClientError, BotoCoreError) as error:
        record_error(errors, service, operation, error, resource)
        return None


def _new_client(
    service: str,
    errors: list[dict[str, Any]],
    region_name: str | None = None,
) -> Any | None:
    """Crée un client sans laisser une erreur de configuration interrompre le scan."""
    try:
        if region_name is None:
            return boto3.client(service)
        return boto3.client(service, region_name=region_name)
    except (ClientError, BotoCoreError) as error:
        record_error(errors, service, "create_client", error)
        return None


def collect_iam(errors: list) -> dict:
    iam = _new_client("iam", errors)
    if iam is None:
        return {
            "scope": "global",
            "users": None,
            "roles": None,
            "attached_policies": None,
        }
    users_data, roles_data, policies_data = [], [], []

    # 1. Utilisateurs IAM (paginé)
    users = paginate(iam, "list_users", "Users", "iam", errors)
    for u in (users or []):
        uname = u["UserName"]
        mfa = paginate(iam, "list_mfa_devices", "MFADevices", "iam", errors, UserName=uname)
        keys = paginate(iam, "list_access_keys", "AccessKeyMetadata", "iam", errors, UserName=uname)
        attached = paginate(iam, "list_attached_user_policies", "AttachedPolicies", "iam", errors, UserName=uname)

        users_data.append({
            "name": uname,
            "arn": u["Arn"],
            "created_at": u["CreateDate"].isoformat(),
            "mfa_enabled": (len(mfa) > 0) if mfa is not None else None,
            "access_keys": [
                {"id": k["AccessKeyId"], "status": k["Status"], "created_at": k["CreateDate"].isoformat()}
                for k in (keys or [])
            ] if keys is not None else None,
            "attached_policies": [p["PolicyName"] for p in attached] if attached is not None else None,
        })

    # 2. Rôles IAM (paginé)
    roles = paginate(iam, "list_roles", "Roles", "iam", errors)
    for r in (roles or []):
        rname = r["RoleName"]
        attached = paginate(iam, "list_attached_role_policies", "AttachedPolicies", "iam", errors, RoleName=rname)
        roles_data.append({
            "name": rname,
            "arn": r["Arn"],
            "created_at": r["CreateDate"].isoformat(),
            "trust_policy": r.get("AssumeRolePolicyDocument"),
            "attached_policies": [p["PolicyName"] for p in attached] if attached is not None else None,
        })

    # 3. Politiques IAM attachées (paginé)
    policies = paginate(iam, "list_policies", "Policies", "iam", errors, OnlyAttached=True)
    for p in (policies or []):
        policies_data.append({
            "name": p["PolicyName"],
            "arn": p["Arn"],
            "default_version": p["DefaultVersionId"],
            "attachment_count": p.get("AttachmentCount"),
        })

    return {
        "scope": "global",
        "users": users_data if users is not None else None,
        "roles": roles_data if roles is not None else None,
        "attached_policies": policies_data if policies is not None else None,
    }


def collect_cloudtrail(errors: list) -> list | None:
    # DescribeTrails ne possède ni jeton de pagination ni paginator Botocore.
    ct = _new_client("cloudtrail", errors, REGION)
    if ct is None:
        return None
    resp, err = safe_call(ct.describe_trails, "cloudtrail", "describe_trails", errors)
    if err:
        return None

    trails = []
    for t in resp.get("trailList", []):
        status, s_err = safe_call(ct.get_trail_status, "cloudtrail", "get_trail_status", errors, resource=t["Name"], Name=t["TrailARN"])
        trails.append({
            "name": t["Name"],
            "arn": t["TrailARN"],
            "region": t.get("HomeRegion"),
            "is_multi_region": t.get("IsMultiRegionTrail"),
            "log_file_validation": t.get("LogFileValidationEnabled"),
            "is_logging": status.get("IsLogging") if not s_err else None,
            "s3_bucket": t.get("S3BucketName"),
        })
    return trails


def collect_cloudwatch(errors: list) -> dict:
    cw = _new_client("cloudwatch", errors, REGION)
    logs = _new_client("logs", errors, REGION)

    alarms_raw = (
        paginate(
            cw,
            "describe_alarms",
            "MetricAlarms",
            "cloudwatch",
            errors,
            AlarmTypes=["MetricAlarm"],
        )
        if cw is not None
        else None
    )
    alarms = [
        {
            "name": a["AlarmName"],
            "arn": a["AlarmArn"],
            "state": a.get("StateValue"),
            "metric": a.get("MetricName"),
            "actions_enabled": a.get("ActionsEnabled"),
        }
        for a in (alarms_raw or [])
    ] if alarms_raw is not None else None

    composite_raw = (
        paginate(
            cw,
            "describe_alarms",
            "CompositeAlarms",
            "cloudwatch",
            errors,
            AlarmTypes=["CompositeAlarm"],
        )
        if cw is not None
        else None
    )
    composite_alarms = [
        {
            "name": alarm.get("AlarmName"),
            "arn": alarm.get("AlarmArn"),
            "state": alarm.get("StateValue"),
            "actions_enabled": alarm.get("ActionsEnabled"),
            "expression": alarm.get("AlarmRule"),
        }
        for alarm in composite_raw
    ] if composite_raw is not None else None

    lgs_raw = (
        paginate(logs, "describe_log_groups", "logGroups", "logs", errors)
        if logs is not None
        else None
    )
    log_groups = []
    if lgs_raw is not None:
        for lg in lgs_raw:
            mfs = paginate(logs, "describe_metric_filters", "metricFilters", "logs", errors, logGroupName=lg["logGroupName"])
            log_groups.append({
                "name": lg["logGroupName"],
                "arn": lg.get("arn"),
                "retention_days": lg.get("retentionInDays"),
                "kms_key_id": lg.get("kmsKeyId"),
                "metric_filters_count": len(mfs) if mfs is not None else None,
            })
    else:
        log_groups = None

    return {
        "region": REGION,
        "alarms": alarms,
        "composite_alarms": composite_alarms,
        "log_groups": log_groups,
    }


def collect_kms(errors: list) -> list | None:
    kms = _new_client("kms", errors, REGION)
    if kms is None:
        return None
    keys_raw = paginate(kms, "list_keys", "Keys", "kms", errors)
    if keys_raw is None:
        return None

    keys = []
    for k in keys_raw:
        kid = k["KeyId"]
        desc, d_err = safe_call(kms.describe_key, "kms", "describe_key", errors, resource=kid, KeyId=kid)
        meta = desc.get("KeyMetadata", {}) if not d_err else {}
        manager = meta.get("KeyManager")

        # La rotation automatique n'est vérifiable que sur les clés gérées par le client (CUSTOMER)
        if manager == "CUSTOMER":
            rot, r_err = safe_call(kms.get_key_rotation_status, "kms", "get_key_rotation_status", errors, resource=kid, KeyId=kid)
            rotation_enabled = rot.get("KeyRotationEnabled") if not r_err else None
        else:
            rotation_enabled = None

        keys.append({
            "key_id": kid,
            "arn": k["KeyArn"],
            "region": REGION,
            "state": meta.get("KeyState"),
            "manager": manager,
            "rotation_enabled": rotation_enabled,
        })
    return keys


def collect_s3(errors: list) -> dict:
    s3_global = _new_client("s3", errors)
    if s3_global is None:
        return {"scope": "global_list_regional_buckets", "buckets": None}
    bucket_items = paginate(
        s3_global,
        "list_buckets",
        "Buckets",
        "s3",
        errors,
    )
    if bucket_items is None:
        return {"scope": "global_list_regional_buckets", "buckets": None}

    buckets = []
    for b in bucket_items:
        bname = b["Name"]

        # 1. Récupérer la vraie région du bucket (None => us-east-1 sur AWS)
        loc_resp, loc_err = safe_call(s3_global.get_bucket_location, "s3", "get_bucket_location", errors, resource=bname, Bucket=bname)
        bucket_region = (loc_resp.get("LocationConstraint") or "us-east-1") if not loc_err else None

        # Client régional adapté au bucket
        s3_reg = (
            _new_client("s3", errors, bucket_region)
            if bucket_region
            else s3_global
        )
        if s3_reg is None:
            buckets.append(
                {
                    "name": bname,
                    "region": bucket_region,
                    "created_at": b["CreationDate"].isoformat(),
                    "public_access_block": None,
                    "encryption_enabled": None,
                    "versioning_status": None,
                }
            )
            continue

        # 2. Public Access Block (3 états : dict / False / None)
        pab, pab_err = safe_call(
            s3_reg.get_public_access_block, "s3", "get_public_access_block", errors,
            resource=bname, ignore_codes=("NoSuchPublicAccessBlockConfiguration",), Bucket=bname
        )
        if pab_err == "NoSuchPublicAccessBlockConfiguration":
            pab_state = False  # Réellement absent
        elif pab_err is None:
            pab_state = pab.get("PublicAccessBlockConfiguration")  # Configuré
        else:
            pab_state = None  # Indéterminé (ex. AccessDenied)

        # 3. Chiffrement par défaut (3 états : True / False / None)
        enc, enc_err = safe_call(
            s3_reg.get_bucket_encryption, "s3", "get_bucket_encryption", errors,
            resource=bname, ignore_codes=("ServerSideEncryptionConfigurationNotFoundError",), Bucket=bname
        )
        if enc_err == "ServerSideEncryptionConfigurationNotFoundError":
            enc_enabled = False
        elif enc_err is None:
            encryption_configuration = (
                enc.get("ServerSideEncryptionConfiguration")
                if isinstance(enc, Mapping)
                else None
            )
            enc_enabled = (
                isinstance(encryption_configuration, Mapping)
                if encryption_configuration is not None
                else None
            )
        else:
            enc_enabled = None

        # 4. Versioning (3 états : Enabled / Suspended-Disabled / None)
        ver, ver_err = safe_call(s3_reg.get_bucket_versioning, "s3", "get_bucket_versioning", errors, resource=bname, Bucket=bname)
        # Sans Status, GetBucketVersioning indique qu'aucun versioning n'a été activé.
        versioning = ver.get("Status", "Disabled") if not ver_err else None

        buckets.append({
            "name": bname,
            "region": bucket_region,
            "created_at": b["CreationDate"].isoformat(),
            "public_access_block": pab_state,
            "encryption_enabled": enc_enabled,
            "versioning_status": versioning,
        })

    return {"scope": "global_list_regional_buckets", "buckets": buckets}


def collect_ec2_network(errors: list) -> dict:
    ec2 = _new_client("ec2", errors, REGION)
    vpcs_raw = (
        paginate(ec2, "describe_vpcs", "Vpcs", "ec2", errors)
        if ec2 is not None
        else None
    )
    sgs_raw = (
        paginate(ec2, "describe_security_groups", "SecurityGroups", "ec2", errors)
        if ec2 is not None
        else None
    )

    vpcs = [
        {"id": v["VpcId"], "cidr": v.get("CidrBlock"), "is_default": v.get("IsDefault")}
        for v in (vpcs_raw or [])
    ] if vpcs_raw is not None else None

    sgs = [
        {
            "id": sg["GroupId"],
            "name": sg.get("GroupName"),
            "vpc_id": sg.get("VpcId"),
            "ingress_rules": sg.get("IpPermissions"),
        }
        for sg in (sgs_raw or [])
    ] if sgs_raw is not None else None

    return {"region": REGION, "vpcs": vpcs, "security_groups": sgs}


def collect_account_identity(errors: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Récupère l'identité du principal AWS sans collecter d'identifiants secrets."""
    sts = _new_client("sts", errors, REGION)
    if sts is None:
        return None
    identity, error_code = safe_call(
        sts.get_caller_identity,
        "sts",
        "get_caller_identity",
        errors,
    )
    if error_code is not None:
        return None
    return {
        "Account": identity.get("Account"),
        "Arn": identity.get("Arn"),
        "UserId": identity.get("UserId"),
    }


def collect_guardduty(errors: list[dict[str, Any]]) -> dict[str, Any]:
    client = _new_client("guardduty", errors, REGION)
    if client is None:
        return {"region": REGION, "detectors": None}

    detector_ids = paginate(
        client,
        "list_detectors",
        "DetectorIds",
        "guardduty",
        errors,
    )
    if detector_ids is None:
        return {"region": REGION, "detectors": None}

    detectors = []
    for detector_id in detector_ids:
        detector, error_code = safe_call(
            client.get_detector,
            "guardduty",
            "get_detector",
            errors,
            resource=detector_id,
            DetectorId=detector_id,
        )
        configuration = None
        if error_code is None:
            configuration = {
                "status": detector.get("Status"),
                "finding_publishing_frequency": detector.get(
                    "FindingPublishingFrequency"
                ),
                "service_role": detector.get("ServiceRole"),
                "created_at": detector.get("CreatedAt"),
                "updated_at": detector.get("UpdatedAt"),
                "data_sources": detector.get("DataSources"),
                "features": detector.get("Features"),
                "tags": detector.get("Tags"),
            }
        detectors.append(
            {
                "id": detector_id,
                "configuration": configuration,
            }
        )
    return {"region": REGION, "detectors": detectors}


def _lambda_configuration(configuration: Mapping[str, Any]) -> dict[str, Any]:
    """Projette la configuration Lambda utile sans copier les valeurs d'environnement."""
    environment = configuration.get("Environment")
    variables = environment.get("Variables") if isinstance(environment, Mapping) else None
    environment_names = (
        sorted(str(name) for name in variables)
        if isinstance(variables, Mapping)
        else None
    )

    vpc = configuration.get("VpcConfig")
    vpc_configuration = (
        {
            "vpc_id": vpc.get("VpcId"),
            "subnet_ids": vpc.get("SubnetIds"),
            "security_group_ids": vpc.get("SecurityGroupIds"),
        }
        if isinstance(vpc, Mapping)
        else None
    )
    dead_letter = configuration.get("DeadLetterConfig")
    dead_letter_target = (
        dead_letter.get("TargetArn")
        if isinstance(dead_letter, Mapping)
        else None
    )
    tracing = configuration.get("TracingConfig")
    tracing_mode = tracing.get("Mode") if isinstance(tracing, Mapping) else None
    logging = configuration.get("LoggingConfig")
    logging_configuration = (
        {
            key: logging.get(key)
            for key in (
                "LogFormat",
                "LogGroup",
                "ApplicationLogLevel",
                "SystemLogLevel",
            )
        }
        if isinstance(logging, Mapping)
        else None
    )
    layers = configuration.get("Layers")

    return {
        "arn": configuration.get("FunctionArn"),
        "runtime": configuration.get("Runtime"),
        "role": configuration.get("Role"),
        "handler": configuration.get("Handler"),
        "package_type": configuration.get("PackageType"),
        "architectures": configuration.get("Architectures"),
        "timeout": configuration.get("Timeout"),
        "memory_size": configuration.get("MemorySize"),
        "ephemeral_storage": configuration.get("EphemeralStorage"),
        "kms_key_arn": configuration.get("KMSKeyArn"),
        "environment_variable_names": environment_names,
        "environment_error": (
            environment.get("Error")
            if isinstance(environment, Mapping)
            else None
        ),
        "vpc": vpc_configuration,
        "dead_letter_target_arn": dead_letter_target,
        "tracing_mode": tracing_mode,
        "layers": (
            [layer.get("Arn") for layer in layers if isinstance(layer, Mapping)]
            if isinstance(layers, Sequence) and not isinstance(layers, (str, bytes))
            else None
        ),
        "state": configuration.get("State"),
        "last_update_status": configuration.get("LastUpdateStatus"),
        "logging": logging_configuration,
    }


def collect_lambda(errors: list[dict[str, Any]]) -> dict[str, Any]:
    client = _new_client("lambda", errors, REGION)
    if client is None:
        return {"region": REGION, "functions": None}

    functions_raw = paginate(
        client,
        "list_functions",
        "Functions",
        "lambda",
        errors,
    )
    if functions_raw is None:
        return {"region": REGION, "functions": None}

    functions = []
    for summary in functions_raw:
        function_name = summary.get("FunctionName")
        configuration = None
        if function_name is None:
            record_error(
                errors,
                "lambda",
                "get_function_configuration",
                ValueError("FunctionName absent de list_functions."),
                resource=summary.get("FunctionArn"),
            )
        else:
            details, error_code = safe_call(
                client.get_function_configuration,
                "lambda",
                "get_function_configuration",
                errors,
                resource=function_name,
                FunctionName=function_name,
            )
            if error_code is None:
                configuration = _lambda_configuration(details)
        functions.append(
            {
                "name": function_name,
                "arn": summary.get("FunctionArn"),
                "configuration": configuration,
            }
        )
    return {"region": REGION, "functions": functions}


def collect_sns(errors: list[dict[str, Any]]) -> dict[str, Any]:
    client = _new_client("sns", errors, REGION)
    if client is None:
        return {"region": REGION, "topics": None}

    topics_raw = paginate(client, "list_topics", "Topics", "sns", errors)
    if topics_raw is None:
        return {"region": REGION, "topics": None}

    useful_attributes = (
        "Owner",
        "Policy",
        "KmsMasterKeyId",
        "SignatureVersion",
        "SubscriptionsConfirmed",
        "SubscriptionsPending",
        "SubscriptionsDeleted",
        "FifoTopic",
        "ContentBasedDeduplication",
        "ArchivePolicy",
    )
    topics = []
    for topic in topics_raw:
        topic_arn = topic.get("TopicArn")
        attributes = None
        if topic_arn is None:
            record_error(
                errors,
                "sns",
                "get_topic_attributes",
                ValueError("TopicArn absent de list_topics."),
            )
        else:
            response, error_code = safe_call(
                client.get_topic_attributes,
                "sns",
                "get_topic_attributes",
                errors,
                resource=topic_arn,
                TopicArn=topic_arn,
            )
            if error_code is None:
                raw_attributes = response.get("Attributes")
                if isinstance(raw_attributes, Mapping):
                    attributes = {
                        key: raw_attributes.get(key)
                        for key in useful_attributes
                    }
        topics.append(
            {
                "arn": topic_arn,
                "name": topic_arn.rsplit(":", 1)[-1] if topic_arn else None,
                "attributes": attributes,
            }
        )
    return {"region": REGION, "topics": topics}


def collect_sqs(errors: list[dict[str, Any]]) -> dict[str, Any]:
    client = _new_client("sqs", errors, REGION)
    if client is None:
        return {"region": REGION, "queues": None}

    queue_urls = paginate(client, "list_queues", "QueueUrls", "sqs", errors)
    if queue_urls is None:
        return {"region": REGION, "queues": None}

    attribute_names = [
        "QueueArn",
        "Policy",
        "VisibilityTimeout",
        "MessageRetentionPeriod",
        "KmsMasterKeyId",
        "KmsDataKeyReusePeriodSeconds",
        "SqsManagedSseEnabled",
        "RedrivePolicy",
        "RedriveAllowPolicy",
        "FifoQueue",
        "ContentBasedDeduplication",
    ]
    queues = []
    for queue_url in queue_urls:
        attributes = None
        response, error_code = safe_call(
            client.get_queue_attributes,
            "sqs",
            "get_queue_attributes",
            errors,
            resource=queue_url,
            QueueUrl=queue_url,
            AttributeNames=attribute_names,
        )
        if error_code is None:
            raw_attributes = response.get("Attributes")
            if isinstance(raw_attributes, Mapping):
                attributes = {
                    key: raw_attributes.get(key)
                    for key in attribute_names
                }
        queues.append(
            {
                "url": queue_url,
                "name": queue_url.rsplit("/", 1)[-1],
                "arn": attributes.get("QueueArn") if attributes is not None else None,
                "attributes": attributes,
            }
        )
    return {"region": REGION, "queues": queues}


def collect_apigateway(errors: list[dict[str, Any]]) -> dict[str, Any]:
    rest_client = _new_client("apigateway", errors, REGION)
    v2_client = _new_client("apigatewayv2", errors, REGION)

    rest_raw = (
        paginate(
            rest_client,
            "get_rest_apis",
            "items",
            "apigateway",
            errors,
        )
        if rest_client is not None
        else None
    )
    http_raw = (
        paginate(
            v2_client,
            "get_apis",
            "Items",
            "apigatewayv2",
            errors,
        )
        if v2_client is not None
        else None
    )
    rest_apis = (
        [
            {
                "id": api.get("id"),
                "name": api.get("name"),
                "created_at": api.get("createdDate"),
                "version": api.get("version"),
                "endpoint_configuration": api.get("endpointConfiguration"),
                "disable_execute_api_endpoint": api.get("disableExecuteApiEndpoint"),
                "api_key_source": api.get("apiKeySource"),
                "security_policy": api.get("securityPolicy"),
                "policy": api.get("policy"),
                "tags": api.get("tags"),
            }
            for api in rest_raw
        ]
        if rest_raw is not None
        else None
    )
    http_apis = (
        [
            {
                "id": api.get("ApiId"),
                "name": api.get("Name"),
                "protocol_type": api.get("ProtocolType"),
                "api_endpoint": api.get("ApiEndpoint"),
                "created_at": api.get("CreatedDate"),
                "disable_execute_api_endpoint": api.get("DisableExecuteApiEndpoint"),
                "ip_address_type": api.get("IpAddressType"),
                "cors_configuration": api.get("CorsConfiguration"),
                "tags": api.get("Tags"),
            }
            for api in http_raw
            if api.get("ProtocolType") == "HTTP"
        ]
        if http_raw is not None
        else None
    )
    return {
        "region": REGION,
        "rest_apis": rest_apis,
        "http_apis": http_apis,
    }


def _safe_collect(
    collector: Callable[[list[dict[str, Any]]], Any],
    service: str,
    errors: list[dict[str, Any]],
    fallback: Any,
) -> Any:
    """Isole un échec Botocore imprévu au périmètre d'un collecteur."""
    try:
        return collector(errors)
    except (ClientError, BotoCoreError) as error:
        operation = getattr(collector, "__name__", type(collector).__name__)
        record_error(errors, service, operation, error)
        return fallback


def collect_inventory(errors: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Assemble l'inventaire en isolant les erreurs capturées par service."""
    error_log = errors if errors is not None else []
    return {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "target_region": REGION,
        "account": _safe_collect(
            collect_account_identity, "sts", error_log, None
        ),
        "iam": _safe_collect(
            collect_iam,
            "iam",
            error_log,
            {
                "scope": "global",
                "users": None,
                "roles": None,
                "attached_policies": None,
            },
        ),
        "cloudtrail": _safe_collect(
            collect_cloudtrail, "cloudtrail", error_log, None
        ),
        "cloudwatch": _safe_collect(
            collect_cloudwatch,
            "cloudwatch",
            error_log,
            {
                "region": REGION,
                "alarms": None,
                "composite_alarms": None,
                "log_groups": None,
            },
        ),
        "kms": _safe_collect(collect_kms, "kms", error_log, None),
        "s3": _safe_collect(
            collect_s3,
            "s3",
            error_log,
            {"scope": "global_list_regional_buckets", "buckets": None},
        ),
        "network": _safe_collect(
            collect_ec2_network,
            "ec2",
            error_log,
            {"region": REGION, "vpcs": None, "security_groups": None},
        ),
        "guardduty": _safe_collect(
            collect_guardduty,
            "guardduty",
            error_log,
            {"region": REGION, "detectors": None},
        ),
        "lambda": _safe_collect(
            collect_lambda,
            "lambda",
            error_log,
            {"region": REGION, "functions": None},
        ),
        "sns": _safe_collect(
            collect_sns,
            "sns",
            error_log,
            {"region": REGION, "topics": None},
        ),
        "sqs": _safe_collect(
            collect_sqs,
            "sqs",
            error_log,
            {"region": REGION, "queues": None},
        ),
        "apigateway": _safe_collect(
            collect_apigateway,
            "apigateway",
            error_log,
            {"region": REGION, "rest_apis": None, "http_apis": None},
        ),
        "errors": error_log,
    }


def main() -> None:
    print(f"Collecte Boto3 (lecture seule, paginée) sur la région {REGION}...")
    inventory = collect_inventory()

    with OUTPUT_FILE.open("w", encoding="utf-8") as f:
        json.dump(inventory, f, indent=2, ensure_ascii=False, default=str)

    def fmt_len(value: Any) -> int | str:
        if value is None:
            return "indisponible"
        if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
            return len(value)
        if isinstance(value, Mapping):
            return len(value)
        return "indisponible"

    print(f"\nInventaire sauvegardé dans : {OUTPUT_FILE}")
    print(f"  - Compte AWS     : {'récupéré' if inventory['account'] is not None else 'indisponible'}")
    print(f"  - IAM (global)   : Users={fmt_len(inventory['iam']['users'])}, Roles={fmt_len(inventory['iam']['roles'])}, Policies={fmt_len(inventory['iam']['attached_policies'])}")
    print(f"  - CloudTrail     : {fmt_len(inventory['cloudtrail'])}")
    print(
        "  - CloudWatch     : "
        f"MetricAlarms={fmt_len(inventory['cloudwatch']['alarms'])}, "
        f"CompositeAlarms={fmt_len(inventory['cloudwatch']['composite_alarms'])}, "
        f"LogGroups={fmt_len(inventory['cloudwatch']['log_groups'])}"
    )
    print(f"  - KMS Keys       : {fmt_len(inventory['kms'])}")
    print(f"  - S3 Buckets     : {fmt_len(inventory['s3']['buckets'])}")
    print(f"  - Network (EC2)  : VPCs={fmt_len(inventory['network']['vpcs'])}, SGs={fmt_len(inventory['network']['security_groups'])}")
    print(f"  - GuardDuty      : {fmt_len(inventory['guardduty']['detectors'])}")
    print(f"  - Lambda         : {fmt_len(inventory['lambda']['functions'])}")
    print(f"  - SNS Topics     : {fmt_len(inventory['sns']['topics'])}")
    print(f"  - SQS Queues     : {fmt_len(inventory['sqs']['queues'])}")
    print(
        "  - API Gateway    : "
        f"REST={fmt_len(inventory['apigateway']['rest_apis'])}, "
        f"HTTP={fmt_len(inventory['apigateway']['http_apis'])}"
    )
    print(f"  - Erreurs API    : {len(inventory['errors'])}")


if __name__ == "__main__":
    main()