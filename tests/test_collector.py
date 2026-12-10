"""Tests du collecteur local et de son adaptateur Cloud en lecture seule."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from agents.cartographe import run_cartographe
from core.collector import (
    ReadOnlyOperation,
    ReadOnlyViolationError,
    collect_cloud_readonly,
    collect_local_export,
)
from core.loader import normalize_finding


class FakeEc2Client:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def describe_instances(self, **_kwargs: Any) -> dict[str, Any]:
        self.calls.append("describe_instances")
        return {
            "Reservations": [
                {
                    "Instances": [
                        {
                            "InstanceId": "i-fixture-001",
                            "InstanceType": "t3.micro",
                            "State": {"Name": "running"},
                            "VpcId": "vpc-fixture-001",
                            "SubnetId": "subnet-fixture-001",
                            "SecurityGroups": [
                                {
                                    "GroupId": "sg-fixture-001",
                                    "GroupName": "edge",
                                    "IpPermissions": [
                                        {
                                            "IpProtocol": "tcp",
                                            "FromPort": 22,
                                            "ToPort": 22,
                                            "IpRanges": [
                                                {"CidrIp": "0.0.0.0/0"}
                                            ],
                                        }
                                    ],
                                }
                            ],
                            "SecretAccessKey": "must-not-be-collected",
                        }
                    ]
                }
            ]
        }

    def create_instance(self, **_kwargs: Any) -> None:
        self.calls.append("create_instance")


class FakeS3Client:
    def get_public_access_block(self, **_kwargs: Any) -> dict[str, Any]:
        return {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            },
            "SecretAccessKey": "must-not-be-collected",
        }


class FakeRdsClient:
    def describe_db_instances(self, **_kwargs: Any) -> dict[str, Any]:
        return {
            "DBInstances": [
                {
                    "DBInstanceIdentifier": "fixture-db",
                    "DBInstanceArn": "arn:aws:rds:eu-west-3:000000000000:db:fixture-db",
                    "Engine": "postgres",
                    "PubliclyAccessible": True,
                    "StorageEncrypted": False,
                    "VpcSecurityGroups": [
                        {"VpcSecurityGroupId": "sg-db-fixture"}
                    ],
                }
            ]
        }


class FakeIamClient:
    def list_mfa_devices(self, **_kwargs: Any) -> dict[str, Any]:
        return {
            "MFADevices": [
                {
                    "UserName": "fixture-user",
                    "SerialNumber": "arn:aws:iam::000000000000:mfa/fixture-user",
                }
            ]
        }


class FakeSession:
    def __init__(self, clients: dict[str, Any]) -> None:
        self.clients = clients
        self.client_calls: list[tuple[str, str | None]] = []

    def client(self, service: str, region_name: str | None = None) -> Any:
        self.client_calls.append((service, region_name))
        return self.clients[service]


class CollectorTests(unittest.TestCase):
    def test_collects_and_normalizes_a_local_scan_export(self) -> None:
        source_finding = {
            "service": "s3",
            "status_code": "FAIL",
            "resources": [
                {
                    "uid": "fixture-bucket",
                    "name": "fixture-bucket",
                    "group": {"name": "s3"},
                }
            ],
        }
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "export.json"
            path.write_text(
                json.dumps({"findings": [source_finding]}),
                encoding="utf-8",
            )

            collected = collect_local_export(path)

        self.assertEqual(len(collected), 1)
        self.assertEqual(collected[0]["service"], "s3")
        self.assertEqual(collected[0]["status"], "FAIL")
        self.assertEqual(collected[0]["resource_id"], "fixture-bucket")
        self.assertEqual(collected[0]["raw"], source_finding)

    def test_readonly_cloud_collection_projects_resources_and_relations(self) -> None:
        ec2 = FakeEc2Client()
        collected = collect_cloud_readonly(
            {"ec2": ec2},
            [
                ReadOnlyOperation(
                    service="ec2",
                    operation="describe_instances",
                    parameters={"InstanceIds": ["i-fixture-001"]},
                    region="eu-west-3",
                )
            ],
        )
        inventory = run_cartographe(collected)
        by_id = {
            resource["resource_id"]: resource
            for resource in inventory["resources"]
        }
        instance = by_id["i-fixture-001"]
        security_group = by_id["sg-fixture-001"]

        self.assertEqual(ec2.calls, ["describe_instances"])
        self.assertEqual(inventory["unique_resources"], 2)
        self.assertEqual(instance["type"], "ec2_instance")
        self.assertEqual(instance["attributes"]["state"], "running")
        self.assertEqual(
            {relation["resource_id"] for relation in instance["relationships"]},
            {"vpc-fixture-001", "subnet-fixture-001", "sg-fixture-001"},
        )
        self.assertTrue(security_group["attributes"]["publicly_exposed"])
        self.assertNotIn(
            "must-not-be-collected",
            json.dumps(collected, ensure_ascii=False),
        )
        self.assertEqual(
            normalize_finding(collected[0], 0)["service"],
            "ec2",
        )

    def test_projects_storage_database_and_identity_security_attributes(self) -> None:
        session = FakeSession(
            {
                "s3": FakeS3Client(),
                "rds": FakeRdsClient(),
                "iam": FakeIamClient(),
            }
        )
        collected = collect_cloud_readonly(
            session,
            [
                ReadOnlyOperation(
                    "s3",
                    "get_public_access_block",
                    {"Bucket": "fixture-bucket"},
                    "eu-west-3",
                ),
                ReadOnlyOperation("rds", "describe_db_instances", region="eu-west-3"),
                ReadOnlyOperation("iam", "list_mfa_devices"),
            ],
        )
        inventory = run_cartographe(collected)
        by_id = {
            resource["resource_id"]: resource
            for resource in inventory["resources"]
        }

        bucket = by_id["fixture-bucket"]
        database = by_id["arn:aws:rds:eu-west-3:000000000000:db:fixture-db"]
        user = by_id["fixture-user"]
        self.assertFalse(bucket["attributes"]["public_access_blocked"])
        self.assertTrue(database["attributes"]["publicly_accessible"])
        self.assertFalse(database["attributes"]["storage_encrypted"])
        self.assertTrue(user["attributes"]["mfa_enabled"])
        self.assertEqual(
            session.client_calls,
            [("s3", "eu-west-3"), ("rds", "eu-west-3"), ("iam", None)],
        )
        self.assertEqual(
            user["relationships"],
            [
                {
                    "type": "mfa_device",
                    "resource_id": "arn:aws:iam::000000000000:mfa/fixture-user",
                }
            ],
        )

    def test_mutating_or_secret_read_operations_are_rejected_before_any_call(self) -> None:
        ec2 = FakeEc2Client()
        for operation in (
            "create_instance",
            "delete_instance",
            "put_bucket_policy",
            "update_user",
            "attach_role_policy",
            "modify_security_group",
        ):
            with self.subTest(operation=operation):
                with self.assertRaises(ReadOnlyViolationError):
                    collect_cloud_readonly(
                        {"ec2": ec2},
                        [
                            ReadOnlyOperation("ec2", "describe_instances"),
                            ReadOnlyOperation("ec2", operation),
                        ],
                    )
        with self.assertRaises(ReadOnlyViolationError):
            collect_cloud_readonly(
                {"s3": FakeS3Client()},
                [ReadOnlyOperation("s3", "get_secret_value")],
            )
        self.assertEqual(ec2.calls, [])


if __name__ == "__main__":
    unittest.main()
