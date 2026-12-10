"""Tests locaux pour l'inventaire déterministe du Cartographe."""

from __future__ import annotations

import copy
import unittest

from agents.cartographe import run_cartographe
from core.loader import normalize_finding


class CartographeTests(unittest.TestCase):
    def test_groups_normalized_findings_by_resource_and_sorts_statuses(self) -> None:
        findings = [
            {
                "resource_id": "arn:aws:s3:::example-bucket",
                "name": "example-bucket",
                "service": "S3",
                "region": "eu-west-3",
                "status": "FAIL",
            },
            {
                "resource_id": "arn:aws:s3:::example-bucket",
                "name": "example-bucket",
                "service": "s3",
                "region": "eu-west-3",
                "status": "PASS",
            },
        ]

        result = run_cartographe(findings)

        self.assertEqual(result["total_findings"], 2)
        self.assertEqual(result["unique_resources"], 1)
        self.assertEqual(result["by_service"], {"s3": 2})
        self.assertEqual(result["by_status"], {"FAIL": 1, "PASS": 1})
        self.assertEqual(result["resources"][0]["statuses"], ["FAIL", "PASS"])
        self.assertEqual(result["resources"][0]["name"], "example-bucket")

    def test_reads_raw_ocsf_resource_and_prefers_status_code(self) -> None:
        finding = {
            "status": "New",
            "status_code": "FAIL",
            "finding_info": {"uid": "control-finding-uid"},
            "resources": [
                {
                    "uid": "arn:aws:iam::000000000000:user/test-user",
                    "name": "test-user",
                    "region": "eu-west-3",
                    "group": {"name": "iam"},
                }
            ],
        }

        result = run_cartographe([finding])

        self.assertEqual(result["by_status"], {"FAIL": 1})
        self.assertEqual(result["by_service"], {"iam": 1})
        self.assertEqual(result["resources"][0]["resource_id"], finding["resources"][0]["uid"])

    def test_includes_multiple_assets_and_relationships_from_one_finding(self) -> None:
        finding = {
            "service": "ec2",
            "status_code": "INFO",
            "resources": [
                {
                    "uid": "i-fixture",
                    "type": "ec2_instance",
                    "relationships": [
                        {"type": "security_group", "resource_id": "sg-fixture"}
                    ],
                    "attributes": {"state": "running"},
                },
                {
                    "uid": "sg-fixture",
                    "type": "ec2_security_group",
                    "attributes": {"publicly_exposed": True},
                },
            ],
        }

        result = run_cartographe([finding])
        resources = {
            resource["resource_id"]: resource
            for resource in result["resources"]
        }

        self.assertEqual(result["total_findings"], 1)
        self.assertEqual(result["unique_resources"], 2)
        self.assertEqual(resources["i-fixture"]["attributes"]["state"], "running")
        self.assertEqual(
            resources["i-fixture"]["relationships"],
            [{"type": "security_group", "resource_id": "sg-fixture"}],
        )
        self.assertTrue(resources["sg-fixture"]["attributes"]["publicly_exposed"])

    def test_uses_name_as_fallback_and_does_not_mutate_input(self) -> None:
        findings = [
            {
                "resource_id": None,
                "service": "s3",
                "region": "eu-west-3",
                "raw": {
                    "resources": [{"name": "bucket-without-id"}],
                    "status_code": "PASS",
                },
            }
        ]
        original = copy.deepcopy(findings)

        result = run_cartographe(findings)

        self.assertEqual(findings, original)
        self.assertEqual(result["unique_resources"], 1)
        self.assertIsNone(result["resources"][0]["resource_id"])
        self.assertEqual(result["resources"][0]["name"], "bucket-without-id")

    def test_resource_name_is_not_misreported_as_resource_id(self) -> None:
        result = run_cartographe([{"resource": {"name": "bucket"}, "service": "s3"}])

        self.assertEqual(result["unique_resources"], 1)
        self.assertIsNone(result["resources"][0]["resource_id"])
        self.assertEqual(result["resources"][0]["name"], "bucket")

    def test_does_not_treat_finding_uid_as_resource_id(self) -> None:
        normalized = normalize_finding(
            {"finding_info": {"uid": "control-finding-uid"}, "status_code": "PASS"},
            0,
        )

        result = run_cartographe([normalized])

        self.assertEqual(result["total_findings"], 1)
        self.assertEqual(result["unique_resources"], 0)
        self.assertEqual(result["resources"], [])
        self.assertEqual(result["by_status"], {"PASS": 1})


if __name__ == "__main__":
    unittest.main()
