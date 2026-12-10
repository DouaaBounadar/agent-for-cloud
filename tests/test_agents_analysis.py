"""Tests locaux pour les agents Analyste et Evaluateur."""

from __future__ import annotations

import copy
import unittest

from agents.analyste import run_analyste
from agents.evaluateur import run_evaluateur
from core.diff_engine import compute_diff
from core.enrichers import enrich_findings
from core.loader import normalize_finding


class AnalysteTests(unittest.TestCase):
    def test_summarizes_changes_cis_nvd_and_security_drifts(self) -> None:
        baseline = [
            {
                "finding_info": {"uid": "synthetic-iam-mfa"},
                "service": "iam",
                "status_code": "PASS",
                "message": "MFA is enabled.",
            },
            {
                "finding_info": {"uid": "synthetic-s3-public"},
                "service": "s3",
                "status_code": "FAIL",
                "message": "Bucket is publicly accessible CVE-2024-12345.",
            },
            {
                "finding_info": {"uid": "synthetic-ec2-old"},
                "service": "ec2",
                "status_code": "PASS",
            },
        ]
        current = [
            {
                "finding_info": {"uid": "synthetic-iam-mfa"},
                "service": "iam",
                "status_code": "FAIL",
                "message": "MFA is disabled.",
            },
            baseline[1],
            {
                "finding_info": {"uid": "synthetic-iam-added"},
                "service": "iam",
                "status_code": "FAIL",
                "message": "MFA is disabled for this new user.",
            },
        ]
        before = copy.deepcopy((baseline, current))
        diff = compute_diff(baseline, current)
        enriched = enrich_findings(current, drifted_keys=diff)

        result = run_analyste(diff, enriched)

        self.assertEqual(
            result["change_counts"],
            {"added": 1, "removed": 1, "modified": 1},
        )
        self.assertEqual(result["total_changes"], 3)
        self.assertEqual(len(result["drifts"]), 2)
        self.assertEqual(result["by_service"]["iam"]["modified"], 1)
        self.assertEqual(result["by_service"]["ec2"]["removed"], 1)
        self.assertEqual(result["by_cis_family"]["iam"]["added"], 1)
        s3_notable = next(
            item for item in result["notable_findings"] if item["service"] == "s3"
        )
        self.assertEqual(s3_notable["nvd_context"]["detected_cves"], ["CVE-2024-12345"])
        self.assertEqual((baseline, current), before)

    def test_informational_modification_is_not_classified_as_drift(self) -> None:
        baseline = [{"finding_info": {"uid": "synthetic-check"}, "status_code": "PASS"}]
        current = [
            {
                "finding_info": {"uid": "synthetic-check"},
                "status_code": "PASS",
                "message": "Description only changed.",
            }
        ]

        result = run_analyste(compute_diff(baseline, current))

        self.assertEqual(result["change_counts"]["modified"], 1)
        self.assertEqual(result["drifts"], [])
        self.assertEqual(result["modified_keys"], ["finding_info.uid:\"synthetic-check\""])

    def test_matches_normalized_enrichment_back_to_raw_diff(self) -> None:
        baseline = [
            {
                "finding_info": {"uid": "synthetic-cross-format"},
                "service": "iam",
                "status_code": "PASS",
            }
        ]
        current = [
            {
                "finding_info": {"uid": "synthetic-cross-format"},
                "service": "iam",
                "status_code": "FAIL",
                "message": "MFA is disabled.",
            }
        ]
        diff = compute_diff(baseline, current)
        normalized = [normalize_finding(current[0], 0)]
        enriched = enrich_findings(normalized, drifted_keys=diff)

        result = run_analyste(diff, enriched)

        self.assertEqual(len(result["drifts"]), 1)
        self.assertIsNotNone(result["drifts"][0]["risk_score"])


class EvaluateurTests(unittest.TestCase):
    def test_prioritizes_score_severity_and_drift_deterministically(self) -> None:
        findings = [
            {
                "key": "low-risk",
                "risk_score": 15,
                "severity_level": "LOW",
                "status": "WARN",
            },
            {
                "key": "high-risk-drift",
                "risk_score": 65,
                "severity_level": "HIGH",
                "status": "FAIL",
                "is_drifted": True,
            },
            {
                "key": "critical-risk",
                "risk_score": 91,
                "severity_level": "CRITICAL",
                "status": "FAIL",
            },
        ]

        result = run_evaluateur(findings)

        self.assertEqual(
            [item["key"] for item in result["priority_items"]],
            ["critical-risk", "high-risk-drift", "low-risk"],
        )
        self.assertEqual(result["severity_counts"]["CRITICAL"], 1)
        self.assertEqual(result["severity_counts"]["HIGH"], 1)
        self.assertEqual(result["drifted_count"], 1)
        self.assertTrue(all(item["priority_reason"] for item in result["priority_items"]))
        self.assertEqual(result["alert_summary"]["total"], 2)
        self.assertEqual(result["alert_summary"]["high"], 1)
        self.assertEqual(result["alert_summary"]["drifts"], 1)
        self.assertEqual(
            [alert["alert_type"] for alert in result["alerts"]],
            ["high_risk_finding", "security_drift"],
        )

    def test_accepts_analyst_output_and_handles_unknown_risk(self) -> None:
        analysis = {
            "priority_findings": [
                {
                    "key": "check-a",
                    "service": "iam",
                    "status": "FAIL",
                    "risk_score": None,
                    "severity_level": "HIGH",
                    "is_drifted": True,
                    "title": "MFA disabled",
                }
            ]
        }

        result = run_evaluateur(analysis)

        self.assertEqual(result["total_items"], 1)
        self.assertEqual(result["priority_items"][0]["severity_level"], "HIGH")
        self.assertIsNone(result["priority_items"][0]["risk_score"])
        self.assertIn("dérive", result["priority_items"][0]["priority_reason"])

    def test_marks_added_security_drift_as_a_new_alert(self) -> None:
        result = run_evaluateur(
            [
                {
                    "key": "new-public-resource",
                    "change_type": "added",
                    "service": "s3",
                    "status": "FAIL",
                    "risk_score": 85,
                    "severity_level": "CRITICAL",
                    "is_drifted": True,
                    "title": "New public bucket",
                }
            ]
        )

        self.assertEqual(result["alert_summary"]["new_drifts"], 1)
        self.assertEqual(result["alerts"][0]["alert_type"], "new_security_drift")
        self.assertTrue(result["alerts"][0]["is_new"])


if __name__ == "__main__":
    unittest.main()
