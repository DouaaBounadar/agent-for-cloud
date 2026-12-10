"""Tests locaux pour l'enrichissement AWS sans dépendance réseau."""

from __future__ import annotations

import unittest

from core.diff_engine import compute_diff, compute_item_signature
from core.enrichers import (
    compute_risk_score,
    enrich_finding,
    enrich_findings,
    extract_nvd_context,
    get_cis_reference,
)
from core.loader import normalize_finding


class EnricherTests(unittest.TestCase):
    def test_s3_public_exposure_increases_risk(self) -> None:
        finding = {
            "service": "s3",
            "status_code": "FAIL",
            "message": "The S3 bucket is publicly accessible.",
        }

        score, severity = compute_risk_score(finding)

        self.assertGreater(score, 0)
        self.assertIn(severity, {"MEDIUM", "HIGH", "CRITICAL"})

    def test_s3_public_access_blocked_is_not_penalized(self) -> None:
        finding = {
            "service": "s3",
            "status_code": "PASS",
            "message": "S3 public access block is enabled; the bucket is private.",
        }

        self.assertEqual(compute_risk_score(finding), (0, "INFO"))
        self.assertEqual(
            enrich_finding(finding)["risk_score_explanation"]["configuration_states"][
                "public_access"
            ],
            "secure",
        )

    def test_iam_mfa_disabled_increases_risk(self) -> None:
        finding = {
            "service": "iam",
            "status_code": "FAIL",
            "message": "MFA is disabled for this IAM user.",
        }

        score, _ = compute_risk_score(finding)

        self.assertGreaterEqual(score, 40)

    def test_iam_mfa_enabled_is_not_penalized(self) -> None:
        finding = {
            "service": "iam",
            "status_code": "PASS",
            "message": "MFA is enabled and required for this IAM user.",
        }

        self.assertEqual(compute_risk_score(finding), (0, "INFO"))
        self.assertEqual(
            enrich_finding(finding)["risk_score_explanation"]["configuration_states"][
                "mfa"
            ],
            "secure",
        )

    def test_unencrypted_storage_increases_risk(self) -> None:
        finding = {
            "service": "s3",
            "status_code": "FAIL",
            "message": "The storage bucket is unencrypted.",
        }
        secure_finding = {
            "service": "s3",
            "status_code": "PASS",
            "message": "The storage bucket is encrypted at rest.",
        }

        self.assertGreater(
            compute_risk_score(finding)[0],
            compute_risk_score(secure_finding)[0],
        )

    def test_encrypted_storage_is_not_penalized(self) -> None:
        finding = {
            "service": "s3",
            "status_code": "PASS",
            "message": "Encryption is enabled for this bucket.",
        }

        self.assertEqual(compute_risk_score(finding), (0, "INFO"))
        self.assertEqual(
            enrich_finding(finding)["risk_score_explanation"]["configuration_states"][
                "encryption"
            ],
            "secure",
        )

    def test_cve_is_enriched_from_local_cvss_index(self) -> None:
        finding = {"title": "Affected component CVE-2024-12345"}
        nvd_lookup = {
            "CVE-2024-12345": {
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "cvssData": {
                                "baseScore": 8.0,
                                "baseSeverity": "HIGH",
                            }
                        }
                    ]
                }
            }
        }

        context = extract_nvd_context(finding, nvd_lookup)
        score, _ = compute_risk_score(finding, nvd_context=context)

        self.assertEqual(context["detected_cves"], ["CVE-2024-12345"])
        self.assertEqual(context["enriched_cves"], ["CVE-2024-12345"])
        self.assertEqual(context["unmatched_cves"], [])
        self.assertEqual(score, 40)

    def test_detected_cve_missing_from_local_index_is_not_enriched(self) -> None:
        finding = {"message": "Affected package CVE-2023-99999"}

        context = extract_nvd_context(finding, {})

        self.assertEqual(context["detected_cves"], ["CVE-2023-99999"])
        self.assertEqual(context["enriched_cves"], [])
        self.assertEqual(context["unmatched_cves"], ["CVE-2023-99999"])
        self.assertEqual(compute_risk_score(finding, nvd_context=context)[0], 0)

    def test_incomplete_local_nvd_record_is_reported_separately(self) -> None:
        context = extract_nvd_context(
            {"message": "CVE-2023-11111"},
            {"CVE-2023-11111": {}},
        )

        self.assertEqual(context["enriched_cves"], [])
        self.assertEqual(context["unmatched_cves"], [])
        self.assertEqual(context["incomplete_cves"], ["CVE-2023-11111"])

    def test_nvd_lookup_can_match_a_finding_identifier(self) -> None:
        context = extract_nvd_context(
            {
                "check_id": "control-123",
                "message": "Affected component CVE-2024-12345",
            },
            {"control-123": {"cve_id": "CVE-2024-12345", "cvss_score": 7.5}},
        )

        self.assertEqual(context["enriched_cves"], ["CVE-2024-12345"])
        self.assertIn("control-123", context["matches"])
        self.assertIn("CVE-2024-12345", context["matches"])

    def test_absent_nvd_data_is_reported_as_unknown(self) -> None:
        enriched = enrich_finding({"status_code": "PASS"})

        self.assertEqual(enriched["nvd_context"]["detected_cves"], [])
        self.assertEqual(enriched["nvd_context"]["enriched_cves"], [])
        self.assertIn(
            "données NVD absentes",
            enriched["risk_score_explanation"]["unknown_context"],
        )

    def test_real_security_drift_adds_risk_only_when_risk_increases(self) -> None:
        baseline = {
            "finding_info": {"uid": "stable-finding"},
            "service": "s3",
            "status_code": "PASS",
            "message": "The bucket is private; public access block is enabled.",
        }
        current = {
            "finding_info": {"uid": "stable-finding"},
            "service": "s3",
            "status_code": "FAIL",
            "message": "The bucket is publicly accessible.",
        }
        diff = compute_diff([baseline], [current])

        enriched = enrich_findings([current], drifted_keys=diff)[0]
        without_drift = enrich_finding(current)

        self.assertEqual(len(diff["modified"]), 1)
        self.assertTrue(enriched["is_drifted"])
        self.assertEqual(
            enriched["risk_score"],
            without_drift["risk_score"] + 10,
        )
        self.assertIn(
            "security_drift",
            {factor["factor"] for factor in enriched["risk_score_explanation"]["factors"]},
        )

    def test_informational_change_is_not_security_drift(self) -> None:
        baseline = {
            "finding_info": {"uid": "same-check"},
            "status_code": "PASS",
            "message": "Configuration is compliant.",
            "time": "2026-01-01T00:00:00Z",
        }
        current = {
            **baseline,
            "time": "2026-01-02T00:00:00Z",
        }
        diff = compute_diff([baseline], [current])

        enriched = enrich_findings([current], drifted_keys=diff)[0]

        self.assertNotEqual(
            compute_item_signature(baseline),
            compute_item_signature(current),
        )
        self.assertEqual(len(diff["modified"]), 1)
        self.assertFalse(enriched["is_drifted"])
        self.assertNotIn(
            "security_drift",
            {factor["factor"] for factor in enriched["risk_score_explanation"]["factors"]},
        )

    def test_incomplete_or_malformed_finding_is_handled_without_guessing(self) -> None:
        enriched = enrich_finding(
            {
                "status_code": [],
                "service": {"unexpected": True},
                "resources": None,
                "title": None,
            }
        )
        malformed = enrich_finding(None)  # type: ignore[arg-type]

        self.assertEqual(enriched["risk_score"], 0)
        self.assertIn(
            "service AWS inconnu ou absent",
            enriched["risk_score_explanation"]["unknown_context"],
        )
        self.assertEqual(
            enriched["risk_score_explanation"]["configuration_states"],
            {
                "control": "unknown",
                "public_access": "unknown",
                "mfa": "unknown",
                "encryption": "unknown",
            },
        )
        self.assertEqual(malformed["risk_score"], 0)
        self.assertIsNone(malformed["cis_reference"])

    def test_environment_and_data_tags_apply_only_to_established_risk(self) -> None:
        secure = {
            "status_code": "PASS",
            "environment": "production",
            "data_sensitivity": "restricted",
            "resource_importance": "critical",
        }
        risky = {
            **secure,
            "status_code": "FAIL",
        }

        self.assertEqual(compute_risk_score(secure), (0, "INFO"))
        self.assertGreater(compute_risk_score(risky)[0], 25)

    def test_explicit_context_tags_are_used_without_inference(self) -> None:
        enriched = enrich_finding(
            {
                "status_code": "FAIL",
                "resources": [
                    {
                        "data": {
                            "metadata": {
                                "tags": [
                                    {"Key": "Environment", "Value": "production"},
                                    {"Key": "DataClassification", "Value": "confidential"},
                                ]
                            }
                        }
                    }
                ],
            }
        )
        factors = {
            factor["factor"]: factor["points"]
            for factor in enriched["risk_score_explanation"]["factors"]
        }

        self.assertEqual(factors["production_environment"], 8)
        self.assertEqual(factors["sensitive_data"], 10)

    def test_cis_exact_metadata_is_distinguished_from_generic_service(self) -> None:
        specific = get_cis_reference(
            {
                "service": "iam",
                "unmapped": {"compliance": {"CIS-7.0": ["2.7"]}},
            }
        )
        generic = get_cis_reference({"service": "iam"})
        inferred_from_resource_type = get_cis_reference(
            {"resources": [{"type": "AwsS3Bucket"}]}
        )

        self.assertEqual(specific["kind"], "specific")
        self.assertEqual(
            specific["matches"],
            [{"benchmark": "CIS-7.0", "control_id": "2.7"}],
        )
        self.assertEqual(generic["kind"], "generic")
        self.assertNotIn("matches", generic)
        self.assertEqual(inferred_from_resource_type["service"], "s3")

    def test_exact_local_cis_mapping_is_not_confused_with_service_mapping(self) -> None:
        specific = enrich_finding(
            {"check_id": "check-123", "service": "iam"},
            cis_lookup={"check-123": {"benchmark": "CIS-7.0", "control_id": "2.7"}},
        )["cis_reference"]
        generic = enrich_finding(
            {"service": "iam"},
            cis_lookup={"iam": "IAM control family"},
        )["cis_reference"]

        self.assertEqual(specific["kind"], "specific")
        self.assertEqual(specific["benchmark"], "CIS-7.0")
        self.assertEqual(specific["control_id"], "2.7")
        self.assertEqual(generic["kind"], "generic")

    def test_ocsf_service_and_status_are_normalized(self) -> None:
        normalized = normalize_finding(
            {
                "status": "New",
                "status_code": "FAIL",
                "metadata": {"event_code": "s3_bucket_public_access"},
                "resources": [
                    {
                        "group": {"name": "s3"},
                        "region": "eu-west-1",
                        "uid": "arn:aws:s3:::example",
                    }
                ],
            },
            0,
        )

        self.assertEqual(normalized["status"], "FAIL")
        self.assertEqual(normalized["service"], "s3")
        self.assertEqual(normalized["region"], "eu-west-1")
        self.assertEqual(normalized["check_id"], "s3_bucket_public_access")

    def test_cvss_takes_precedence_over_nvd_severity(self) -> None:
        score, _ = compute_risk_score(
            {},
            nvd_context={
                "matches": {
                    "CVE-2024-12345": {
                        "baseScore": 4.0,
                        "baseSeverity": "CRITICAL",
                    }
                }
            },
        )

        self.assertEqual(score, 20)

    def test_source_severity_is_only_a_fallback_for_active_findings(self) -> None:
        finding = {"status_code": "FAIL", "severity": "HIGH"}

        self.assertEqual(compute_risk_score(finding)[0], 55)
        self.assertEqual(
            compute_risk_score(
                finding,
                nvd_context={"cvss_score": 4.0, "severity": "CRITICAL"},
            )[0],
            45,
        )
        self.assertEqual(
            compute_risk_score({"status_code": "PASS", "severity": "CRITICAL"})[0],
            0,
        )

    def test_score_bounds_and_severity_thresholds(self) -> None:
        self.assertEqual(
            compute_risk_score({}, nvd_context={"cvss_score": 2.0}),
            (10, "LOW"),
        )
        self.assertEqual(
            compute_risk_score(
                {"status_code": "FAIL"},
                nvd_context={"cvss_score": 2.0},
            ),
            (35, "MEDIUM"),
        )
        self.assertEqual(
            compute_risk_score(
                {"status_code": "FAIL"},
                nvd_context={"cvss_score": 7.0},
            ),
            (60, "HIGH"),
        )
        self.assertEqual(
            compute_risk_score(
                {"status_code": "FAIL"},
                nvd_context={"cvss_score": 9.0},
                is_drifted=True,
            ),
            (80, "CRITICAL"),
        )
        score, severity = compute_risk_score(
            {
                "status_code": "FAIL",
                "message": "The bucket is publicly accessible.",
                "environment": "production",
                "data_sensitivity": "restricted",
                "resource_importance": "critical",
            },
            nvd_context={"cvss_score": 10.0},
            is_drifted=True,
        )
        self.assertEqual((score, severity), (100, "CRITICAL"))


if __name__ == "__main__":
    unittest.main()
