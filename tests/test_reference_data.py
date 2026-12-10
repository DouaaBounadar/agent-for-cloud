"""Vérifie les référentiels locaux CIS/NVD et leur branchement au pipeline."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from core.enrichers import enrich_finding, extract_nvd_context, get_cis_reference
from core.reference_data import load_cis_reference, load_nvd_index
from main import run_pipeline


class ReferenceDataTests(unittest.TestCase):
    def test_cis_catalogue_enriches_only_an_explicit_rule_match(self) -> None:
        catalogue = load_cis_reference()
        finding = {
            "service": "iam",
            "status_code": "FAIL",
            "metadata": {"event_code": "iam_user_mfa_enabled_console_access"},
            "unmapped": {"compliance": {"CIS-7.0": ["2.10"]}},
        }

        enriched = enrich_finding(finding, cis_lookup=catalogue["rules"])
        reference = enriched["cis_reference"]
        factors = {
            factor["factor"]: factor["points"]
            for factor in enriched["risk_score_explanation"]["factors"]
        }

        self.assertEqual(reference["kind"], "specific")
        self.assertEqual(reference["catalog_source"], "local_cis_reference")
        self.assertEqual(reference["matches"], [{"benchmark": "CIS-7.0", "control_id": "2.10"}])
        self.assertIn("MFA enabled", reference["title"])
        self.assertEqual(reference["base_severity"], "HIGH")
        self.assertEqual(factors["cis_base_severity"], 30)
        self.assertEqual(enriched["risk_score"], 60)

    def test_empty_cis_catalogue_keeps_generic_and_explicit_fallbacks(self) -> None:
        generic = get_cis_reference({"service": "iam"}, {})
        specific = get_cis_reference(
            {"unmapped": {"compliance": {"CIS-7.0": ["2.10"]}}},
            {},
        )

        self.assertEqual(generic["kind"], "generic")
        self.assertEqual(specific["kind"], "specific")
        self.assertNotIn("catalog_source", specific)

    def test_nvd_snapshot_enriches_a_known_cve_with_cvss(self) -> None:
        index = load_nvd_index()
        context = extract_nvd_context(
            {"message": "Affected Apache Log4j component CVE-2021-44228"},
            index["entries"],
        )
        enriched = enrich_finding(
            {"message": "Affected Apache Log4j component CVE-2021-44228"},
            nvd_lookup=index["entries"],
        )

        self.assertEqual(context["detected_cves"], ["CVE-2021-44228"])
        self.assertEqual(context["enriched_cves"], ["CVE-2021-44228"])
        self.assertEqual(enriched["risk_score"], 50)
        self.assertEqual(enriched["risk_score_explanation"]["factors"][0]["factor"], "nvd")

    def test_synthetic_and_unknown_cves_never_receive_an_invented_score(self) -> None:
        index = load_nvd_index()["entries"]
        synthetic = enrich_finding(
            {"message": "Fixture CVE-2099-00001"},
            nvd_lookup=index,
        )
        unknown = enrich_finding(
            {"message": "Unknown CVE-2098-12345"},
            nvd_lookup=index,
        )
        absent = enrich_finding({"status_code": "PASS"}, nvd_lookup=index)

        self.assertEqual(synthetic["risk_score"], 0)
        self.assertEqual(synthetic["nvd_context"]["enriched_cves"], [])
        self.assertEqual(synthetic["nvd_context"]["synthetic_cves"], ["CVE-2099-00001"])
        self.assertIn(
            "CVE synthétique de fixture, sans donnée NVD réelle",
            synthetic["risk_score_explanation"]["unknown_context"],
        )
        self.assertEqual(unknown["risk_score"], 0)
        self.assertEqual(unknown["nvd_context"]["unmatched_cves"], ["CVE-2098-12345"])
        self.assertIn(
            "CVE absente de l'index NVD local",
            unknown["risk_score_explanation"]["unknown_context"],
        )
        self.assertEqual(absent["risk_score"], 0)
        self.assertIn(
            "données NVD absentes",
            absent["risk_score_explanation"]["unknown_context"],
        )

    def test_pipeline_loads_bundled_references_and_empty_mappings_disable_them(self) -> None:
        finding = {
            "service": "iam",
            "status_code": "FAIL",
            "message": "CVE-2021-44228",
            "metadata": {"event_code": "iam_user_mfa_enabled_console_access"},
            "unmapped": {"compliance": {"CIS-7.0": ["2.10"]}},
        }
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            baseline_path = root / "baseline.json"
            current_path = root / "current.json"
            baseline_path.write_text("[]", encoding="utf-8")
            current_path.write_text(json.dumps([finding]), encoding="utf-8")

            bundled = run_pipeline(baseline_path, current_path)
            disabled = run_pipeline(
                baseline_path,
                current_path,
                cis_lookup={},
                nvd_lookup={},
            )

        bundled_finding = bundled["enriched_findings"][0]
        disabled_finding = disabled["enriched_findings"][0]
        self.assertEqual(
            bundled_finding["cis_reference"]["catalog_source"],
            "local_cis_reference",
        )
        self.assertEqual(
            bundled_finding["nvd_context"]["enriched_cves"],
            ["CVE-2021-44228"],
        )
        self.assertEqual(
            bundled["reference_data"]["nvd"]["catalog_version"],
            "1.0.0",
        )
        self.assertIn("CIS-7.0", bundled["analysis"]["drifts"][0]["cis_reference"]["matches"][0]["benchmark"])
        priority_reason = bundled["evaluation"]["priority_items"][0]["priority_reason"]
        self.assertIn("référence CIS exacte", priority_reason)
        self.assertIn("CVE-2021-44228", priority_reason)
        self.assertNotIn("catalog_source", disabled_finding["cis_reference"])
        self.assertEqual(
            disabled_finding["nvd_context"]["unmatched_cves"],
            ["CVE-2021-44228"],
        )


if __name__ == "__main__":
    unittest.main()
