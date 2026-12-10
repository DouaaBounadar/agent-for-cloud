"""Vérifications d'intégration des scans locaux multi-ressources."""

from __future__ import annotations

import re
import unittest
from pathlib import Path
from typing import Any

from core.diff_engine import compute_diff, compute_item_signature
from core.enrichers import compute_risk_score, enrich_findings
from core.loader import load_scan_json, normalize_finding
from main import run_pipeline


PROJECT_ROOT = Path(__file__).resolve().parents[1]
BASELINE_PATH = PROJECT_ROOT / "data" / "local" / "baseline.json"
CURRENT_PATH = PROJECT_ROOT / "data" / "local" / "drift_simule.json"
ACCESS_KEY_PATTERN = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", re.IGNORECASE)
FIXTURE_CVE = "CVE-2099-00001"


def _strings(value: Any):
    """Parcourt récursivement les clés et valeurs textuelles d'un objet JSON."""
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(key, str):
                yield key
            yield from _strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from _strings(child)
    elif isinstance(value, str):
        yield value


def _finding_by_uid(findings: list[Any], uid: str) -> dict[str, Any]:
    for finding in findings:
        if (
            isinstance(finding, dict)
            and isinstance(finding.get("finding_info"), dict)
            and finding["finding_info"].get("uid") == uid
        ):
            return finding
    raise AssertionError(f"Constat de fixture introuvable : {uid}")


class LocalFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.baseline = load_scan_json(BASELINE_PATH)
        cls.current = load_scan_json(CURRENT_PATH)

    def test_scans_have_no_access_key_shaped_strings_or_old_mask_markers(self) -> None:
        for findings in (self.baseline, self.current):
            text = "\n".join(_strings(findings))
            self.assertIsNone(ACCESS_KEY_PATTERN.search(text))
            self.assertNotIn("MASKED_KEY_ID", text)
            self.assertIn("TEST_KEY_REF_001", text)

    def test_diff_covers_security_changes_and_stable_added_removed_items(self) -> None:
        diff = compute_diff(self.baseline, self.current)
        modified_by_uid = {
            entry["baseline"]["finding_info"]["uid"]: entry
            for entry in diff["modified"]
            if isinstance(entry.get("baseline"), dict)
            and isinstance(entry["baseline"].get("finding_info"), dict)
        }

        self.assertEqual(len(diff["added"]), 2)
        self.assertEqual(len(diff["removed"]), 1)
        self.assertEqual(len(diff["modified"]), 6)
        self.assertEqual(
            {
                "fixture-s3-public-access",
                "fixture-ec2-ssh-ingress",
                "fixture-iam-mfa",
            }
            - set(modified_by_uid),
            set(),
        )

        for uid, expected_service in (
            ("fixture-s3-public-access", "s3"),
            ("fixture-ec2-ssh-ingress", "ec2"),
            ("fixture-iam-mfa", "iam"),
        ):
            change = modified_by_uid[uid]
            before = normalize_finding(change["baseline"], 0)
            after = normalize_finding(change["current"], 0)
            self.assertEqual(before["service"], expected_service)
            self.assertEqual(before["status"], "PASS")
            self.assertEqual(after["service"], expected_service)
            self.assertEqual(after["status"], "FAIL")

        cve_before = _finding_by_uid(self.baseline, "fixture-ec2-cve")
        cve_after = _finding_by_uid(self.current, "fixture-ec2-cve")
        self.assertEqual(compute_item_signature(cve_before), compute_item_signature(cve_after))
        self.assertNotIn(
            "fixture-ec2-cve",
            {
                entry.get("baseline", {}).get("finding_info", {}).get("uid")
                for entry in diff["modified"]
            },
        )

    def test_security_drift_scoring_and_offline_cve_lookup(self) -> None:
        diff = compute_diff(self.baseline, self.current)
        nvd_lookup = {
            FIXTURE_CVE: {
                "cvss_score": 8.8,
                "severity": "HIGH",
                "source": "synthetic test data; not an NVD record",
            }
        }
        enriched = enrich_findings(
            self.current,
            nvd_lookup=nvd_lookup,
            drifted_keys=diff,
        )
        enriched_by_uid = {
            finding["finding_info"]["uid"]: finding
            for finding in enriched
            if isinstance(finding.get("finding_info"), dict)
        }

        for uid in (
            "fixture-s3-public-access",
            "fixture-ec2-ssh-ingress",
            "fixture-iam-mfa",
        ):
            self.assertTrue(enriched_by_uid[uid]["is_drifted"])
            self.assertGreater(enriched_by_uid[uid]["risk_score"], 0)

        private_bucket = _finding_by_uid(self.baseline, "fixture-s3-public-access")
        public_bucket = _finding_by_uid(self.current, "fixture-s3-public-access")
        self.assertEqual(compute_risk_score(private_bucket), (0, "INFO"))
        self.assertGreater(
            compute_risk_score(public_bucket)[0],
            compute_risk_score(private_bucket)[0],
        )

        cve_finding = enriched_by_uid["fixture-ec2-cve"]
        self.assertEqual(
            cve_finding["nvd_context"]["detected_cves"],
            [FIXTURE_CVE],
        )
        self.assertEqual(
            cve_finding["nvd_context"]["enriched_cves"],
            [FIXTURE_CVE],
        )
        self.assertEqual(cve_finding["risk_score"], 72)

    def test_pipeline_reports_multiservice_fixture_results(self) -> None:
        results = run_pipeline(
            baseline_path=BASELINE_PATH,
            current_path=CURRENT_PATH,
        )

        self.assertEqual(
            {
                key: results["diff_summary"][key]
                for key in (
                    "added_count",
                    "removed_count",
                    "modified_count",
                    "total_changes",
                )
            },
            {
                "added_count": 2,
                "removed_count": 1,
                "modified_count": 6,
                "total_changes": 9,
            },
        )
        self.assertEqual(
            set(results["current_summary"]["services"]),
            {"ec2", "iam", "s3"},
        )
        self.assertEqual(results["report"]["mode"], "local")
        self.assertEqual(results["report"]["estimated_cost_dh"], 0)


if __name__ == "__main__":
    unittest.main()
