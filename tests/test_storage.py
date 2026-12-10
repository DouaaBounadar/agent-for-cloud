"""Tests de persistance et de comparaison historique SQLite."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from core.storage import list_comparisons, list_scans, load_scan, record_scan
from main import build_argument_parser, run_pipeline


def _finding(uid: str, status: str, message: str, service: str = "s3") -> dict[str, Any]:
    return {
        "finding_info": {"uid": uid, "title": f"Contrôle {uid}"},
        "status_code": status,
        "message": message,
        "resources": [
            {
                "uid": f"fixture-resource-{uid}",
                "group": {"name": service},
                "region": "eu-west-1",
            }
        ],
    }


class HistoryStorageTests(unittest.TestCase):
    def test_cli_accepts_an_optional_database_path(self) -> None:
        args = build_argument_parser().parse_args(
            ["--db-path", "data/local/history.sqlite3"]
        )

        self.assertEqual(args.db_path, Path("data/local/history.sqlite3"))

    def test_first_scan_is_persisted_without_history_and_can_be_restored(self) -> None:
        finding = _finding(
            "first-scan",
            "PASS",
            "The bucket is private; public access block is enabled.",
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            db_path = Path(temporary_directory) / "history.sqlite3"

            result = record_scan(db_path, [finding], source_label="initial fixture")

            self.assertIsNone(result["previous_scan_id"])
            self.assertIsNone(result["comparison"])
            self.assertEqual(result["scan"]["finding_count"], 1)
            self.assertEqual(result["scan"]["resource_count"], 1)
            self.assertEqual(len(result["scan"]["fingerprint"]), 64)

            stored = load_scan(db_path, result["scan"]["scan_id"])
            self.assertIsNotNone(stored)
            self.assertEqual(stored["source_label"], "initial fixture")
            self.assertEqual(stored["findings"][0]["raw"], finding)
            self.assertEqual(stored["findings"][0]["normalized"]["service"], "s3")
            self.assertNotIn("raw", stored["findings"][0]["normalized"])
            self.assertEqual(len(stored["findings"][0]["signature"]), 64)
            self.assertEqual(list_scans(db_path)[0]["scan_id"], result["scan"]["scan_id"])
            self.assertEqual(list_comparisons(db_path), [])

    def test_successive_scans_compare_and_persist_the_latest_diff(self) -> None:
        baseline = [
            _finding(
                "s3-access",
                "PASS",
                "The bucket is private; public access block is enabled.",
            ),
            _finding("iam-mfa", "PASS", "MFA is enabled.", service="iam"),
        ]
        current = [
            _finding(
                "s3-access",
                "FAIL",
                "The bucket is publicly accessible.",
            ),
            _finding("iam-mfa", "PASS", "MFA is enabled.", service="iam"),
            _finding("new-network-check", "FAIL", "SSH ingress is public.", service="ec2"),
        ]
        with tempfile.TemporaryDirectory() as temporary_directory:
            db_path = Path(temporary_directory) / "history.sqlite3"
            first = record_scan(db_path, baseline, source_label="baseline")
            second = record_scan(db_path, current, source_label="current")

            comparison = second["comparison"]
            self.assertIsNotNone(comparison)
            self.assertEqual(comparison["baseline_scan_id"], first["scan"]["scan_id"])
            self.assertEqual(comparison["current_scan_id"], second["scan"]["scan_id"])
            self.assertEqual(
                {
                    key: comparison["diff_summary"][key]
                    for key in ("added_count", "removed_count", "modified_count")
                },
                {"added_count": 1, "removed_count": 0, "modified_count": 1},
            )

            history = list_comparisons(db_path)
            self.assertEqual(len(history), 1)
            self.assertEqual(
                history[0]["diff_summary"],
                comparison["diff_summary"],
            )
            self.assertEqual(
                [scan["scan_id"] for scan in list_scans(db_path)],
                [second["scan"]["scan_id"], first["scan"]["scan_id"]],
            )
            restored = load_scan(db_path, second["scan"]["scan_id"])
            self.assertEqual(
                [item["raw"] for item in restored["findings"]],
                current,
            )

    def test_scan_fingerprint_and_history_diff_ignore_finding_order(self) -> None:
        findings = [
            _finding("check-a", "PASS", "Control A is compliant."),
            _finding("check-b", "FAIL", "Control B needs review.", service="iam"),
        ]
        with tempfile.TemporaryDirectory() as temporary_directory:
            db_path = Path(temporary_directory) / "history.sqlite3"
            first = record_scan(db_path, findings)
            second = record_scan(db_path, list(reversed(findings)))

        self.assertEqual(first["scan"]["fingerprint"], second["scan"]["fingerprint"])
        self.assertEqual(second["comparison"]["diff_summary"]["total_changes"], 0)

    def test_pipeline_exposes_historical_diff_separately_from_file_diff(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            baseline_path = root / "baseline.json"
            current_path = root / "current.json"
            db_path = root / "history.sqlite3"
            output_dir = root / "exports"
            baseline_path.write_text("[]", encoding="utf-8")
            current_path.write_text(
                json.dumps(
                    [
                        _finding(
                            "pipeline-s3",
                            "PASS",
                            "The bucket is private; public access block is enabled.",
                        )
                    ]
                ),
                encoding="utf-8",
            )

            first_run = run_pipeline(
                baseline_path=baseline_path,
                current_path=current_path,
                db_path=db_path,
            )
            self.assertIsNone(first_run["history"]["comparison"])

            current_path.write_text(
                json.dumps(
                    [
                        _finding(
                            "pipeline-s3",
                            "FAIL",
                            "The bucket is publicly accessible.",
                        )
                    ]
                ),
                encoding="utf-8",
            )
            second_run = run_pipeline(
                baseline_path=baseline_path,
                current_path=current_path,
                output_dir=output_dir,
                db_path=db_path,
            )

            self.assertEqual(second_run["diff_summary"]["added_count"], 1)
            comparison = second_run["history"]["comparison"]
            self.assertEqual(comparison["diff_summary"]["modified_count"], 1)
            self.assertEqual(len(comparison["analysis"]["drifts"]), 1)
            self.assertEqual(comparison["evaluation"]["drifted_count"], 1)

            exported = json.loads(
                (output_dir / "audit_summary.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                exported["history"]["comparison"]["diff_summary"]["modified_count"],
                1,
            )

    def test_database_path_cannot_overwrite_an_input(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            baseline_path = root / "baseline.json"
            current_path = root / "current.json"
            baseline_path.write_text("[]", encoding="utf-8")
            current_path.write_text("[]", encoding="utf-8")
            original_content = current_path.read_bytes()

            with self.assertRaises(ValueError):
                run_pipeline(
                    baseline_path=baseline_path,
                    current_path=current_path,
                    db_path=current_path,
                )

            self.assertEqual(current_path.read_bytes(), original_content)


if __name__ == "__main__":
    unittest.main()
