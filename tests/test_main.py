"""Tests locaux pour l'orchestration sans appel AWS ni réseau."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from main import run_pipeline


class MainPipelineTests(unittest.TestCase):
    def test_runs_pipeline_and_writes_only_local_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            baseline_path = root / "baseline.json"
            current_path = root / "current.json"
            output_dir = root / "results"
            baseline = [
                {
                    "finding_info": {"uid": "synthetic-iam-control"},
                    "status_code": "PASS",
                    "service": "iam",
                    "message": "MFA is enabled.",
                }
            ]
            current = [
                {
                    "finding_info": {"uid": "synthetic-iam-control"},
                    "status_code": "FAIL",
                    "service": "iam",
                    "message": "MFA is disabled.",
                }
            ]
            baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
            current_path.write_text(json.dumps(current), encoding="utf-8")
            original_inputs = (baseline_path.read_bytes(), current_path.read_bytes())

            results = run_pipeline(
                baseline_path=baseline_path,
                current_path=current_path,
                output_dir=output_dir,
            )

            self.assertEqual(results["diff_summary"]["modified_count"], 1)
            self.assertEqual(results["current_summary"]["total_items"], 1)
            self.assertEqual(results["report"]["mode"], "local")
            self.assertEqual(results["report"]["estimated_cost_dh"], 0)
            self.assertEqual(results["alerts"], results["evaluation"]["alerts"])
            self.assertIn("Alertes actionnables", results["report"]["report"])
            self.assertEqual(
                (baseline_path.read_bytes(), current_path.read_bytes()),
                original_inputs,
            )
            self.assertTrue(Path(results["output_files"]["summary"]).is_file())
            self.assertTrue(Path(results["output_files"]["report"]).is_file())
            exported_report = Path(results["output_files"]["report"]).read_text(
                encoding="utf-8"
            )
            exported_summary = json.loads(
                Path(results["output_files"]["summary"]).read_text(encoding="utf-8")
            )
            self.assertIn("Alertes actionnables", exported_report)
            self.assertIn("alerts", exported_summary["evaluation"])

    def test_prevents_output_files_from_overwriting_an_input(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            baseline_path = root / "audit_summary.json"
            current_path = root / "current.json"
            baseline_path.write_text("[]", encoding="utf-8")
            current_path.write_text("[]", encoding="utf-8")

            with self.assertRaises(ValueError):
                run_pipeline(
                    baseline_path=baseline_path,
                    current_path=current_path,
                    output_dir=root,
                )


if __name__ == "__main__":
    unittest.main()
