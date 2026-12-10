"""Tests de l'exécution répétée bornée et de son intégration locale."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

from core.storage import list_scans
from main import build_argument_parser, main as cli_main, run_repeated_pipeline


class RepeatedPipelineTests(unittest.TestCase):
    def test_runs_bounded_cycles_with_injected_interval_and_separate_exports(self) -> None:
        calls: list[dict[str, Any]] = []
        pauses: list[float] = []

        def fake_pipeline(**kwargs: Any) -> dict[str, Any]:
            calls.append(kwargs)
            return {"cycle": len(calls)}

        with tempfile.TemporaryDirectory() as temporary_directory:
            output_dir = Path(temporary_directory) / "reports"
            result = run_repeated_pipeline(
                3,
                0.25,
                pipeline_runner=fake_pipeline,
                sleep_fn=pauses.append,
                output_dir=output_dir,
            )

        self.assertEqual(result["iterations_requested"], 3)
        self.assertEqual(result["iterations_attempted"], 3)
        self.assertEqual(result["success_count"], 3)
        self.assertEqual(result["failure_count"], 0)
        self.assertEqual([run["results"]["cycle"] for run in result["runs"]], [1, 2, 3])
        self.assertEqual(pauses, [0.25, 0.25])
        self.assertEqual(
            [call["output_dir"].name for call in calls],
            ["iteration_0001", "iteration_0002", "iteration_0003"],
        )

    def test_iteration_error_is_logged_captured_and_does_not_stop_later_cycles(self) -> None:
        calls = 0

        def sometimes_fails(**_kwargs: Any) -> dict[str, int]:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("synthetic iteration failure")
            return {"cycle": calls}

        with self.assertLogs("main", level="ERROR") as captured:
            result = run_repeated_pipeline(
                3,
                pipeline_runner=sometimes_fails,
            )

        self.assertEqual(result["success_count"], 2)
        self.assertEqual(result["failure_count"], 1)
        self.assertEqual(result["runs"][0]["error"]["type"], "RuntimeError")
        self.assertEqual(result["runs"][2]["results"], {"cycle": 3})
        self.assertIn("synthetic iteration failure", captured.output[0])

    def test_keyboard_interrupt_during_pause_stops_without_an_extra_cycle(self) -> None:
        calls = 0

        def fake_pipeline(**_kwargs: Any) -> dict[str, bool]:
            nonlocal calls
            calls += 1
            return {"ok": True}

        def interrupted_pause(_seconds: float) -> None:
            raise KeyboardInterrupt

        result = run_repeated_pipeline(
            4,
            0.1,
            pipeline_runner=fake_pipeline,
            sleep_fn=interrupted_pause,
        )

        self.assertTrue(result["interrupted"])
        self.assertEqual(calls, 1)
        self.assertEqual(result["iterations_attempted"], 1)
        self.assertEqual(result["success_count"], 1)

    def test_repeated_runs_preserve_direct_diff_and_sqlite_history(self) -> None:
        baseline = [
            {
                "finding_info": {"uid": "repeat-control"},
                "service": "s3",
                "status_code": "PASS",
                "message": "Bucket is private.",
            }
        ]
        current = [
            {
                "finding_info": {"uid": "repeat-control"},
                "service": "s3",
                "status_code": "FAIL",
                "message": "Bucket is publicly accessible.",
            }
        ]

        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            baseline_path = root / "baseline.json"
            current_path = root / "current.json"
            output_dir = root / "reports"
            db_path = root / "history.sqlite3"
            baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
            current_path.write_text(json.dumps(current), encoding="utf-8")

            repeated = run_repeated_pipeline(
                2,
                baseline_path=baseline_path,
                current_path=current_path,
                db_path=db_path,
                output_dir=output_dir,
            )

            self.assertEqual(repeated["success_count"], 2)
            first, second = [run["results"] for run in repeated["runs"]]
            self.assertEqual(first["diff_summary"]["modified_count"], 1)
            self.assertIsNone(first["history"]["comparison"])
            self.assertEqual(second["diff_summary"]["modified_count"], 1)
            self.assertEqual(
                second["history"]["comparison"]["diff_summary"]["total_changes"],
                0,
            )
            self.assertEqual(len(list_scans(db_path)), 2)
            self.assertTrue(Path(first["output_files"]["report"]).is_file())
            self.assertTrue(Path(second["output_files"]["report"]).is_file())
            self.assertNotEqual(
                first["output_files"]["report"],
                second["output_files"]["report"],
            )

    def test_default_cli_remains_single_run_and_repetition_is_bounded(self) -> None:
        args = build_argument_parser().parse_args([])

        self.assertEqual(args.iterations, 1)
        self.assertEqual(args.interval_seconds, 0.0)
        with self.assertRaises(ValueError):
            run_repeated_pipeline(0)
        with self.assertRaises(ValueError):
            run_repeated_pipeline(2, float("inf"))

    def test_cli_default_runs_once_and_repeated_cli_reports_iteration_failures(self) -> None:
        with patch("main.run_pipeline", return_value={}) as single_runner:
            with patch("main._print_summary"), redirect_stdout(io.StringIO()):
                self.assertEqual(cli_main([]), 0)
        single_runner.assert_called_once()

        with patch(
            "main.run_pipeline",
            side_effect=[RuntimeError("synthetic CLI failure"), {}],
        ) as repeated_runner:
            with (
                patch("main._print_summary"),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()) as stderr,
            ):
                exit_code = cli_main(["--iterations", "2"])

        self.assertEqual(repeated_runner.call_count, 2)
        self.assertEqual(exit_code, 1)
        self.assertIn("synthetic CLI failure", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
