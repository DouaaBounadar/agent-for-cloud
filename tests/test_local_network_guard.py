"""Vérifie que le pipeline local ne tente aucune connexion réseau."""

from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from agents.redacteur import run_redacteur
from core.enrichers import compute_risk_score
from core.loader import load_scan_json
from main import run_pipeline


_NETWORK_ENTRY_POINTS = (
    "socket.create_connection",
    "socket.getaddrinfo",
    "socket.socket.connect",
    "socket.socket.connect_ex",
    "socket.socket.sendto",
    "urllib.request.urlopen",
    "http.client.HTTPConnection.connect",
    "http.client.HTTPSConnection.connect",
)


def _reject_network(*_args: object, **_kwargs: object) -> None:
    raise AssertionError("Une opération réseau a été tentée en mode local.")


class LocalNetworkGuardTests(unittest.TestCase):
    def test_loading_scoring_reporting_and_pipeline_do_not_use_network(self) -> None:
        baseline = [
            {
                "finding_info": {"uid": "network-guard-s3"},
                "service": "s3",
                "status_code": "PASS",
                "message": "The bucket is private; public access block is enabled.",
            }
        ]
        current = [
            {
                "finding_info": {"uid": "network-guard-s3"},
                "service": "s3",
                "status_code": "FAIL",
                "message": "The bucket is publicly accessible.",
            }
        ]

        with tempfile.TemporaryDirectory() as temporary_directory:
            baseline_path = Path(temporary_directory) / "baseline.json"
            current_path = Path(temporary_directory) / "current.json"
            baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
            current_path.write_text(json.dumps(current), encoding="utf-8")

            with ExitStack() as stack:
                for target in _NETWORK_ENTRY_POINTS:
                    stack.enter_context(patch(target, side_effect=_reject_network))

                loaded = load_scan_json(current_path)
                self.assertEqual(len(loaded), 1)
                self.assertGreater(compute_risk_score(loaded[0])[0], 0)

                report = run_redacteur()
                self.assertEqual(report["mode"], "local")
                self.assertEqual(report["estimated_cost_dh"], 0)

                db_path = Path(temporary_directory) / "history.sqlite3"
                first_run = run_pipeline(
                    baseline_path=baseline_path,
                    current_path=current_path,
                    db_path=db_path,
                )
                self.assertIsNone(first_run["history"]["comparison"])
                results = run_pipeline(
                    baseline_path=baseline_path,
                    current_path=current_path,
                    db_path=db_path,
                )

        self.assertEqual(results["diff_summary"]["modified_count"], 1)
        self.assertEqual(results["report"]["mode"], "local")
        self.assertEqual(results["report"]["estimated_cost_dh"], 0)
        self.assertEqual(
            results["history"]["comparison"]["diff_summary"]["total_changes"],
            0,
        )


if __name__ == "__main__":
    unittest.main()
