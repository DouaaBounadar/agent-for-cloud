"""Tests locaux pour le rapport déterministe et le client LLM optionnel."""

from __future__ import annotations

import unittest
from typing import Any

from agents.redacteur import run_redacteur


class RedacteurTests(unittest.TestCase):
    def test_local_mode_is_default_and_builds_safe_remediation_plan(self) -> None:
        def unexpected_client_call(*args: Any, **kwargs: Any) -> None:
            raise AssertionError("Le client ne doit pas être appelé en mode local.")

        result = run_redacteur(
            cartography={"total_findings": 2, "unique_resources": 1},
            analysis={"change_counts": {"added": 0, "removed": 0, "modified": 1}, "drifts": []},
            evaluation={
                "severity_counts": {"CRITICAL": 0, "HIGH": 1},
                "priority_items": [
                    {
                        "key": "finding-1",
                        "title": "Contrôle MFA",
                        "service": "iam",
                        "status": "FAIL",
                        "risk_score": 65,
                        "severity_level": "HIGH",
                    }
                ],
            },
            llm_client=unexpected_client_call,
        )

        self.assertEqual(result["mode"], "local")
        self.assertFalse(result["llm_used"])
        self.assertEqual(result["estimated_cost_dh"], 0)
        self.assertIn("Rapport d'audit AWS", result["report"])
        self.assertIn("Vérification :", result["report"])
        self.assertEqual(len(result["remediation_plan"]), 1)
        self.assertNotRegex(result["report"], r"(?im)^\s*aws\s+")

    def test_llm_client_receives_token_limit_and_only_aggregate_context(self) -> None:
        calls: list[tuple[str, int]] = []

        def client(prompt: str, *, max_tokens: int) -> dict[str, Any]:
            calls.append((prompt, max_tokens))
            return {"text": "Résumé agrégé local.", "usage": {"completion_tokens": 4}}

        result = run_redacteur(
            cartography={"total_findings": 3, "unique_resources": 2},
            analysis={"change_counts": {"added": 1, "removed": 0, "modified": 0}},
            evaluation={"severity_counts": {"HIGH": 1}},
            use_llm=True,
            llm_client=client,
            max_tokens=25,
        )

        self.assertEqual(result["mode"], "llm")
        self.assertTrue(result["llm_used"])
        self.assertIsNone(result["estimated_cost_dh"])
        self.assertEqual(calls[0][1], 25)
        self.assertIn('"total_findings": 3', calls[0][0])
        self.assertNotIn("resource_id", calls[0][0])

    def test_missing_or_over_budget_llm_uses_deterministic_fallback(self) -> None:
        missing = run_redacteur(use_llm=True)
        self.assertEqual(missing["mode"], "local_fallback")
        self.assertFalse(missing["llm_used"])

        over_budget = run_redacteur(
            use_llm=True,
            llm_client=lambda prompt, *, max_tokens: {
                "text": "Résumé",
                "usage": {"completion_tokens": max_tokens + 1},
            },
            max_tokens=10,
        )
        self.assertEqual(over_budget["mode"], "local_fallback")
        self.assertIn("dépasse", over_budget["fallback_reason"])

    def test_unmetered_llm_text_is_bounded_without_external_tokenizer(self) -> None:
        result = run_redacteur(
            use_llm=True,
            llm_client=lambda prompt, *, max_tokens: {"text": "Résumé détaillé."},
            max_tokens=8,
        )

        self.assertEqual(result["mode"], "llm")
        self.assertTrue(result["llm_truncated"])
        self.assertLessEqual(len(result["llm_summary"].encode("utf-8")), 8)
        self.assertIn("Rapport d'audit AWS", result["report"])

    def test_llm_command_output_falls_back_to_safe_local_report(self) -> None:
        result = run_redacteur(
            use_llm=True,
            llm_client=lambda prompt, *, max_tokens: {
                "text": "Résumé.\n- aws s3 rm s3://example",
                "usage": {"completion_tokens": 8},
            },
            max_tokens=20,
        )

        self.assertEqual(result["mode"], "local_fallback")
        self.assertFalse(result["llm_used"])
        self.assertIn("commande", result["fallback_reason"])

    def test_llm_exception_keeps_local_report_and_surfaces_fallback(self) -> None:
        def broken_client(prompt: str, *, max_tokens: int) -> str:
            raise RuntimeError("internal detail must not be surfaced")

        result = run_redacteur(use_llm=True, llm_client=broken_client)

        self.assertEqual(result["mode"], "local_fallback")
        self.assertIn("RuntimeError", result["fallback_reason"])
        self.assertNotIn("internal detail", result["fallback_reason"])
        self.assertIn("Rapport d'audit AWS", result["report"])

    def test_contextual_plans_cover_storage_network_identity_and_cve(self) -> None:
        findings = [
            {
                "key": "public-bucket",
                "title": "S3 bucket is publicly accessible",
                "service": "s3",
                "status": "FAIL",
                "risk_score": 80,
                "severity_level": "CRITICAL",
                "is_drifted": True,
            },
            {
                "key": "open-ssh",
                "title": "Security group exposes port 22 to 0.0.0.0/0",
                "service": "ec2",
                "status": "FAIL",
                "risk_score": 75,
                "severity_level": "HIGH",
                "is_drifted": True,
            },
            {
                "key": "iam-mfa",
                "title": "MFA is disabled for console access",
                "service": "iam",
                "status": "FAIL",
                "risk_score": 70,
                "severity_level": "HIGH",
                "is_drifted": True,
            },
            {
                "key": "vulnerable-component",
                "title": "Component affected by CVE-2024-12345",
                "service": "ec2",
                "status": "FAIL",
                "risk_score": 65,
                "severity_level": "HIGH",
                "is_drifted": True,
                "nvd_context": {
                    "detected_cves": ["CVE-2024-12345"],
                    "enriched_cves": ["CVE-2024-12345"],
                },
            },
        ]
        result = run_redacteur(
            evaluation={"priority_items": findings},
        )

        plans = {item["finding"]: item for item in result["remediation_plan"]}
        self.assertIn("get-public-access-block", plans[findings[0]["title"]]["cli_examples"][0])
        self.assertIn("describe-security-groups", plans[findings[1]["title"]]["cli_examples"][0])
        self.assertIn("list-mfa-devices", plans[findings[2]["title"]]["cli_examples"][0])
        self.assertIn("CVE", plans[findings[3]["title"]]["risk"])
        self.assertIn("Étapes de vérification", result["report"])
        self.assertIn("Alertes actionnables", result["report"])
        self.assertEqual(len(result["alerts"]), 4)

    def test_unknown_cve_is_reported_without_inventing_nvd_severity(self) -> None:
        result = run_redacteur(
            evaluation={
                "priority_items": [
                    {
                        "key": "unknown-cve",
                        "title": "CVE-2099-00001 detected",
                        "service": "ec2",
                        "status": "FAIL",
                        "risk_score": 60,
                        "severity_level": "HIGH",
                        "nvd_context": {
                            "detected_cves": ["CVE-2099-00001"],
                            "unmatched_cves": ["CVE-2099-00001"],
                        },
                    }
                ]
            }
        )

        plan = result["remediation_plan"][0]
        self.assertIn("aucune donnée NVD exploitable", plan["risk"])
        self.assertIn("gravité reste à confirmer", plan["risk"])

    def test_rejects_invalid_token_budget(self) -> None:
        with self.assertRaises(ValueError):
            run_redacteur(max_tokens=0)


if __name__ == "__main__":
    unittest.main()
