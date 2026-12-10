"""Point d'entrée du pipeline d'audit AWS local et défensif."""

from __future__ import annotations

import argparse
import json
import logging
import math
import os
import sqlite3
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Callable

from agents.analyste import run_analyste
from agents.cartographe import run_cartographe
from agents.evaluateur import run_evaluateur
from agents.redacteur import run_redacteur
from core.diff_engine import compute_diff, summarize_diff
from core.enrichers import enrich_findings
from core.loader import load_scan_json, normalize_finding, summarize_findings
from core.reference_data import (
    DEFAULT_CIS_REFERENCE_PATH,
    DEFAULT_NVD_INDEX_PATH,
    load_cis_reference,
    load_nvd_index,
)
from core.storage import record_scan


PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_BASELINE_PATH = PROJECT_ROOT / "data" / "local" / "baseline.json"
DEFAULT_CURRENT_PATH = PROJECT_ROOT / "data" / "local" / "drift_simule.json"
SUMMARY_FILENAME = "audit_summary.json"
REPORT_FILENAME = "audit_report.txt"
MAX_REPEATED_ITERATIONS = 10_000
MAX_INTERVAL_SECONDS = 86_400.0
_LOGGER = logging.getLogger(__name__)


def _output_summary(results: dict[str, Any]) -> dict[str, Any]:
    """Construit un résumé JSON concis, sans recopier les scans complets."""
    cartography = results["cartography"]
    analysis = results["analysis"]
    evaluation = results["evaluation"]
    report = results["report"]
    summary = {
        "baseline_path": results["baseline_path"],
        "current_path": results["current_path"],
        "baseline_summary": results["baseline_summary"],
        "current_summary": results["current_summary"],
        "diff_summary": results["diff_summary"],
        "cartography": {
            "total_findings": cartography["total_findings"],
            "unique_resources": cartography["unique_resources"],
            "by_service": cartography["by_service"],
            "by_status": cartography["by_status"],
        },
        "analysis": {
            "total_changes": analysis["total_changes"],
            "change_counts": analysis["change_counts"],
            "modified_keys": analysis["modified_keys"],
            "drift_count": len(analysis["drifts"]),
            "notable_count": len(analysis["notable_findings"]),
            "by_cis_family": analysis["by_cis_family"],
            "by_service": analysis["by_service"],
        },
        "evaluation": {
            "total_items": evaluation["total_items"],
            "drifted_count": evaluation["drifted_count"],
            "severity_counts": evaluation["severity_counts"],
            "priority_items": evaluation["priority_items"],
            "alert_summary": evaluation["alert_summary"],
            "alerts": evaluation["alerts"],
        },
        "report": {
            "mode": report["mode"],
            "llm_used": report["llm_used"],
            "fallback_reason": report["fallback_reason"],
            "max_tokens": report["max_tokens"],
            "estimated_cost_dh": report["estimated_cost_dh"],
        },
        "reference_data": results["reference_data"],
    }
    history = results.get("history")
    if isinstance(history, dict):
        comparison = history.get("comparison")
        summary["history"] = {
            "scan": history["scan"],
            "previous_scan_id": history["previous_scan_id"],
            "comparison": (
                None
                if not isinstance(comparison, dict)
                else {
                    "comparison_id": comparison["comparison_id"],
                    "baseline_scan_id": comparison["baseline_scan_id"],
                    "current_scan_id": comparison["current_scan_id"],
                    "diff_summary": comparison["diff_summary"],
                    "drift_count": len(comparison["analysis"]["drifts"]),
                }
            ),
        }
    return summary


def _write_outputs(
    output_dir: Path,
    results: dict[str, Any],
    input_paths: Sequence[Path],
) -> dict[str, str]:
    """Écrit uniquement le résumé et le rapport, sans écraser un scan d'entrée."""
    output_dir.mkdir(parents=True, exist_ok=True)
    summary_path = (output_dir / SUMMARY_FILENAME).resolve()
    report_path = (output_dir / REPORT_FILENAME).resolve()
    input_paths_normalized = {
        os.path.normcase(str(path.resolve()))
        for path in input_paths
    }
    for output_path in (summary_path, report_path):
        if os.path.normcase(str(output_path)) in input_paths_normalized:
            raise ValueError(
                f"Le fichier de sortie {output_path} correspond à un fichier d'entrée."
            )

    summary = _output_summary(results)
    summary_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, default=str) + "\n",
        encoding="utf-8",
    )
    report_text = results["report"].get("report", "")
    report_path.write_text(f"{report_text}\n", encoding="utf-8")
    return {
        "summary": str(summary_path),
        "report": str(report_path),
    }


def run_pipeline(
    baseline_path: str | os.PathLike[str] = DEFAULT_BASELINE_PATH,
    current_path: str | os.PathLike[str] = DEFAULT_CURRENT_PATH,
    use_llm: bool = False,
    max_tokens: int = 600,
    output_dir: str | os.PathLike[str] | None = None,
    db_path: str | os.PathLike[str] | None = None,
    cis_lookup: Mapping[str, Any] | None = None,
    nvd_lookup: Mapping[str, Any] | None = None,
    cis_reference_path: str | os.PathLike[str] | None = None,
    nvd_index_path: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Exécute le pipeline local avec référentiels versionnés et historique facultatif.

    ``None`` charge les référentiels locaux par défaut. Un mapping vide explicite
    désactive le référentiel correspondant, ce qui conserve les usages de test.
    """
    baseline_file = Path(baseline_path).expanduser().resolve()
    current_file = Path(current_path).expanduser().resolve()

    cis_catalog = (
        load_cis_reference(cis_reference_path)
        if cis_lookup is None
        else None
    )
    nvd_catalog = (
        load_nvd_index(nvd_index_path)
        if nvd_lookup is None
        else None
    )
    active_cis_lookup = cis_lookup if cis_lookup is not None else cis_catalog["rules"]
    active_nvd_lookup = nvd_lookup if nvd_lookup is not None else nvd_catalog["entries"]
    reference_metadata = {
        "cis": (
            dict(cis_catalog["metadata"])
            if cis_catalog is not None
            else {"source": "mapping injecté", "catalog_version": None}
        ),
        "nvd": (
            dict(nvd_catalog["metadata"])
            if nvd_catalog is not None
            else {"source": "mapping injecté", "catalog_version": None}
        ),
    }

    baseline_raw = load_scan_json(baseline_file)
    current_raw = load_scan_json(current_file)
    baseline_normalized = [
        normalize_finding(finding, index)
        for index, finding in enumerate(baseline_raw)
    ]
    current_normalized = [
        normalize_finding(finding, index)
        for index, finding in enumerate(current_raw)
    ]

    # Le diff porte sur les constats bruts afin de conserver leurs clés d'identité.
    diff_result = compute_diff(baseline_raw, current_raw)
    diff_summary = summarize_diff(diff_result)
    enriched_findings = enrich_findings(
        current_raw,
        nvd_lookup=active_nvd_lookup,
        cis_lookup=active_cis_lookup,
        drifted_keys=diff_result,
    )
    cartography = run_cartographe(enriched_findings)
    analysis = run_analyste(diff_result, enriched_findings)
    evaluation = run_evaluateur(analysis)
    report = run_redacteur(
        cartography=cartography,
        analysis=analysis,
        evaluation=evaluation,
        use_llm=use_llm,
        llm_client=None,
        max_tokens=max_tokens,
    )

    history: dict[str, Any] | None = None
    if db_path is not None:
        database_file = Path(db_path).expanduser().resolve()
        protected_paths = {baseline_file, current_file}
        if output_dir is not None:
            output_path = Path(output_dir).expanduser().resolve()
            protected_paths.update(
                {
                    output_path / SUMMARY_FILENAME,
                    output_path / REPORT_FILENAME,
                }
            )
        if database_file in protected_paths:
            raise ValueError("Le chemin SQLite ne peut pas écraser une entrée ou une sortie.")

        history = record_scan(
            database_file,
            current_raw,
            source_label=current_file.name,
        )
        comparison = history["comparison"]
        if isinstance(comparison, dict):
            historical_enriched = enrich_findings(
                current_raw,
                nvd_lookup=active_nvd_lookup,
                cis_lookup=active_cis_lookup,
                drifted_keys=comparison["diff_result"],
            )
            historical_analysis = run_analyste(
                comparison["diff_result"],
                historical_enriched,
            )
            comparison["analysis"] = historical_analysis
            comparison["evaluation"] = run_evaluateur(historical_analysis)

    results: dict[str, Any] = {
        "baseline_path": str(baseline_file),
        "current_path": str(current_file),
        "baseline_summary": summarize_findings(baseline_normalized),
        "current_summary": summarize_findings(current_normalized),
        "diff_result": diff_result,
        "diff_summary": diff_summary,
        "enriched_findings": enriched_findings,
        "cartography": cartography,
        "analysis": analysis,
        "evaluation": evaluation,
        "alerts": evaluation["alerts"],
        "alert_summary": evaluation["alert_summary"],
        "report": report,
        "reference_data": reference_metadata,
        "output_files": {},
    }
    if history is not None:
        results["history"] = history

    if output_dir is not None:
        results["output_files"] = _write_outputs(
            Path(output_dir).expanduser().resolve(),
            results,
            (baseline_file, current_file),
        )
    return results


def run_repeated_pipeline(
    iterations: int,
    interval_seconds: float = 0.0,
    *,
    pipeline_runner: Callable[..., dict[str, Any]] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    **pipeline_kwargs: Any,
) -> dict[str, Any]:
    """Exécute un nombre fini de cycles et capture les erreurs par cycle.

    Si ``output_dir`` est fourni, les exports sont séparés dans un sous-dossier
    ``iteration_XXXX`` pour ne pas écraser le résultat d'un cycle précédent.
    Les dépendances d'exécution peuvent être injectées pour des tests sans attente.
    """
    if (
        isinstance(iterations, bool)
        or not isinstance(iterations, int)
        or not 1 <= iterations <= MAX_REPEATED_ITERATIONS
    ):
        raise ValueError(
            f"iterations doit être un entier entre 1 et {MAX_REPEATED_ITERATIONS}."
        )
    if (
        isinstance(interval_seconds, bool)
        or not isinstance(interval_seconds, (int, float))
        or not 0 <= interval_seconds <= MAX_INTERVAL_SECONDS
        or not math.isfinite(interval_seconds)
    ):
        raise ValueError(
            f"interval_seconds doit être compris entre 0 et {MAX_INTERVAL_SECONDS:g}."
        )

    runner = pipeline_runner or run_pipeline
    pause = sleep_fn or time.sleep
    runs: list[dict[str, Any]] = []
    interrupted = False

    for iteration in range(1, iterations + 1):
        run_kwargs = dict(pipeline_kwargs)
        if run_kwargs.get("output_dir") is not None:
            run_kwargs["output_dir"] = (
                Path(run_kwargs["output_dir"]) / f"iteration_{iteration:04d}"
            )
        try:
            results = runner(**run_kwargs)
        except KeyboardInterrupt:
            _LOGGER.warning("Arrêt demandé pendant l'itération %d.", iteration)
            interrupted = True
            runs.append(
                {
                    "iteration": iteration,
                    "success": False,
                    "interrupted": True,
                    "error": {
                        "type": "KeyboardInterrupt",
                        "message": "Interruption demandée par l'utilisateur.",
                    },
                }
            )
            break
        except Exception as exc:
            error = {
                "type": type(exc).__name__,
                "message": str(exc)[:500],
            }
            _LOGGER.error(
                "Échec de l'itération %d (%s): %s",
                iteration,
                error["type"],
                error["message"],
            )
            runs.append(
                {
                    "iteration": iteration,
                    "success": False,
                    "interrupted": False,
                    "error": error,
                }
            )
        else:
            runs.append(
                {
                    "iteration": iteration,
                    "success": True,
                    "interrupted": False,
                    "results": results,
                }
            )

        if iteration < iterations:
            try:
                if interval_seconds > 0:
                    pause(float(interval_seconds))
            except KeyboardInterrupt:
                _LOGGER.warning(
                    "Arrêt demandé entre les itérations %d et %d.",
                    iteration,
                    iteration + 1,
                )
                interrupted = True
                break

    return {
        "iterations_requested": iterations,
        "iterations_attempted": len(runs),
        "success_count": sum(run["success"] for run in runs),
        "failure_count": sum(
            not run["success"] and not run.get("interrupted", False)
            for run in runs
        ),
        "interrupted": interrupted,
        "runs": runs,
    }


def _positive_integer(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("doit être un entier.") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("doit être strictement positif.")
    return parsed


def _iteration_count(value: str) -> int:
    parsed = _positive_integer(value)
    if parsed > MAX_REPEATED_ITERATIONS:
        raise argparse.ArgumentTypeError(
            f"ne peut pas dépasser {MAX_REPEATED_ITERATIONS}."
        )
    return parsed


def _non_negative_interval(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("doit être un nombre.") from exc
    if not math.isfinite(parsed) or not 0 <= parsed <= MAX_INTERVAL_SECONDS:
        raise argparse.ArgumentTypeError(
            f"doit être compris entre 0 et {MAX_INTERVAL_SECONDS:g} secondes."
        )
    return parsed


def _print_summary(results: dict[str, Any]) -> None:
    """Affiche les compteurs utiles sans exposer les constats détaillés."""
    changes = results["diff_summary"]
    evaluation = results["evaluation"]
    report = results["report"]
    summary = results["current_summary"]
    severities = evaluation["severity_counts"]
    severity_text = ", ".join(
        f"{severity}={severities.get(severity, 0)}"
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    )
    print("Audit AWS — exécution locale")
    print(
        f"Constats actuels : {summary['total_items']} ; "
        f"ressources : {results['cartography']['unique_resources']}."
    )
    print(
        f"Diff : +{changes['added_count']} ajout(s), "
        f"-{changes['removed_count']} retrait(s), "
        f"~{changes['modified_count']} modification(s)."
    )
    print(
        f"Dérives retenues : {len(results['analysis']['drifts'])} ; "
        f"priorités : {evaluation['total_items']} ({severity_text}) ; "
        f"alertes : {evaluation['alert_summary']['total']}."
    )
    print(f"Rédaction : {report['mode']} ; coût estimé : {report['estimated_cost_dh']} DH.")
    history = results.get("history")
    if isinstance(history, dict):
        comparison = history["comparison"]
        if comparison is None:
            print("Historique SQLite : premier scan enregistré, sans comparaison précédente.")
        else:
            counts = comparison["diff_summary"]
            print(
                "Diff historique : "
                f"+{counts['added_count']} ajout(s), "
                f"-{counts['removed_count']} retrait(s), "
                f"~{counts['modified_count']} modification(s)."
            )
    for label, path in results["output_files"].items():
        print(f"{label.capitalize()} : {path}")


def build_argument_parser() -> argparse.ArgumentParser:
    """Construit l'interface CLI du pipeline."""
    parser = argparse.ArgumentParser(
        description="Compare et analyse deux scans AWS JSON entièrement en local."
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=DEFAULT_BASELINE_PATH,
        help=f"Scan de référence (défaut : {DEFAULT_BASELINE_PATH}).",
    )
    parser.add_argument(
        "--current",
        type=Path,
        default=DEFAULT_CURRENT_PATH,
        help=f"Scan actuel (défaut : {DEFAULT_CURRENT_PATH}).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Dossier local où écrire audit_summary.json et audit_report.txt.",
    )
    parser.add_argument(
        "--db-path",
        type=Path,
        default=None,
        help="Base SQLite locale facultative pour comparer au dernier scan enregistré.",
    )
    parser.add_argument(
        "--cis-reference",
        type=Path,
        default=None,
        help=f"Catalogue CIS local (défaut : {DEFAULT_CIS_REFERENCE_PATH}).",
    )
    parser.add_argument(
        "--nvd-index",
        type=Path,
        default=None,
        help=f"Index NVD local (défaut : {DEFAULT_NVD_INDEX_PATH}).",
    )
    parser.add_argument(
        "--use-llm",
        action="store_true",
        help="Demander le mode LLM ; aucun client n'est configuré par défaut, le repli est local.",
    )
    parser.add_argument(
        "--max-tokens",
        type=_positive_integer,
        default=600,
        help="Budget maximal transmis au client LLM (défaut : 600).",
    )
    parser.add_argument(
        "--iterations",
        type=_iteration_count,
        default=1,
        help=(
            "Nombre fini d'exécutions (1 par défaut, maximum "
            f"{MAX_REPEATED_ITERATIONS})."
        ),
    )
    parser.add_argument(
        "--interval-seconds",
        type=_non_negative_interval,
        default=0.0,
        help="Pause entre les exécutions répétées (défaut : 0 seconde).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Point d'entrée CLI, sans connexion AWS ou réseau implicite."""
    parser = build_argument_parser()
    args = parser.parse_args(argv)
    if args.iterations == 1 and args.interval_seconds > 0:
        parser.error("--interval-seconds nécessite --iterations supérieur à 1.")

    pipeline_options = {
        "baseline_path": args.baseline,
        "current_path": args.current,
        "use_llm": args.use_llm,
        "max_tokens": args.max_tokens,
        "output_dir": args.output_dir,
        "db_path": args.db_path,
        "cis_reference_path": args.cis_reference,
        "nvd_index_path": args.nvd_index,
    }
    if args.iterations > 1:
        repeated = run_repeated_pipeline(
            args.iterations,
            args.interval_seconds,
            **pipeline_options,
        )
        for run in repeated["runs"]:
            print(f"Itération {run['iteration']}/{args.iterations}")
            if run["success"]:
                _print_summary(run["results"])
            elif run.get("interrupted"):
                print("Itération interrompue.")
            else:
                error = run["error"]
                print(
                    f"Échec ({error['type']}) : {error['message']}",
                    file=sys.stderr,
                )
        if repeated["interrupted"]:
            print("Arrêt répété interrompu par l'utilisateur.")
            return 130
        return 1 if repeated["failure_count"] else 0

    try:
        results = run_pipeline(**pipeline_options)
    except (FileNotFoundError, ValueError, OSError, sqlite3.Error) as exc:
        parser.error(str(exc))
    _print_summary(results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())