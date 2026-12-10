"""Interface Streamlit pour lancer le pipeline d'audit AWS en local."""

from __future__ import annotations

import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import streamlit as st


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from main import run_pipeline  # noqa: E402


DEFAULT_BASELINE = "data/local/baseline.json"
DEFAULT_CURRENT = "data/local/drift_simule.json"
_ACCESS_KEY_PATTERN = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_ACCOUNT_ID_PATTERN = re.compile(r"\b\d{12}\b")
_ARN_PATTERN = re.compile(r"\barn:aws:[^\s,;]+", re.IGNORECASE)
_SECRET_ASSIGNMENT_PATTERN = re.compile(
    r"(?i)\b(?:aws_secret_access_key|secret_access_key|llm_api_key|api_key)"
    r"\b\s*[:=]\s*(['\"]?)[^\s,;]+"
)


def _resolve_path(value: str) -> Path:
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    return path.resolve()


def _safe_display(value: Any, preserve_lines: bool = False) -> str:
    """Masque les motifs de credentials et d'identifiants dans le texte affiché."""
    if value is None:
        return ""
    raw_text = str(value)
    if preserve_lines:
        text = "\n".join(" ".join(line.split()) for line in raw_text.splitlines())
    else:
        text = " ".join(raw_text.split())
    text = _ACCESS_KEY_PATTERN.sub("MASKED_KEY_ID", text)
    text = _SECRET_ASSIGNMENT_PATTERN.sub("credential=MASKED", text)
    text = _ARN_PATTERN.sub("MASKED_ARN", text)
    text = _ACCOUNT_ID_PATTERN.sub("MASKED_ACCOUNT_ID", text)
    return text


def _mapping_rows(mapping: Any, label: str, count_label: str) -> list[dict[str, Any]]:
    if not isinstance(mapping, Mapping):
        return []
    return [
        {label: _safe_display(key), count_label: value}
        for key, value in sorted(mapping.items(), key=lambda item: str(item[0]).casefold())
    ]


def _drift_rows(analysis: Mapping[str, Any]) -> list[dict[str, Any]]:
    drifts = analysis.get("drifts", ())
    if not isinstance(drifts, Sequence) or isinstance(drifts, (str, bytes)):
        return []
    rows = []
    for item in drifts:
        if not isinstance(item, Mapping):
            continue
        rows.append(
            {
                "Changement": _safe_display(item.get("change_type")) or "—",
                "Service": _safe_display(item.get("service")) or "inconnu",
                "Statut": _safe_display(item.get("status")) or "inconnu",
                "Gravité": _safe_display(item.get("severity_level")) or "INFO",
                "Score": item.get("risk_score"),
                "Famille CIS": _safe_display(item.get("cis_family")) or "—",
                "Constat": _safe_display(item.get("title")) or "Constat sans titre",
            }
        )
    return rows


def _priority_rows(evaluation: Mapping[str, Any]) -> list[dict[str, Any]]:
    items = evaluation.get("priority_items", ())
    if not isinstance(items, Sequence) or isinstance(items, (str, bytes)):
        return []
    rows = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        rows.append(
            {
                "Priorité": item.get("priority"),
                "Gravité": _safe_display(item.get("severity_level")) or "INFO",
                "Score": item.get("risk_score"),
                "Dérive": "Oui" if item.get("is_drifted") else "Non",
                "Service": _safe_display(item.get("service")) or "inconnu",
                "Statut": _safe_display(item.get("status")) or "inconnu",
                "Constat": _safe_display(item.get("title")) or "Constat sans titre",
                "Justification": _safe_display(item.get("priority_reason")),
            }
        )
    return rows


def _alert_rows(evaluation: Mapping[str, Any]) -> list[dict[str, Any]]:
    alerts = evaluation.get("alerts", ())
    if not isinstance(alerts, Sequence) or isinstance(alerts, (str, bytes)):
        return []
    rows = []
    for alert in alerts:
        if not isinstance(alert, Mapping):
            continue
        rows.append(
            {
                "Gravité": _safe_display(alert.get("severity_level")) or "INFO",
                "Type": _safe_display(alert.get("alert_type")) or "—",
                "Service": _safe_display(alert.get("service")) or "inconnu",
                "Constat": _safe_display(alert.get("title")) or "Constat prioritaire",
                "Dérive": "Oui" if alert.get("is_drifted") else "Non",
                "Justification": _safe_display(alert.get("reason")),
                "Action attendue": _safe_display(alert.get("action_required")),
            }
        )
    return rows


def _display_results(results: Mapping[str, Any]) -> None:
    cartography = results["cartography"]
    analysis = results["analysis"]
    evaluation = results["evaluation"]
    report_result = results["report"]
    diff = results["diff_summary"]
    alert_rows = _alert_rows(evaluation)
    alert_summary = evaluation.get("alert_summary")
    alert_count = (
        alert_summary.get("total", len(alert_rows))
        if isinstance(alert_summary, Mapping)
        else len(alert_rows)
    )

    st.subheader("Indicateurs clés")
    first_row = st.columns(4)
    first_row[0].metric(
        "Constats",
        results["current_summary"]["total_items"],
    )
    first_row[1].metric("Ressources uniques", cartography["unique_resources"])
    first_row[2].metric(
        "Changements",
        diff["total_changes"],
        delta=(
            f"+{diff['added_count']} / -{diff['removed_count']} / "
            f"~{diff['modified_count']}"
        ),
    )
    first_row[3].metric("Dérives retenues", len(analysis["drifts"]))

    second_row = st.columns(4)
    second_row[0].metric("Éléments prioritaires", evaluation["total_items"])
    second_row[1].metric("Alertes actionnables", alert_count)
    mode_labels = {
        "local": "Local",
        "local_fallback": "Repli local",
        "llm": "LLM",
    }
    second_row[2].metric("Mode de rédaction", mode_labels.get(report_result["mode"], "Local"))
    cost = report_result.get("estimated_cost_dh")
    second_row[3].metric(
        "Coût estimé",
        f"{cost} DH" if cost is not None else "Non estimé",
    )

    cartography_tab, priorities_tab, report_tab = st.tabs(
        ["Cartographie & Dérives", "Priorités", "Rapport"]
    )
    with cartography_tab:
        st.subheader("Répartition")
        service_column, status_column = st.columns(2)
        with service_column:
            st.markdown("**Par service**")
            service_rows = _mapping_rows(cartography["by_service"], "Service", "Constats")
            if service_rows:
                st.dataframe(service_rows, hide_index=True, use_container_width=True)
            else:
                st.info("Aucune répartition par service disponible.")
        with status_column:
            st.markdown("**Par statut**")
            status_rows = _mapping_rows(cartography["by_status"], "Statut", "Constats")
            if status_rows:
                st.dataframe(status_rows, hide_index=True, use_container_width=True)
            else:
                st.info("Aucune répartition par statut disponible.")

        st.subheader("Dérives analysées")
        drift_rows = _drift_rows(analysis)
        if drift_rows:
            st.dataframe(drift_rows, hide_index=True, use_container_width=True)
        else:
            st.info("Aucune dérive de sécurité retenue.")

        st.subheader("Alertes actionnables")
        if alert_rows:
            st.dataframe(alert_rows, hide_index=True, use_container_width=True)
        else:
            st.info("Aucune alerte de haute criticité ou dérive nouvelle.")

    with priorities_tab:
        st.subheader("Éléments classés par priorité")
        st.caption("Le score, la gravité, le statut de dérive et la justification sont affichés.")
        priority_rows = _priority_rows(evaluation)
        if priority_rows:
            st.dataframe(priority_rows, hide_index=True, use_container_width=True)
        else:
            st.info("Aucun élément prioritaire à afficher.")

    with report_tab:
        st.subheader("Rapport généré")
        report_text = _safe_display(report_result.get("report", ""), preserve_lines=True)
        st.text(report_text or "Aucun rapport disponible.")
        st.download_button(
            "Télécharger le rapport texte",
            data=report_text,
            file_name="audit_report.txt",
            mime="text/plain",
        )

        st.subheader("Plan de vérification défensif")
        plan = report_result.get("remediation_plan", ())
        if isinstance(plan, Sequence) and not isinstance(plan, (str, bytes)) and plan:
            for index, item in enumerate(plan, start=1):
                if not isinstance(item, Mapping):
                    continue
                title = _safe_display(item.get("finding")) or "Constat"
                priority = _safe_display(item.get("priority")) or "INFO"
                with st.expander(f"{index}. [{priority}] {title}"):
                    objective = _safe_display(item.get("objective"))
                    risk = _safe_display(item.get("risk"))
                    if objective:
                        st.markdown(f"**Objectif :** {objective}")
                    if risk:
                        st.markdown(f"**Risque :** {risk}")
                    st.markdown(
                        f"**Recommandation :** "
                        f"{_safe_display(item.get('recommendation'))}"
                    )
                    st.markdown(
                        f"**Vérification :** {_safe_display(item.get('verification'))}"
                    )
                    verification_steps = item.get("verification_steps", ())
                    if isinstance(verification_steps, Sequence) and not isinstance(
                        verification_steps, (str, bytes)
                    ) and verification_steps:
                        st.markdown("**Étapes de vérification :**")
                        for step in verification_steps:
                            st.markdown(f"- {_safe_display(step)}")
                    cli_examples = item.get("cli_examples", ())
                    if isinstance(cli_examples, Sequence) and not isinstance(
                        cli_examples, (str, bytes)
                    ) and cli_examples:
                        st.markdown("**Exemples de commandes en lecture seule :**")
                        for command in cli_examples:
                            st.code(_safe_display(command), language="bash")
                    configuration_example = _safe_display(
                        item.get("configuration_example")
                    )
                    if configuration_example:
                        st.markdown(
                            "**Exemple de configuration cible (à adapter) :**"
                        )
                        st.code(configuration_example)
                    caution = _safe_display(item.get("caution"))
                    if caution:
                        st.warning(caution)
        else:
            st.info("Aucune étape de vérification disponible.")


def main() -> None:
    st.set_page_config(
        page_title="Audit cloud AWS — local",
        page_icon="☁️",
        layout="wide",
    )
    st.title("Audit cloud AWS — mode local")
    st.caption(
        "Analyse de scans JSON locaux. Aucun appel AWS n'est effectué ; "
        "le LLM est désactivé par défaut."
    )

    with st.sidebar:
        st.header("Sources et options")
        baseline_text = st.text_input("Scan de référence", value=DEFAULT_BASELINE)
        current_text = st.text_input("Scan actuel", value=DEFAULT_CURRENT)
        use_llm = st.checkbox(
            "Utiliser un LLM",
            value=False,
            help="Aucun client LLM n'est configuré par défaut ; le repli reste local.",
        )
        max_tokens = int(
            st.number_input(
                "max_tokens",
                min_value=1,
                max_value=8192,
                value=600,
                step=50,
                help="Budget transmis au rédacteur si un client LLM est configuré.",
            )
        )
        run_clicked = st.button("Lancer l'analyse", type="primary", use_container_width=True)

    baseline_path = _resolve_path(baseline_text)
    current_path = _resolve_path(current_text)
    default_paths_selected = (
        baseline_path == (PROJECT_ROOT / DEFAULT_BASELINE).resolve()
        and current_path == (PROJECT_ROOT / DEFAULT_CURRENT).resolve()
    )
    defaults_exist = baseline_path.is_file() and current_path.is_file()
    auto_run = (
        default_paths_selected
        and defaults_exist
        and not st.session_state.get("_default_auto_run_done", False)
    )
    if auto_run:
        st.session_state["_default_auto_run_done"] = True

    if default_paths_selected and not defaults_exist:
        st.warning(
            "Les scans JSON par défaut sont introuvables. Vérifiez les chemins "
            "ou sélectionnez des fichiers locaux dans la barre latérale."
        )

    if run_clicked or auto_run:
        if not baseline_path.is_file() or not current_path.is_file():
            st.session_state.pop("audit_results", None)
            st.error("Un des fichiers de scan est introuvable. Vérifiez les chemins fournis.")
        else:
            try:
                with st.spinner("Analyse des scans locaux…"):
                    st.session_state["audit_results"] = run_pipeline(
                        baseline_path=baseline_path,
                        current_path=current_path,
                        use_llm=use_llm,
                        max_tokens=max_tokens,
                        output_dir=None,
                    )
            except (FileNotFoundError, ValueError, OSError) as exc:
                st.session_state.pop("audit_results", None)
                st.error(f"Analyse impossible : {_safe_display(exc)}")

    results = st.session_state.get("audit_results")
    if isinstance(results, Mapping):
        if results["report"]["mode"] == "local_fallback":
            st.warning(
                "Le client LLM n'est pas configuré ou la réponse n'a pas été utilisée ; "
                "le rapport reste déterministe et local."
            )
        _display_results(results)
    elif not (default_paths_selected and not defaults_exist):
        st.info("Lancez l'analyse pour afficher la cartographie, les dérives et le rapport.")


main()