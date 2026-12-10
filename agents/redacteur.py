"""Génération locale de rapport et de plan de vérification défensif."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any, Callable


_SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_COMMAND_LINE = re.compile(
    r"(?im)^\s*(?:[-*]\s*)?(?:[$>#]\s*)?"
    r"(?:aws\s+\w+|terraform\s+\w+|kubectl\s+\w+|sudo\s+|bash\s+|pwsh\s+|"
    r"rm\s+-|del\s+|Remove-Item\b|DROP\s+TABLE\b)"
)
_DESTRUCTIVE_AWS_ACTION = re.compile(
    r"(?i)\baws\s+(?:s3|iam|ec2|rds|kms|cloudtrail)\s+"
    r"(?:rm|delete|put|update|terminate|revoke|detach)\b"
)
_CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


def _text(value: Any, limit: int = 240) -> str:
    if value is None or isinstance(value, (Mapping, list, tuple, set)):
        return ""
    text = " ".join(str(value).split())
    return text[:limit]


def _count(mapping: Any, key: str) -> int:
    if not isinstance(mapping, Mapping):
        return 0
    value = mapping.get(key, 0)
    if isinstance(value, bool):
        return 0
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _sequence(mapping: Any, key: str) -> list[Mapping[str, Any]]:
    if not isinstance(mapping, Mapping):
        return []
    values = mapping.get(key, ())
    if not isinstance(values, Sequence) or isinstance(values, (str, bytes)):
        return []
    return [value for value in values if isinstance(value, Mapping)]


def _priority_items(
    analysis: Mapping[str, Any] | None,
    evaluation: Mapping[str, Any] | None,
) -> list[Mapping[str, Any]]:
    evaluated = _sequence(evaluation, "priority_items")
    if evaluated:
        return evaluated
    if analysis is None:
        return []
    return (
        _sequence(analysis, "priority_findings")
        or _sequence(analysis, "drifts")
        or _sequence(analysis, "notable_findings")
    )


def _item_context(item: Mapping[str, Any]) -> tuple[str, str, str, list[str]]:
    service = _text(item.get("service")).casefold()
    status = _text(item.get("status")).upper()
    title = _text(item.get("title")) or _text(item.get("check_id")) or service
    nvd = item.get("nvd_context")
    nvd = nvd if isinstance(nvd, Mapping) else {}
    cves = {
        value.upper()
        for value in _CVE_PATTERN.findall(title)
    }
    detected = nvd.get("detected_cves", nvd.get("cves", ()))
    if isinstance(detected, Sequence) and not isinstance(detected, (str, bytes)):
        cves.update(
            text.upper()
            for value in detected
            if (text := _text(value))
        )
    return service, status, title, sorted(cves)


def _plan_details(item: Mapping[str, Any]) -> dict[str, Any]:
    service, status, title, cves = _item_context(item)
    is_active = status in {"FAIL", "WARN"} or item.get("is_drifted") is True
    context_text = " ".join(
        (
            title,
            _text(item.get("check_id")),
            _text(item.get("service")),
        )
    ).casefold()

    if cves:
        nvd = item.get("nvd_context")
        nvd = nvd if isinstance(nvd, Mapping) else {}
        enriched_cves = nvd.get("enriched_cves", ())
        if isinstance(enriched_cves, Sequence) and not isinstance(
            enriched_cves, (str, bytes)
        ) and enriched_cves:
            risk = (
                "La CVE est présente dans l'index NVD local ; la présence d'un "
                "score ne confirme pas à elle seule que la version déployée est affectée."
            )
        else:
            risk = (
                "La CVE est détectée, mais aucune donnée NVD exploitable n'est "
                "disponible localement ; sa gravité reste à confirmer."
            )
        return {
            "objective": "Confirmer l'applicabilité de la CVE et réduire l'exposition.",
            "risk": risk,
            "recommendation": (
                "Identifier le paquet, l'image et la version réellement déployés ; "
                "comparer avec l'avis éditeur, puis préparer une mise à niveau testée."
            ),
            "verification": (
                "Vérifier la version affectée, le correctif éditeur et le résultat "
                "du contrôle de vulnérabilité après déploiement approuvé."
            ),
            "verification_steps": [
                "Identifier le composant, sa version exacte et les workloads concernés.",
                "Comparer ces éléments à l'avis éditeur et au contexte CVE local.",
                "Tester une version corrigée en environnement non-production.",
                "Planifier la mise à niveau via le processus de changement approuvé.",
                "Relancer le contrôle et vérifier que la CVE n'est plus détectée.",
            ],
            "cli_examples": [
                "aws inspector2 list-findings --max-results 10  # si Inspector est activé"
            ],
            "configuration_example": (
                "Déployer une version explicitement corrigée par l'éditeur après "
                "validation de compatibilité ; ne pas déduire une version cible du seul CVE."
            ),
            "caution": (
                "Ne pas appliquer de mise à niveau automatique ; vérifier les "
                "dépendances, sauvegardes et contraintes de disponibilité."
            ),
        }

    if is_active and (service == "s3" or "bucket" in context_text) and re.search(
        r"\b(public|publicly|bucket|acl)\b",
        context_text,
    ):
        return {
            "objective": "Empêcher toute exposition publique non autorisée du bucket.",
            "risk": (
                "Un bucket ou une politique publique peut rendre des données "
                "accessibles hors du périmètre prévu."
            ),
            "recommendation": (
                "Confirmer le besoin métier d'accès public, examiner les ACL, "
                "la politique du bucket et les quatre réglages Public Access Block."
            ),
            "verification": (
                "Vérifier en lecture seule l'état Public Access Block, la politique "
                "et les ACL, puis confirmer l'accès attendu avec le propriétaire."
            ),
            "verification_steps": [
                "Confirmer si le contenu doit être public et identifier son propriétaire.",
                "Examiner les réglages au niveau compte et bucket, les ACL et les policies.",
                "Vérifier que l'accès public observé correspond à une exception approuvée.",
                "Si l'exposition n'est pas voulue, soumettre une correction minimale pour validation.",
                "Après changement approuvé, refaire les vérifications et comparer le scan.",
            ],
            "cli_examples": [
                "aws s3api get-public-access-block --bucket <bucket-name>",
                "aws s3api get-bucket-policy-status --bucket <bucket-name>",
                "aws s3api get-bucket-acl --bucket <bucket-name>",
            ],
            "configuration_example": (
                "PublicAccessBlockConfiguration: BlockPublicAcls=true, "
                "IgnorePublicAcls=true, BlockPublicPolicy=true, "
                "RestrictPublicBuckets=true (à valider selon le besoin métier)."
            ),
            "caution": (
                "Ne pas bloquer un site ou partage public légitime sans confirmer "
                "l'impact fonctionnel et obtenir l'approbation du propriétaire."
            ),
        }

    network_service = service in {"ec2", "vpc", "network"}
    network_rule = re.search(
        r"\b(security group|ingress|ssh|rdp|port|0\.0\.0\.0/0|::/0)\b",
        context_text,
    )
    public_network = re.search(
        r"\b(public|open|unrestricted|exposed|0\.0\.0\.0/0|::/0|22|3389)\b",
        context_text,
    )
    if is_active and network_rule and (network_service or public_network):
        return {
            "objective": "Réduire l'exposition réseau aux seules sources autorisées.",
            "risk": (
                "Une règle d'entrée trop large, notamment sur SSH/RDP, augmente "
                "la surface d'attaque accessible depuis Internet."
            ),
            "recommendation": (
                "Identifier le groupe de sécurité et le port concernés ; confirmer "
                "les CIDR nécessaires et privilégier une source d'administration dédiée."
            ),
            "verification": (
                "Examiner les règles d'entrée en lecture seule et confirmer les "
                "ports, protocoles et plages sources attendus."
            ),
            "verification_steps": [
                "Identifier les instances, interfaces et groupes de sécurité associés.",
                "Relever les ports, protocoles et CIDR autorisés, sans modifier la règle.",
                "Confirmer les sources d'administration approuvées avec le propriétaire.",
                "Préparer une règle limitée aux CIDR requis et la faire valider.",
                "Après déploiement approuvé, vérifier l'accès nécessaire et le diff du scan.",
            ],
            "cli_examples": [
                "aws ec2 describe-security-groups --group-ids <sg-id> --region <region>"
            ],
            "configuration_example": (
                "Ingress SSH/RDP : autoriser uniquement <cidr-administration-approuve>, "
                "et non 0.0.0.0/0 ou ::/0."
            ),
            "caution": (
                "Ne pas supprimer une règle avant d'avoir confirmé les accès "
                "d'exploitation, les dépendances et la procédure de retour arrière."
            ),
        }

    iam_problem = re.search(
        r"\b(mfa|multi[- ]factor|permission|policy|privilege|administrator|root)\b",
        context_text,
    ) and (service == "iam" or "identity" in context_text or "iam" in context_text)
    if is_active and iam_problem:
        return {
            "objective": "Renforcer l'authentification et limiter les privilèges IAM.",
            "risk": (
                "Un MFA absent ou des permissions trop larges facilitent "
                "l'utilisation abusive d'une identité compromise."
            ),
            "recommendation": (
                "Examiner l'état MFA, les politiques attachées et leur portée ; "
                "faire valider le moindre privilège sans retirer d'accès à l'aveugle."
            ),
            "verification": (
                "Contrôler l'enrôlement MFA et les permissions effectives en lecture "
                "seule, puis confirmer l'accès requis avec le propriétaire."
            ),
            "verification_steps": [
                "Identifier l'utilisateur ou le rôle et confirmer son besoin d'accès.",
                "Vérifier les appareils MFA et les politiques directes, héritées et de session.",
                "Comparer les actions et ressources autorisées au besoin métier.",
                "Faire valider MFA et toute réduction de privilège par l'équipe identité.",
                "Vérifier l'accès légitime et relancer le contrôle après changement approuvé.",
            ],
            "cli_examples": [
                "aws iam list-mfa-devices --user-name <user-name>",
                "aws iam list-attached-user-policies --user-name <user-name>",
            ],
            "configuration_example": (
                "Exiger le MFA pour les identités console et limiter les policies "
                "aux actions et ressources nécessaires."
            ),
            "caution": (
                "Éviter le verrouillage d'accès : préserver les comptes de secours "
                "contrôlés et tester toute modification d'identité."
            ),
        }

    return {
        "objective": "Confirmer l'écart et déterminer la mesure minimale adaptée.",
        "risk": (
            "Les données disponibles ne suffisent pas à caractériser précisément "
            "l'impact ; traiter le score comme un signal de triage."
        ),
        "recommendation": (
            "Faire confirmer le constat, son propriétaire et son contexte avant "
            "d'ouvrir une demande de changement."
        ),
        "verification": (
            "Revoir le contrôle et ses preuves en lecture seule, puis comparer "
            "un prochain scan local à l'état de référence."
        ),
        "verification_steps": [
            "Vérifier la ressource et la règle concernés dans les données sources.",
            "Confirmer l'état attendu et les dépendances avec le propriétaire.",
            "Documenter les inconnues avant toute proposition de correction.",
            "Après approbation, vérifier le changement par un nouveau scan.",
        ],
        "cli_examples": [],
        "configuration_example": "",
        "caution": (
            "Aucune action n'est exécutée automatiquement ; ne pas appliquer "
            "une recommandation sans validation du contexte."
        ),
    }


def _make_plan(
    items: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    plan: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in items[:5]:
        severity = _text(item.get("severity_level")).upper() or "INFO"
        service = _text(item.get("service")) or "service non précisé"
        title = _text(item.get("title")) or _text(item.get("check_id")) or service
        identity = _text(item.get("key")) or f"{service}:{title}"
        if identity in seen:
            continue
        seen.add(identity)
        details = _plan_details(item)
        plan.append(
            {
                "priority": severity,
                "finding": title,
                "resource_id": _text(item.get("resource_id")),
                **details,
            }
        )
    if not plan:
        plan.append(
            {
                "priority": "INFO",
                "finding": "Aucun constat prioritaire fourni",
                "resource_id": "",
                "objective": "Valider la qualité des données d'entrée.",
                "risk": "Aucun élément prioritaire n'a été transmis au rédacteur.",
                "recommendation": (
                    "Conserver la baseline et confirmer que les constats ont été "
                    "normalisés avant leur analyse."
                ),
                "verification": (
                    "Répéter l'analyse sur des données locales et vérifier que les "
                    "états PASS, FAIL et inconnus sont représentés."
                ),
                "verification_steps": [
                    "Confirmer que le scan contient les constats attendus.",
                    "Vérifier la normalisation des états et des ressources.",
                ],
                "cli_examples": [],
                "configuration_example": "",
                "caution": "Ne pas déduire l'absence de risque d'un scan incomplet.",
            }
        )
    return plan


def _count_line(label: str, counts: Any, keys: Sequence[str]) -> str:
    if not isinstance(counts, Mapping):
        return f"{label} : non disponible."
    parts = [f"{key}={_count(counts, key)}" for key in keys]
    return f"{label} : " + ", ".join(parts) + "."


def _named_counts(label: str, values: Any) -> str | None:
    if not isinstance(values, Mapping) or not values:
        return None
    parts = [
        f"{_text(key)}={_count(values, str(key))}"
        for key in sorted(values, key=lambda value: str(value).casefold())
    ]
    return f"{label} : " + ", ".join(parts) + "."


def _alerts_for_report(
    analysis: Mapping[str, Any] | None,
    evaluation: Mapping[str, Any] | None,
) -> tuple[list[Mapping[str, Any]], Mapping[str, Any]]:
    if isinstance(evaluation, Mapping) and "alerts" in evaluation:
        alerts = _sequence(evaluation, "alerts")
        summary = evaluation.get("alert_summary")
        if isinstance(summary, Mapping):
            return alerts, summary
    priority_items = _priority_items(analysis, evaluation)
    if not priority_items:
        return [], {"total": 0, "critical": 0, "high": 0, "drifts": 0, "new_drifts": 0}
    from agents.evaluateur import run_evaluateur

    derived = run_evaluateur(priority_items)
    return _sequence(derived, "alerts"), derived["alert_summary"]


def _local_report(
    cartography: Mapping[str, Any] | None,
    analysis: Mapping[str, Any] | None,
    evaluation: Mapping[str, Any] | None,
    plan: Sequence[Mapping[str, Any]],
    alerts: Sequence[Mapping[str, Any]],
) -> str:
    cartography = cartography if isinstance(cartography, Mapping) else {}
    analysis = analysis if isinstance(analysis, Mapping) else {}
    evaluation = evaluation if isinstance(evaluation, Mapping) else {}

    lines = [
        "Rapport d'audit AWS — synthèse locale",
        "",
        (
            "Inventaire : "
            f"{_count(cartography, 'total_findings')} constats, "
            f"{_count(cartography, 'unique_resources')} ressources distinctes."
        ),
        _count_line("Statuts", cartography.get("by_status"), ("FAIL", "WARN", "PASS")),
        (
            "Changements : "
            f"{_count(analysis.get('change_counts'), 'added')} ajouts, "
            f"{_count(analysis.get('change_counts'), 'removed')} retraits, "
            f"{_count(analysis.get('change_counts'), 'modified')} modifications."
        ),
        f"Dérives de sécurité retenues : {len(_sequence(analysis, 'drifts'))}.",
        _count_line("Gravités", evaluation.get("severity_counts"), _SEVERITY_ORDER),
    ]
    alert_summary = evaluation.get("alert_summary")
    if not isinstance(alert_summary, Mapping):
        alert_summary = {}
    lines.extend(
        [
            "",
            (
                "Alertes actionnables : "
                f"{_count(alert_summary, 'total')} au total "
                f"(CRITICAL={_count(alert_summary, 'critical')}, "
                f"HIGH={_count(alert_summary, 'high')}, "
                f"dérives={_count(alert_summary, 'drifts')}, "
                f"nouvelles dérives={_count(alert_summary, 'new_drifts')})."
            ),
        ]
    )
    if alerts:
        for alert in alerts:
            severity = _text(alert.get("severity_level")).upper() or "INFO"
            title = _text(alert.get("title")) or "Constat prioritaire"
            alert_type = _text(alert.get("alert_type")) or "high_risk_finding"
            lines.append(
                f"- [{severity}] {title} ({alert_type}) — "
                f"{_text(alert.get('reason'))}"
            )
            action = _text(alert.get("action_required"))
            if action:
                lines.append(f"  Action attendue : {action}")
    else:
        lines.append("- Aucune alerte de haute criticité ou dérive nouvelle.")

    service_line = _named_counts("Services", cartography.get("by_service"))
    family_line = _named_counts("Familles CIS", analysis.get("by_cis_family"))
    if service_line is not None:
        lines.append(service_line)
    if family_line is not None:
        lines.append(family_line)
    lines.extend(["", "Priorités immédiates :"])

    priorities = _sequence(evaluation, "priority_items")
    if not priorities:
        priorities = _priority_items(analysis, None)
    if priorities:
        for item in priorities[:5]:
            severity = _text(item.get("severity_level")).upper() or "INFO"
            score = item.get("risk_score")
            score_text = f", score {score}/100" if isinstance(score, (int, float)) else ""
            title = _text(item.get("title")) or _text(item.get("service")) or "constat"
            drift = " — dérive confirmée" if item.get("is_drifted") is True else ""
            lines.append(f"- [{severity}{score_text}] {title}{drift}")
    else:
        lines.append("- Aucun élément prioritaire fourni.")

    lines.extend(["", "Plan défensif de remédiation et de vérification :"])
    for index, item in enumerate(plan, start=1):
        lines.extend(
            [
                f"{index}. [{item['priority']}] {item['finding']}",
                f"   Objectif : {item['objective']}",
                f"   Risque : {item['risk']}",
                f"   Recommandation : {item['recommendation']}",
                f"   Vérification : {item['verification']}",
                "   Étapes de vérification :",
            ]
        )
        for step in item.get("verification_steps", ()):
            lines.append(f"   - {step}")
        cli_examples = item.get("cli_examples", ())
        if isinstance(cli_examples, Sequence) and not isinstance(
            cli_examples, (str, bytes)
        ) and cli_examples:
            lines.append("   Commandes de lecture seule (à adapter) :")
            lines.extend(f"   - {command}" for command in cli_examples)
        config_example = _text(item.get("configuration_example"))
        if config_example:
            lines.append(f"   Exemple de configuration cible : {config_example}")
        caution = _text(item.get("caution"))
        if caution:
            lines.append(f"   Précaution : {caution}")
    lines.extend(
        [
            "",
            "Rapport fondé sur les données fournies ; aucune connexion AWS n'a été effectuée.",
        ]
    )
    return "\n".join(lines)


def _llm_prompt(
    cartography: Mapping[str, Any] | None,
    analysis: Mapping[str, Any] | None,
    evaluation: Mapping[str, Any] | None,
) -> str:
    cartography = cartography if isinstance(cartography, Mapping) else {}
    analysis = analysis if isinstance(analysis, Mapping) else {}
    evaluation = evaluation if isinstance(evaluation, Mapping) else {}
    aggregate = {
        "total_findings": _count(cartography, "total_findings"),
        "unique_resources": _count(cartography, "unique_resources"),
        "changes": {
            key: _count(analysis.get("change_counts"), key)
            for key in ("added", "removed", "modified")
        },
        "severity_counts": {
            key: _count(evaluation.get("severity_counts"), key)
            for key in _SEVERITY_ORDER
        },
        "drifted_count": _count(analysis, "drift_count")
        or len(_sequence(analysis, "drifts")),
    }
    return (
        "Rédige une synthèse courte en français à partir de ces seuls compteurs "
        "agrégés. N'invente aucun fait, n'inclus aucune commande, secret, nom ou "
        "identifiant de ressource. La remédiation et les vérifications seront "
        "fournies séparément par le programme. Données : "
        + json.dumps(aggregate, ensure_ascii=False, sort_keys=True)
    )


def _client_callable(client: Any) -> Callable[..., Any] | None:
    for method_name in ("generate", "complete"):
        method = getattr(client, method_name, None)
        if callable(method):
            return method
    if callable(client):
        return client
    return None


def _response_text(response: Any) -> str | None:
    if isinstance(response, str):
        return response.strip() or None
    if isinstance(response, Mapping):
        for key in ("text", "content", "output_text"):
            value = response.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return None
    for attribute in ("text", "content", "output_text"):
        value = getattr(response, attribute, None)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _reported_completion_tokens(response: Any) -> int | None:
    if not isinstance(response, Mapping):
        return None
    usage = response.get("usage")
    if not isinstance(usage, Mapping):
        return None
    for key in ("completion_tokens", "output_tokens"):
        value = usage.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return None


def _limit_response_bytes(text: str, max_tokens: int) -> tuple[str, bool]:
    """Applique une borne UTF-8 prudente si le client ne fournit pas son usage."""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_tokens:
        return text, False
    limited = encoded[:max_tokens]
    while limited:
        try:
            return limited.decode("utf-8").rstrip(), True
        except UnicodeDecodeError:
            limited = limited[:-1]
    return "", True


def run_redacteur(
    cartography: Mapping[str, Any] | None = None,
    analysis: Mapping[str, Any] | None = None,
    evaluation: Mapping[str, Any] | None = None,
    use_llm: bool = False,
    llm_client: Any = None,
    max_tokens: int = 600,
) -> dict[str, Any]:
    """Produit un rapport français et un plan sans action destructive.

    En mode LLM, le client doit être appelable ou exposer ``generate`` /
    ``complete`` avec les paramètres ``prompt`` et ``max_tokens``. Aucune
    intégration ni connexion n'est créée par ce module. Si le client ne retourne
    pas son nombre de tokens, une borne UTF-8 prudente limite localement le texte.
    """
    if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens < 1:
        raise ValueError("max_tokens doit être un entier strictement positif.")

    priority_items = _priority_items(analysis, evaluation)
    if isinstance(evaluation, Mapping):
        priority_items = _sequence(evaluation, "priority_items") or priority_items
    plan = _make_plan(priority_items)
    alerts, alert_summary = _alerts_for_report(analysis, evaluation)
    if not isinstance(evaluation, Mapping):
        evaluation = {}
    evaluation_for_report = dict(evaluation)
    evaluation_for_report.setdefault("alert_summary", alert_summary)
    local_report = _local_report(
        cartography,
        analysis,
        evaluation_for_report,
        plan,
        alerts,
    )
    result: dict[str, Any] = {
        "report": local_report,
        "remediation_plan": plan,
        "alerts": alerts,
        "alert_summary": dict(alert_summary),
        "mode": "local",
        "llm_used": False,
        "llm_truncated": False,
        "llm_summary": None,
        "fallback_reason": None,
        "max_tokens": max_tokens,
        "estimated_cost_dh": 0,
    }
    if not use_llm:
        return result

    call_client = _client_callable(llm_client) if llm_client is not None else None
    if call_client is None:
        result["mode"] = "local_fallback"
        result["fallback_reason"] = "Client LLM absent ou interface non prise en charge."
        return result

    result["estimated_cost_dh"] = None
    try:
        response = call_client(
            _llm_prompt(cartography, analysis, evaluation),
            max_tokens=max_tokens,
        )
    except Exception as exc:
        result["mode"] = "local_fallback"
        result["fallback_reason"] = (
            f"Le client LLM a échoué ({type(exc).__name__}) ; "
            "le rapport local est conservé."
        )
        return result
    generated_report = _response_text(response)
    completion_tokens = _reported_completion_tokens(response)
    if generated_report is None:
        result["mode"] = "local_fallback"
        result["fallback_reason"] = "Le client LLM n'a pas fourni de texte exploitable."
        return result
    if completion_tokens is not None and (
        completion_tokens < 0 or completion_tokens > max_tokens
    ):
        result["mode"] = "local_fallback"
        result["fallback_reason"] = "L'usage déclaré dépasse max_tokens ou est invalide."
        return result
    if (
        "```" in generated_report
        or _COMMAND_LINE.search(generated_report)
        or _DESTRUCTIVE_AWS_ACTION.search(generated_report)
    ):
        result["mode"] = "local_fallback"
        result["fallback_reason"] = "La réponse contient une ligne de commande."
        return result
    if completion_tokens is None:
        generated_report, truncated = _limit_response_bytes(generated_report, max_tokens)
        if not generated_report:
            result["mode"] = "local_fallback"
            result["fallback_reason"] = "La réponse est vide après application de max_tokens."
            return result
        result["llm_truncated"] = truncated

    if len(generated_report.encode("utf-8")) > max_tokens * 8:
        result["mode"] = "local_fallback"
        result["fallback_reason"] = (
            "La réponse dépasse la limite de taille défensive ; "
            "le rapport local est conservé."
        )
        return result
    result["llm_summary"] = generated_report
    result["report"] = (
        generated_report
        + "\n\n---\n\n"
        + local_report
    )
    result["mode"] = "llm"
    result["llm_used"] = True
    return result