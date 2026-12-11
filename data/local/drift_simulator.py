import json
import os
import random
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

TARGET_FILE = Path("data/local/drift_simule.json")
INTERVAL_SECONDS = 5
ACCOUNT_ID = "651616155755"
REGION = "eu-west-3"

SEVERITY_MAP = {
    "Low": 2,
    "Medium": 3,
    "High": 4,
    "Critical": 5,
}

# Catalogue des 25 scénarios de drift (D1 à D25)
SCENARIOS = [
    # 1. Journalisation & Surveillance
    {"id": "D1", "service": "cloudtrail", "mode": "FAIL", "severity": "High", "check": "cloudtrail_agentcore_logging_enabled", "resource": "trail-agentcore-main", "res_type": "AwsCloudTrailTrail", "cis": "3.1", "msg": "AgentCore logging désactivé sur le trail principal.", "fix": "Réactiver la journalisation AgentCore dans CloudTrail."},
    {"id": "D2", "service": "cloudtrail", "mode": "FAIL", "severity": "Medium", "check": "cloudtrail_agentcore_selector_valid", "resource": "trail-agentcore-main", "res_type": "AwsCloudTrailTrail", "cis": "3.1", "msg": "Sélecteur d'événements AgentCore modifié (événements d'écriture exclus).", "fix": "Restaurer le sélecteur d'événements sur ReadWriteType=All."},
    {"id": "D3", "service": "cloudtrail", "mode": "FAIL", "severity": "Critical", "check": "cloudtrail_multi_region_enabled", "resource": "org-master-trail", "res_type": "AwsCloudTrailTrail", "cis": "3.1", "msg": "Trail CloudTrail multi-régions supprimé ou arrêté.", "fix": "Recréer et activer un trail multi-régions avec chiffrement KMS."},
    {"id": "D4", "service": "cloudwatch", "mode": "FAIL", "severity": "High", "check": "cloudwatch_log_metric_filter_root_usage", "resource": "alarm-root-usage", "res_type": "AwsCloudWatchAlarm", "cis": "4.3", "msg": "Alarme CloudWatch de surveillance du compte Root supprimée.", "fix": "Recréer l'alarme CloudWatch et l'associer à un topic SNS actif."},
    {"id": "D5", "service": "cloudwatch", "mode": "FAIL", "severity": "Medium", "check": "cloudwatch_log_metric_filter_unauthorized_api_calls", "resource": "filter-unauth-api", "res_type": "AwsCloudWatchLogGroup", "cis": "4.1", "msg": "Metric Filter pour appels API non autorisés supprimé.", "fix": "Recréer le Metric Filter sur le Log Group CloudTrail."},
    {"id": "D6", "service": "cloudwatch", "mode": "FAIL", "severity": "Medium", "check": "cloudwatch_log_metric_filter_policy_changes", "resource": "filter-iam-changes", "res_type": "AwsCloudWatchLogGroup", "cis": "4.4", "msg": "Metric Filter IAM modifié avec une expression de filtre invalide.", "fix": "Corriger le pattern du Metric Filter selon le CIS Benchmark 4.4."},
    {"id": "D7", "service": "cloudtrail", "mode": "FAIL", "severity": "High", "check": "cloudwatch_log_metric_filter_nacl_changes", "resource": "filter-nacl-changes", "res_type": "AwsCloudWatchLogGroup", "cis": "4.11", "msg": "CloudTrail ne journalise plus les modifications des Network ACLs (NACL).", "fix": "Rétablir le suivi des appels Create/Delete/ReplaceNetworkAclEntry."},
    {"id": "D8", "service": "cloudtrail", "mode": "FAIL", "severity": "Medium", "check": "cloudtrail_log_file_validation_enabled", "resource": "trail-eu-west-3", "res_type": "AwsCloudTrailTrail", "cis": "3.2", "msg": "Validation d'intégrité des fichiers de logs CloudTrail désactivée.", "fix": "Activer LogFileValidationEnabled sur le trail."},
    {"id": "D9", "service": "guardduty", "mode": "FAIL", "severity": "High", "check": "guardduty_is_enabled", "resource": "guardduty-eu-west-3", "res_type": "AwsGuardDutyDetector", "cis": "3.11", "msg": "Détecteur Amazon GuardDuty désactivé dans la région eu-west-3.", "fix": "Réactiver GuardDuty dans la région eu-west-3."},

    # 2. Identité & Accès (IAM)
    {"id": "D10", "service": "iam", "mode": "FAIL", "severity": "Critical", "check": "iam_avoid_root_usage", "resource": "<root_account>", "res_type": "AwsIamUser", "cis": "1.7", "msg": "Le compte Root AWS a été utilisé récemment pour une connexion console.", "fix": "Cesser d'utiliser le compte Root et utiliser des rôles IAM dédiés."},
    {"id": "D11", "service": "iam", "mode": "FAIL", "severity": "Critical", "check": "iam_root_mfa_enabled", "resource": "<root_account>", "res_type": "AwsIamUser", "cis": "1.5", "msg": "Authentification multifacteur (MFA) désactivée sur le compte Root.", "fix": "Activer immédiatement un dispositif MFA matériel ou virtuel sur Root."},
    {"id": "D12", "service": "iam", "mode": "FAIL", "severity": "Critical", "check": "iam_aws_attached_policy_no_administrative_privileges", "resource": "AdministratorAccess", "res_type": "AwsIamPolicy", "cis": "1.16", "msg": "Politique AdministratorAccess (*:*) attachée à un utilisateur standard.", "fix": "Détacher AdministratorAccess et appliquer le principe du moindre privilège."},
    {"id": "D13", "service": "iam", "mode": "FAIL", "severity": "Medium", "check": "iam_rotate_access_key_90_days", "resource": "dev-ci-user", "res_type": "AwsIamUser", "cis": "1.14", "msg": "Clé d'accès IAM active non renouvelée depuis plus de 90 jours.", "fix": "Créer une nouvelle clé, mettre à jour l'application et désactiver l'ancienne."},
    {"id": "D14", "service": "iam", "mode": "FAIL", "severity": "Low", "check": "iam_password_policy_minimum_length_14", "resource": "account-password-policy", "res_type": "AwsIamPasswordPolicy", "cis": "1.8", "msg": "Politique de mot de passe affaiblie (longueur minimale < 14 caractères).", "fix": "Configurer MinimumPasswordLength à 14 caractères minimum."},

    # 3. Stockage (S3)
    {"id": "D15", "service": "s3", "mode": "FAIL", "severity": "Critical", "check": "s3_bucket_public_access", "resource": "app-prod-data-bucket", "res_type": "AwsS3Bucket", "cis": "2.1.5", "msg": "BlockPublicAccess désactivé : le bucket S3 est exposé publiquement.", "fix": "Activer les 4 options de S3 Block Public Access sur le bucket."},
    {"id": "D16", "service": "s3", "mode": "FAIL", "severity": "High", "check": "s3_bucket_default_encryption", "resource": "app-prod-data-bucket", "res_type": "AwsS3Bucket", "cis": "2.1.1", "msg": "Chiffrement par défaut (SSE-S3 / SSE-KMS) désactivé sur le bucket.", "fix": "Activer le chiffrement par défaut SSE-KMS sur le bucket S3."},
    {"id": "D17", "service": "s3", "mode": "FAIL", "severity": "Low", "check": "s3_bucket_object_versioning", "resource": "app-logs-archive", "res_type": "AwsS3Bucket", "cis": "2.1.3", "msg": "Versioning du bucket S3 suspendu.", "fix": "Réactiver le versioning pour protéger contre les suppressions accidentelles."},
    {"id": "D18", "service": "s3", "mode": "NEW", "severity": "Critical", "check": "s3_bucket_public_access", "resource": "backup-clients-public", "res_type": "AwsS3Bucket", "cis": "2.1.5", "msg": "Nouveau bucket S3 public 'backup-clients-public' créé sans restriction.", "fix": "Rendre le bucket privé immédiatement et auditer les objets exposés."},

    # 4. Réseau & Calcul (EC2 / VPC / Lambda)
    {"id": "D19", "service": "ec2", "mode": "NEW", "severity": "Critical", "check": "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22", "resource": "sg-0a1b2c3d4e-ssh-open", "res_type": "AwsEc2SecurityGroup", "cis": "5.2", "msg": "Port SSH (22) ouvert à tout Internet (0.0.0.0/0) dans un Security Group.", "fix": "Restreindre le port 22 à l'IP du bastion ou utiliser AWS SSM Session Manager."},
    {"id": "D20", "service": "ec2", "mode": "FAIL", "severity": "Critical", "check": "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_3389", "resource": "sg-0f9e8d7c6b-rdp", "res_type": "AwsEc2SecurityGroup", "cis": "5.3", "msg": "Port RDP (3389) ouvert publiquement sur 0.0.0.0/0.", "fix": "Fermer le port 3389 sur 0.0.0.0/0 et passer par un VPN privé."},
    {"id": "D21", "service": "vpc", "mode": "FAIL", "severity": "Medium", "check": "vpc_flow_logs_enabled", "resource": "vpc-0123456789abcdef0", "res_type": "AwsEc2Vpc", "cis": "3.9", "msg": "VPC Flow Logs désactivés sur le VPC principal.", "fix": "Activer les VPC Flow Logs vers CloudWatch Logs ou S3."},
    {"id": "D22", "service": "awslambda", "mode": "FAIL", "severity": "High", "check": "awslambda_function_not_publicly_accessible", "resource": "fn-export-invoices", "res_type": "AwsLambdaFunction", "cis": "1.16", "msg": "Fonction Lambda exposée publiquement (Resource Policy avec Principal: '*').", "fix": "Restreindre la Resource-Based Policy de la fonction Lambda."},

    # 5. Bases de données, Chiffrement & Messagerie
    {"id": "D23", "service": "rds", "mode": "NEW", "severity": "Critical", "check": "rds_instance_no_public_access", "resource": "db-clients-prod", "res_type": "AwsRdsDbInstance", "cis": "2.3.2", "msg": "Instance RDS 'db-clients-prod' rendue publiquement accessible.", "fix": "Définir PubliclyAccessible=False et placer la base dans un sous-réseau privé."},
    {"id": "D24", "service": "kms", "mode": "FAIL", "severity": "Medium", "check": "kms_cmk_rotation_enabled", "resource": "key-prod-encryption", "res_type": "AwsKmsKey", "cis": "3.8", "msg": "Rotation automatique annuelle désactivée sur la clé KMS.", "fix": "Activer la rotation automatique sur la clé gérée par le client (CMK)."},
    {"id": "D25", "service": "sqs", "mode": "FAIL", "severity": "Medium", "check": "sqs_queues_server_side_encryption_enabled", "resource": "queue-orders-events", "res_type": "AwsSqsQueue", "cis": "2.4", "msg": "Chiffrement au repos (SSE) désactivé sur la file SQS.", "fix": "Activer SSE-SQS ou SSE-KMS sur la file d'attente."},
]


def atomic_write_json(path: Path, data: list) -> None:
    """Écrit le JSON dans un fichier temporaire puis remplace l'original sans risque de corruption."""
    tmp_path = path.with_suffix(".json.tmp")
    with tmp_path.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.replace(tmp_path, path)


def build_ocsf_finding(scenario: dict) -> dict:
    """Construit un finding au format OCSF/Prowler compatible avec tes agents."""
    now = datetime.now(timezone.utc)
    suffix = uuid.uuid4().hex[:6] if scenario["mode"] == "NEW" else "sim"
    res_name = f"{scenario['resource']}-{suffix}" if scenario["mode"] == "NEW" else scenario["resource"]
    uid = f"prowler-aws-{scenario['check']}-{ACCOUNT_ID}-{REGION}-{res_name}"

    return {
        "message": f"[{scenario['id']}] {scenario['msg']}",
        "metadata": {
            "event_code": scenario["check"],
            "product": {"name": "Prowler", "uid": "prowler", "vendor_name": "Prowler", "version": "5.54.0"},
            "version": "1.5.0",
        },
        "severity_id": SEVERITY_MAP[scenario["severity"]],
        "severity": scenario["severity"],
        "status": "New",
        "status_code": "FAIL",
        "status_detail": f"[{scenario['id']}] {scenario['msg']}",
        "status_id": 1,
        "unmapped": {
            "categories": [scenario["service"]],
            "compliance": {"CIS-3.0": [scenario["cis"]]},
            "provider": "aws",
            "provider_uid": ACCOUNT_ID,
            "simulated_scenario": scenario["id"],
        },
        "finding_info": {
            "analytic": {"category": scenario["service"], "name": scenario["msg"], "uid": scenario["check"]},
            "created_time": int(now.timestamp()),
            "created_time_dt": now.isoformat(),
            "title": scenario["msg"],
            "uid": uid,
        },
        "resources": [
            {
                "cloud_partition": "aws",
                "region": REGION,
                "group": {"name": scenario["service"]},
                "name": res_name,
                "type": scenario["res_type"],
                "uid": f"arn:aws:{scenario['service']}:{REGION}:{ACCOUNT_ID}:{res_name}",
            }
        ],
        "cloud": {"account": {"uid": ACCOUNT_ID}, "provider": "aws", "region": REGION},
        "remediation": {"desc": scenario["fix"], "references": []},
        "risk_details": f"Dérive détectée ({scenario['id']}) - Sévérité {scenario['severity']}.",
        "time": int(now.timestamp()),
        "time_dt": now.isoformat(),
    }


def apply_random_event(findings: list) -> str:
    """Applique aléatoirement un scénario D1-D25, une correction R1 ou une suppression S1."""
    now = datetime.now(timezone.utc)
    roll = random.random()

    # 15% de chance : Correction (R1 : FAIL -> PASS)
    if roll < 0.15:
        fails = [f for f in findings if f.get("status_code") == "FAIL"]
        if fails:
            target = random.choice(fails)
            target["status_code"] = "PASS"
            target["time"] = int(now.timestamp())
            target["time_dt"] = now.isoformat()
            target["message"] = f"[R1 CORRIGÉ] {target.get('message', '')}"
            res = target.get("resources", [{}])[0].get("name", "N/A")
            return f"🟢 R1 (CORRECTION FAIL→PASS) | {target.get('metadata', {}).get('event_code')} | {res}"

    # 10% de chance : Suppression d'une ressource (S1)
    if roll < 0.25 and len(findings) > 5:
        idx = random.randrange(len(findings))
        removed = findings.pop(idx)
        res = removed.get("resources", [{}])[0].get("name", "N/A")
        return f"⚪ S1 (SUPPRESSION RESSOURCE) | {removed.get('metadata', {}).get('event_code')} | {res}"

    # 75% de chance : Un des 25 scénarios D1..D25
    scenario = random.choice(SCENARIOS)

    # Si c'est un scénario PASS -> FAIL, on cherche d'abord un contrôle existant correspondant
    if scenario["mode"] == "FAIL":
        for f in findings:
            if (
                f.get("status_code") == "PASS"
                and f.get("metadata", {}).get("event_code") == scenario["check"]
            ):
                f["status_code"] = "FAIL"
                f["severity"] = scenario["severity"]
                f["severity_id"] = SEVERITY_MAP[scenario["severity"]]
                f["message"] = f"[{scenario['id']}] {scenario['msg']}"
                f["status_detail"] = f["message"]
                f["time"] = int(now.timestamp())
                f["time_dt"] = now.isoformat()
                res = f.get("resources", [{}])[0].get("name", scenario["resource"])
                return f"🔴 {scenario['id']} (PASS→FAIL) | {scenario['severity']} | {scenario['service']} | {res}"

    # Sinon (mode NEW ou contrôle absent du scan initial), on injecte le finding OCSF complet
    new_finding = build_ocsf_finding(scenario)
    findings.append(new_finding)
    tag = "NOUVELLE FAILLE" if scenario["mode"] == "NEW" else "INJECTION FAIL"
    return f"🔴 {scenario['id']} ({tag}) | {scenario['severity']} | {scenario['service']} | {scenario['resource']}"


def main() -> None:
    if not TARGET_FILE.exists():
        print(f"Erreur : fichier introuvable -> {TARGET_FILE.resolve()}")
        return

    print(f"Simulateur démarré sur {TARGET_FILE} (25 scénarios + R1 + S1, intervalle {INTERVAL_SECONDS}s).")
    print("Appuie sur Ctrl+C pour arrêter.\n")

    try:
        while True:
            with TARGET_FILE.open("r", encoding="utf-8") as f:
                findings = json.load(f)

            summary = apply_random_event(findings)
            atomic_write_json(TARGET_FILE, findings)

            ts = datetime.now().strftime("%H:%M:%S")
            print(f"[{ts}] {summary}")
            time.sleep(INTERVAL_SECONDS)
    except KeyboardInterrupt:
        print("\nSimulation arrêtée proprement.")


if __name__ == "__main__":
    main()