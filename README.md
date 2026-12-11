# Agent for Cloud

Projet de PFE pour l'audit défensif de configurations cloud AWS. Le dépôt
fournit actuellement un pipeline déterministe qui compare et analyse des scans
JSON locaux. Il s'agit d'un prototype local, pas d'un service de surveillance
cloud en production.

## Architecture

- **Cartographe-Actifs** (`agents/cartographe.py`) : inventorie et regroupe les
  ressources déjà présentes dans les constats, avec leurs attributs autorisés
  et relations observées.
- **AnalysteConfiguration** (`agents/analyste.py`) : résume les ajouts,
  suppressions et modifications, et retient les dérives de sécurité.
- **Évaluateur-Criticité** (`agents/evaluateur.py`, `core/enrichers.py`) :
  applique un scoring déterministe, avec des explications et des niveaux de
  gravité.
- **Rédacteur-Plan** (`agents/redacteur.py`) : produit un rapport texte, des
  alertes structurées et un plan de vérification défensif contextualisé.

Les modules du cœur sont :

- `core/loader.py` : chargement et normalisation de constats JSON ;
- `core/collector.py` : import d'exports locaux et adaptateur Cloud injectable
  limité aux opérations de lecture autorisées ;
- `core/diff_engine.py` : comparaison déterministe de deux scans ;
- `core/enrichers.py` : enrichissement CIS/NVD local et calcul du risque ;
- `core/storage.py` : historique SQLite local, facultatif.

`main.py` orchestre le pipeline. `frontend/app.py` fournit le tableau de bord
Streamlit.

## Mode local et limites actuelles

Par défaut, le pipeline lit `data/local/baseline.json` et
`data/local/drift_simule.json`. Il n'exécute pas de collecte AWS, n'effectue pas
d'appel réseau pour l'analyse et n'active pas de LLM.

La collecte est séparée et opt-in. `collect_local_export(path)` charge un export
JSON et retourne les constats normalisés. `collect_cloud_readonly(client,
operations)` requiert un client ou une session injecté(e) par l'appelant, puis
accepte uniquement des noms d'opérations `list_*`, `describe_*`, `get_*`,
`head_*` et `lookup_*`; les opérations de mutation et les principales méthodes
AWS connues pour lire des secrets sont refusées. Les réponses Cloud ne sont pas
conservées en brut : seuls des attributs et relations explicitement projetés
sont retournés. Cela ne remplace
pas une politique IAM en lecture seule ; utiliser un principal sandbox aux
permissions minimales. La pagination n'est pas automatique. Le collecteur
n'est pas appelé par `run_pipeline` ou le dashboard.

## Collecte Boto3 facultative

`data/local/boto3_collector.py` est un script séparé qui interroge AWS en
lecture seule dans `eu-west-3` et écrit `data/local/aws_inventory_boto3.json`.
Contrairement au pipeline JSON local, son exécution effectue des appels AWS :
ne le lancez que pour un compte que vous êtes autorisé à auditer. Les valeurs
des variables d'environnement Lambda ne sont pas copiées dans l'inventaire.
L'identité du compte, les ARN, politiques et métadonnées de ressources peuvent
néanmoins être sensibles ; le fichier de sortie est ignoré par Git.

Le principal doit disposer uniquement des actions de lecture nécessaires :
STS `GetCallerIdentity`; IAM `ListUsers`, `ListMFADevices`, `ListAccessKeys`,
`ListAttachedUserPolicies`, `ListRoles`, `ListAttachedRolePolicies` et
`ListPolicies`; CloudTrail `DescribeTrails` / `GetTrailStatus`; CloudWatch
`DescribeAlarms`; CloudWatch Logs `DescribeLogGroups` /
`DescribeMetricFilters`; KMS `ListKeys`, `DescribeKey` et
`GetKeyRotationStatus`; S3 `ListAllMyBuckets`, `GetBucketLocation`,
`GetBucketPublicAccessBlock`, `GetEncryptionConfiguration` et
`GetBucketVersioning`; EC2 `DescribeVpcs` / `DescribeSecurityGroups`; GuardDuty
`ListDetectors` / `GetDetector`; Lambda `ListFunctions` /
`GetFunctionConfiguration`; SNS `ListTopics` / `GetTopicAttributes`; SQS
`ListQueues` / `GetQueueAttributes`; API Gateway `GET` sur les API REST et
HTTP. Un refus de permission reste visible dans `errors` et ne doit pas être
interprété comme une configuration absente. La collecte réelle n'a pas été
validée ici avec des identifiants AWS ; les tests utilisent des clients
simulés.

Le pipeline expose les alertes CRITICAL/HIGH et les dérives de sécurité
prioritaires dans `results["alerts"]` et `results["alert_summary"]`. Le rapport
local et le tableau de bord les présentent avec des vérifications adaptées aux
constats S3 publics, aux règles réseau, à IAM/MFA et aux CVE. Les exemples AWS
CLI sont limités à des commandes de lecture (`get`, `list`, `describe`) ; aucune
correction n'est exécutée automatiquement. Un échec du client LLM conserve le
rapport local et indique la raison du repli sans exposer le détail de l'exception.

Les référentiels locaux sont chargés depuis `data/references/` :

- `cis_benchmark.json` contient un sous-ensemble de correspondances exactes
  CIS-7.0 explicitement présentes dans les fixtures Prowler. Il enrichit les
  identifiants de règle et expose la gravité source. Ce n'est pas une copie
  complète du benchmark CIS ; les contrôles non présents dans le catalogue
  restent sans correspondance spécifique.
- `nvd_index.json` contient un instantané NVD local partiel et une entrée
  synthétique `CVE-2099-00001` clairement marquée, sans CVSS ni gravité. Les CVE
  inconnues ou les entrées sans score restent signalées comme telles et ne
  reçoivent pas de score NVD inventé.

Ces fichiers sont versionnés et ne se synchronisent pas automatiquement.
Aucun appel réseau n'est fait pour les charger. Les chemins peuvent être
remplacés avec `--cis-reference` et `--nvd-index`; en appel Python, `run_pipeline`
accepte aussi `cis_lookup` et `nvd_lookup`. Un mapping vide désactive le
référentiel correspondant. L'option `--use-llm` ne configure pas de client : en
l'état, le rédacteur retombe sur le rapport local.

La persistance SQLite est facultative : sans `--db-path`, aucun historique
n'est écrit. Lorsqu'elle est activée, chaque exécution stocke le scan courant
et le compare au dernier scan enregistré dans cette base, indépendamment du diff
direct entre les deux fichiers. La base conserve les constats bruts et doit
être traitée comme une donnée sensible. Les fichiers SQLite locaux sont ignorés
par Git. Aucune politique de rétention n'est encore configurée ; la base grandit
avec chaque exécution.

La collecte réelle dans un sandbox AWS et un planificateur système permanent
(service, tâche planifiée ou ordonnanceur) restent à mettre en place. Le runner
répété de la CLI est volontairement borné et opt-in ; il ne crée ni processus
de fond ni tâche persistante. Les jeux JSON sont des fixtures de test ; ne les
considérez pas comme une preuve d'état courant d'un compte AWS. Traitez tout
scan réel comme une donnée sensible et assainissez-le avant de le partager.

## Installation

Python 3.10 ou plus récent est recommandé ; la validation actuelle a été faite
avec Python 3.13.2. Sous PowerShell, depuis la racine du dépôt :

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Le pipeline local et les tests utilisent la bibliothèque standard Python. Le
collecteur AWS requiert Boto3 et l'interface web requiert Streamlit.

## Utilisation

Lancer l'analyse locale avec les chemins par défaut :

```powershell
python main.py
```

Choisir les scans et, facultativement, un dossier d'exports locaux :

```powershell
python main.py --baseline data\local\baseline.json --current data\local\drift_simule.json --output-dir output\local-audit
```

Choisir des fichiers de références locaux :

```powershell
python main.py --cis-reference data\references\cis_benchmark.json --nvd-index data\references\nvd_index.json
```

Activer l'historique SQLite et comparer chaque scan au précédent enregistré :

```powershell
python main.py --current data\local\drift_simule.json --db-path data\local\audit-history.sqlite3
```

Le premier passage crée une entrée sans comparaison historique. Les exécutions
suivantes ajoutent une comparaison au dernier scan de cette base. Le diff
direct entre `--baseline` et `--current` reste disponible et inchangé.

Activer une répétition bornée (3 passages, espacés de 30 secondes) :

```powershell
python main.py --iterations 3 --interval-seconds 30 --db-path data\local\audit-history.sqlite3 --output-dir output\repeated-audit
```

Sans ces options, `python main.py` reste une exécution unique. Le nombre de
cycles doit être fini (maximum 10 000) ; l'intervalle est facultatif, borné à
24 heures et vaut zéro par défaut. `Ctrl+C` arrête proprement la répétition.
Une erreur est journalisée et capturée dans le résultat du cycle ; les cycles
suivants continuent, puis le processus retourne un code non nul. Avec
`--output-dir`, chaque cycle écrit dans un sous-dossier `iteration_XXXX`.
La répétition relit les mêmes chemins de scans à chaque passage : elle n'active
pas de collecte Cloud et n'observe de nouvelles données que si les fichiers
locaux changent.

Lancer le tableau de bord :

```powershell
streamlit run frontend\app.py
```

Exécuter explicitement le collecteur AWS (appels en lecture seule) :

```powershell
python data\local\boto3_collector.py
```

Exécuter tous les tests, y compris le garde-fou qui bloque les points d'entrée
réseau pendant le pipeline local :

```powershell
python -m unittest discover -v
```

Tester les adaptateurs Boto3 sans requête AWS :

```powershell
python -m unittest tests.test_boto3_collector -v
```
