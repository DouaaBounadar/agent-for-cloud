# Agent for Cloud

Projet de PFE pour l'audit défensif de configurations cloud AWS. Le dépôt
fournit actuellement un pipeline déterministe qui compare et analyse des scans
JSON locaux. Il s'agit d'un prototype local, pas d'un service de surveillance
cloud en production.

## Architecture

- **Cartographe-Actifs** (`agents/cartographe.py`) : inventorie et regroupe les
  ressources déjà présentes dans les constats ; il ne découvre pas directement
  les ressources AWS.
- **AnalysteConfiguration** (`agents/analyste.py`) : résume les ajouts,
  suppressions et modifications, et retient les dérives de sécurité.
- **Évaluateur-Criticité** (`agents/evaluateur.py`, `core/enrichers.py`) :
  applique un scoring déterministe, avec des explications et des niveaux de
  gravité.
- **Rédacteur-Plan** (`agents/redacteur.py`) : produit un rapport texte et un
  plan de vérification défensif.

Les modules du cœur sont :

- `core/loader.py` : chargement et normalisation de constats JSON ;
- `core/diff_engine.py` : comparaison déterministe de deux scans ;
- `core/enrichers.py` : enrichissement CIS/NVD local et calcul du risque.

`main.py` orchestre le pipeline. `frontend/app.py` fournit le tableau de bord
Streamlit.

## Mode local et limites actuelles

Par défaut, le pipeline lit `data/local/baseline.json` et
`data/local/drift_simule.json`. Il n'exécute pas de collecte AWS, n'effectue pas
d'appel réseau pour l'analyse et n'active pas de LLM. Les lookups CIS/NVD du
cœur acceptent des données locales, mais aucun index n'est actuellement branché
par `main.py`. L'option `--use-llm` ne configure pas de client : en l'état, le
rédacteur retombe sur le rapport local.

Le projet n'a pas encore de persistance SQLite, de collecte dans un sandbox
AWS en lecture seule ni de planificateur. Les jeux JSON sont des fixtures de
test ; ne les considérez pas comme une preuve d'état courant d'un compte AWS.
Traitez tout scan réel comme une donnée sensible et assainissez-le avant de le
partager.

## Installation

Python 3.10 ou plus récent est recommandé ; la validation actuelle a été faite
avec Python 3.13.2. Sous PowerShell, depuis la racine du dépôt :

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Le pipeline et les tests utilisent la bibliothèque standard Python. Seule
l'interface web requiert Streamlit.

## Utilisation

Lancer l'analyse locale avec les chemins par défaut :

```powershell
python main.py
```

Choisir les scans et, facultativement, un dossier d'exports locaux :

```powershell
python main.py --baseline data\local\baseline.json --current data\local\drift_simule.json --output-dir output\local-audit
```

Lancer le tableau de bord :

```powershell
streamlit run frontend\app.py
```

Exécuter tous les tests, y compris le garde-fou qui bloque les points d'entrée
réseau pendant le pipeline local :

```powershell
python -m unittest discover -v
```
