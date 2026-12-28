# Integration Wazuh (membre 4)

**Demonstration en une commande** (Wazuh deja installe) : `bash wazuh-integration/run_all.sh`
Rapport : `report/rapport.tex` (compiler avec pdfLaTeX, dossiers `results/` et `captures/` a cote).

Perimetre : laboratoire local MinIO + Wazuh. La version AWS n'est pas couverte.
Toutes les commandes partent de la racine du depot, sous Linux ou WSL2 (8 Go de RAM).

## 1. Installer Wazuh (scripts de M1)
    bash infrastructure/scripts/setup.sh --check
    bash infrastructure/scripts/setup.sh

## 2. Python
    python3 -m venv .venv && source .venv/bin/activate
    pip install -r wazuh-integration/requirements.txt
    python -m unittest discover -s wazuh-integration/tests -v

## 3. Collecte et regles
    python wazuh-integration/integration/configure_wazuh.py

## 4. Rejouer les evenements de M2 et les fenetres
    curl -o /tmp/pilot01.jsonl https://raw.githubusercontent.com/ARWA044/CloudGuard-ML/data-pipeline/datasets/real/pilot01/handoff/events.jsonl
    python wazuh-integration/integration/build_windows.py --events /tmp/pilot01.jsonl --replay

Dashboard Wazuh (https://localhost:8443) : creer les index patterns `wazuh-archives-*`
et `wazuh-alerts-*`. Filtre des alertes : `rule.groups: cloudguard`.
Traceabilite : alerte -> `data.window_id` -> dans wazuh-archives-*, la fenetre ->
`data.event_ids` -> chaque evenement par `data.event_id`.

## 5. Tester une regle sans creer d'alerte
    docker exec -it cloudguard-wazuh-wazuh.manager-1 /var/ossec/bin/wazuh-logtest
Coller une ligne JSON. Ceci est un test de regle, PAS une alerte reelle.

    {"event_type":"cloudguard_window","window_id":"test","account":"test","failed_requests":6,"get_count":6,"bytes_downloaded":0}   -> 100101
    {"event_type":"cloudguard_window","window_id":"test","account":"test","failed_requests":0,"get_count":3,"bytes_downloaded":100} -> aucune alerte
    {"event_type":"cloudguard_prediction","window_id":"test","prediction":"suspicious"}  -> 100111
    {"event_type":"cloudguard_prediction","window_id":"test","prediction":"normal"}      -> aucune alerte

## 6. ML (modele de M3, donnees AWS)
Le modele attend les 7 variables AWS : il ne doit PAS etre applique aux fenetres MinIO.
Recuperer le dossier de M3 (sans commit) :

    git fetch https://github.com/hibakarroumi/CloudGuard-ML.git feature/ml-models
    git restore --source=FETCH_HEAD --worktree -- machine-learning

Recuperer aussi les donnees AWS de M2 (sans commit) :

    git fetch https://github.com/ARWA044/CloudGuard-ML.git feature/aws-data-scaling
    git restore --source=FETCH_HEAD --worktree -- dataset

Developpement (tracable, identifiants et dates fictifs) puis test (55 fenetres, sans evenements) :

    python wazuh-integration/integration/build_windows.py --source cloudtrail --replay
    python wazuh-integration/integration/build_windows.py --source test
    python wazuh-integration/integration/send_predictions.py

Dans Wazuh : `data.window_id` -> `data.event_ids` -> `data.eventID` (dans wazuh-archives-*).

Reference AWS : regle 100104 (distinct_objects >= 5), seuil choisi sur train.csv.
train : 35 detectees, 37 fausses alertes, 22 manquees. validation : 5, 8, 7.
Modele M3 (validation) : 7 detectees, 3 fausses alertes, 5 manquees.
Ce ne sont pas des resultats de test.

## 7. Export pour M5
Le certificat porte le nom `wazuh.indexer` : ajouter `127.0.0.1 wazuh.indexer` a /etc/hosts.

    export WAZUH_INDEXER_USER=cloudguard-reader
    read -rs WAZUH_INDEXER_PASSWORD && export WAZUH_INDEXER_PASSWORD   # voir le .env local de Wazuh
    export WAZUH_CA_CERT=infrastructure/wazuh-docker/single-node/config/wazuh_indexer_ssl_certs/root-ca.pem
    python wazuh-integration/integration/export_alerts.py --url https://wazuh.indexer:9200

## 8. Tableau de bord (a construire dans l'interface puis exporter)
Visualize, index `wazuh-archives-*`, puis Dashboard "CloudGuard" :
1. histogramme des evenements dans le temps (`data.timestamp` ou `timestamp`) ;
2. repartition par `data.operation` ;  3. par `data.user` ;  4. par `data.bucket` ;
5. echecs (`data.status: failure`) par compte ;
6. index `wazuh-alerts-*` : alertes par `rule.id`.
Export : Dashboards Management > Saved objects > Export -> wazuh-integration/wazuh/dashboard.ndjson
Les evenements rejoues portent l'heure d'ingestion dans `timestamp` et l'heure d'origine dans `data.timestamp`.

## Checklist de validation
- [ ] Les evenements normaux et suspects sont visibles dans wazuh-archives-*
- [ ] Au moins une alerte reelle de reference (100101-100103)
- [ ] ML : un cas qui declenche 100111 et un qui ne declenche pas, avec le modele de M3
- [ ] Une alerte reliee a sa fenetre et a ses evenements
- [ ] CSV exporte et deduplique, transmis a M5
- [ ] Dashboard exporte et captures faites
