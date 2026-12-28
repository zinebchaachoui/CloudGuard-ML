#!/usr/bin/env bash
# Demonstration complete du membre 4. A lancer depuis la racine du depot.
set -euo pipefail
M=cloudguard-wazuh-wazuh.manager-1
L=infrastructure/shared/logs
I=wazuh-integration/integration

echo "[1/7] Donnees de M2 et modele de M3"
if [ ! -f dataset/aws-pilot-v1/integration/cloudtrail_dev.jsonl ]; then
  git fetch https://github.com/ARWA044/CloudGuard-ML.git feature/aws-data-scaling
  git restore --source=FETCH_HEAD --worktree -- dataset
fi
if [ ! -f machine-learning/models/model.joblib ]; then
  git fetch https://github.com/hibakarroumi/CloudGuard-ML.git feature/ml-models
  git restore --source=FETCH_HEAD --worktree -- machine-learning
fi

echo "[2/7] Demarrage de Wazuh"
(cd infrastructure/wazuh-docker/single-node && docker compose start)
sleep 60

echo "[3/7] Fichiers surveilles (vides)"
for f in cloudtrail-events windows ml-predictions aws-events minio-audit; do : > "$L/$f.jsonl"; done

echo "[4/7] Collecte et regles"
python3 $I/configure_wazuh.py --container $M
sleep 120

echo "[5/7] Rejeu des evenements et des fenetres"
python3 $I/build_windows.py --source cloudtrail --replay
python3 $I/build_windows.py --source test
sleep 30

echo "[6/7] Predictions (Python 3.12, comme M3)"
docker run --rm -v "$PWD":/w -w /w python:3.12-slim sh -c \
  "pip install -q -r wazuh-integration/requirements.txt && python $I/send_predictions.py"
sleep 90

echo "[7/7] Resultats et tableau de bord"
python3 $I/collect_results.py --container $M
python3 $I/dashboard.py || echo "Tableau de bord non cree : envoyer l'erreur ci-dessus"
