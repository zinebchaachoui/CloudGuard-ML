"""Applique le modele de M3 aux fenetres et ecrit les predictions lues par Wazuh.

Utilise les fichiers de M3 : machine-learning/models/model.joblib et model_config.json.
Le modele est entraine sur les fenetres AWS (build_windows.py --source aws).
Ne charger qu'un fichier .joblib provenant de l'equipe (joblib peut executer du code).
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from common import ROOT, SHARED, append_jsonl, read_jsonl

REQUIRED = ("model_family", "model_version", "threshold", "input_features")


def predict(windows, model, meta, now=None):
    missing = [k for k in REQUIRED if k not in meta]
    if missing:
        raise ValueError(f"metadonnees manquantes : {missing}")
    if not windows:
        return []
    import pandas as pd
    absent = [f for f in meta["input_features"] if f not in windows[0]]
    if absent:
        raise ValueError(f"variables du modele absentes des fenetres : {absent}")
    X = pd.DataFrame([{f: w[f] for f in meta["input_features"]} for w in windows]).apply(pd.to_numeric)
    scores = model.predict_proba(X)[:, list(model.classes_).index(1)]
    now = now or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return [{
        "event_type": "cloudguard_prediction",
        "timestamp": now,
        "window_id": w["window_id"],
        "model_name": meta["model_family"],
        "model_version": str(meta["model_version"]),
        "risk_score": round(float(s), 4),
        "threshold": float(meta["threshold"]),
        "prediction": "suspicious" if s >= meta["threshold"] else "normal",
    } for w, s in zip(windows, scores)]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--model", default=ROOT / "machine-learning/models/model.joblib")
    p.add_argument("--meta", default=ROOT / "machine-learning/models/model_config.json")
    p.add_argument("--windows", default=SHARED / "windows.jsonl")
    p.add_argument("--out", default=SHARED / "ml-predictions.jsonl")
    a = p.parse_args()
    import joblib
    meta = json.loads(Path(a.meta).read_text(encoding="utf-8-sig"))
    done = {(r["window_id"], r["model_version"]) for r in read_jsonl(a.out)}
    todo = [w for w in read_jsonl(a.windows)
            if (w["window_id"], str(meta.get("model_version"))) not in done]
    records = predict(todo, joblib.load(a.model), meta)
    append_jsonl(a.out, records)
    n = sum(r["prediction"] == "suspicious" for r in records)
    print(f"{len(records)} predictions ecrites, dont {n} suspectes")


if __name__ == "__main__":
    main()
