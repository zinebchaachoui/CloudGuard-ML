"""Lit les alertes et archives REELLES du Manager Wazuh et produit les resultats du rapport.

Sorties (report/results/) : resultats.tex, alerts_by_window.csv, trace.txt
Bibliotheque standard uniquement.
"""
import argparse
import csv
import json
import subprocess
from collections import Counter

from common import ROOT
from export_alerts import BASELINE, ML, deduplicate

OUT = ROOT / "wazuh-integration" / "report" / "results"
DATA = ROOT / "dataset" / "aws-pilot-v1"


def wazuh_lines(container, path):
    r = subprocess.run(["docker", "exec", container, "sh", "-c",
                        f"grep -E 'cloudguard|cloudtrail-events' {path} || true"],
                       capture_output=True, text=True, check=True)
    records = []
    for line in r.stdout.splitlines():
        try:
            records.append(json.loads(line))
        except ValueError:
            pass
    return records


def scores(flagged, labels):
    tp = sum(labels[w] == 1 for w in flagged if w in labels)
    fp = sum(labels[w] == 0 for w in flagged if w in labels)
    fn = sum(v == 1 for w, v in labels.items() if w not in flagged)
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    return tp, fn, fp, f"{precision:.2f}", f"{recall:.2f}"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--container", default="cloudguard-wazuh-wazuh.manager-1")
    c = p.parse_args().container
    alerts = wazuh_lines(c, "/var/ossec/logs/alerts/alerts.json")
    archives = wazuh_lines(c, "/var/ossec/logs/archives/archives.json")
    rows = deduplicate(alerts)
    events = {a["data"]["eventID"]: a["data"] for a in archives if a.get("data", {}).get("eventID")}
    windows = {a["data"]["window_id"]: a["data"] for a in archives
               if a.get("data", {}).get("event_type") == "cloudguard_window"}
    preds = {a["data"]["window_id"]: a["data"] for a in archives
             if a.get("data", {}).get("event_type") == "cloudguard_prediction"}
    OUT.mkdir(parents=True, exist_ok=True)

    with open(OUT / "alerts_by_window.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, ["window_id", "baseline", "ml", "enriched", "rule_ids", "risk_score", "model_version"])
        w.writeheader()
        w.writerows(rows)

    dev = list(csv.DictReader(open(DATA / "integration" / "development_windows.csv", encoding="utf-8-sig")))
    flag = {k: {r["window_id"] for r in rows if r[k]} for k in ("baseline", "ml", "enriched")}
    names = {"baseline": "Regles seules", "ml": "ML seul", "enriched": "Regles OU ML"}
    complete = len(events) == 2010 and len(windows) == 340 and len(preds) == 340
    per_rule = Counter(a["rule"]["id"] for a in alerts if a["rule"]["id"] in BASELINE | {ML})

    tex = [r"\subsection{Resultats mesures dans Wazuh}",
           r"Collecte dans les archives du Manager : %d/2010 evenements, %d/340 fenetres, %d/340 predictions."
           % (len(events), len(windows), len(preds))]
    if not complete:
        tex.append(r"\textbf{Collecte incomplete : les chiffres suivants ne sont pas exploitables.}")
    tex.append("Alertes par regle : " + (", ".join(f"{k} : {v}" for k, v in sorted(per_rule.items())) or "aucune") + ".")
    for split, title in (("train", "Entrainement (235 fenetres)"), ("validation", "Validation (50 fenetres)")):
        labels = {r["window_id"]: int(r["label"]) for r in dev if r["split"] == split}
        tex += [r"\begin{center}\textbf{%s}\\[2pt]\begin{tabular}{lrrrrr}\hline" % title,
                r"Configuration & Detectes & Manques & Fausses alertes & Precision & Rappel\\\hline"]
        for k in ("baseline", "ml", "enriched"):
            tex.append(names[k] + " & %d & %d & %d & %s & %s" % scores(flag[k], labels) + r"\\")
        tex.append(r"\hline\end{tabular}\end{center}")
    test = {k: sum(w.startswith("test-") for w in v) for k, v in flag.items()}
    tex.append("Jeu de test (55 fenetres, labels prives) : %d fenetres alertees par les regles, %d par le ML, "
               "%d par la configuration enrichie." % (test["baseline"], test["ml"], test["enriched"]))
    (OUT / "resultats.tex").write_text("\n\n".join(tex) + "\n", encoding="utf-8")

    lines = []
    positive = next((r for r in rows if r["ml"] and r["window_id"] in windows
                     and windows[r["window_id"]].get("event_ids")), None)
    if positive:
        wid = positive["window_id"]
        ids = windows[wid]["event_ids"].split()
        lines += ["CAS POSITIF (regle 100111)", f"window_id : {wid}",
                  f"prediction : {json.dumps(preds.get(wid), ensure_ascii=False)}",
                  f"evenements : {len(ids)}, retrouves dans les archives : {sum(i in events for i in ids)}"]
        lines += [f"  {i}  {events[i].get('eventName')}" for i in ids if i in events]
    negative = next((w for w, d in sorted(preds.items()) if d["prediction"] == "normal" and w not in flag["ml"]), None)
    if negative:
        lines += ["", "CAS NEGATIF (aucune alerte ML)", f"window_id : {negative}",
                  f"prediction : {json.dumps(preds[negative], ensure_ascii=False)}"]
    (OUT / "trace.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(tex[1:3]))
    print("Collecte complete" if complete else "ATTENTION : collecte incomplete")
    print(f"Resultats ecrits dans {OUT}")


if __name__ == "__main__":
    main()
