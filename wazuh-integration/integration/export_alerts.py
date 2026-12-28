"""Exporte les alertes Wazuh des deux configurations, une ligne par window_id (pour M5).

baseline = regles 100101-100104 ; enrichie = baseline OU regle ML 100111.
Variables d'environnement : WAZUH_INDEXER_USER, WAZUH_INDEXER_PASSWORD, WAZUH_CA_CERT
"""
import argparse
import csv
import os

BASELINE = {"100101", "100102", "100103", "100104"}
ML = "100111"


def deduplicate(alerts):
    rows = {}
    for a in alerts:
        rule, data = a["rule"]["id"], a.get("data", {})
        wid = data.get("window_id")
        if not wid or rule not in BASELINE | {ML}:
            continue
        r = rows.setdefault(wid, {"window_id": wid, "baseline": 0, "ml": 0, "enriched": 0,
                                  "rule_ids": set(), "risk_score": "", "model_version": ""})
        r["rule_ids"].add(rule)
        r["enriched"] = 1
        if rule == ML:
            r["ml"] = 1
            r["risk_score"] = data.get("risk_score", "")
            r["model_version"] = data.get("model_version", "")
        else:
            r["baseline"] = 1
    for r in rows.values():
        r["rule_ids"] = " ".join(sorted(r["rule_ids"]))
    return [rows[k] for k in sorted(rows)]


def fetch(url, ca):
    import requests
    body = {"size": 10000, "track_total_hits": True,
            "query": {"terms": {"rule.id": sorted(BASELINE | {ML})}}}
    r = requests.post(f"{url}/wazuh-alerts-*/_search", json=body, verify=ca, timeout=30,
                      auth=(os.environ["WAZUH_INDEXER_USER"], os.environ["WAZUH_INDEXER_PASSWORD"]))
    r.raise_for_status()
    hits = r.json()["hits"]
    if hits["total"]["value"] > len(hits["hits"]):
        raise SystemExit("Plus de 10000 alertes : export incomplet, restreindre la periode")
    return [h["_source"] for h in hits["hits"]]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--url", default="https://localhost:9200")
    p.add_argument("--out", default="alerts_by_window.csv")
    a = p.parse_args()
    rows = deduplicate(fetch(a.url, os.getenv("WAZUH_CA_CERT", True)))
    fields = ["window_id", "baseline", "ml", "enriched", "rule_ids", "risk_score", "model_version"]
    with open(a.out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fields)
        w.writeheader()
        w.writerows(rows)
    print(f"{len(rows)} fenetres en alerte -> {a.out}")


if __name__ == "__main__":
    main()
