"""Cree le tableau de bord CloudGuard dans Wazuh Dashboard et l'exporte (bibliotheque standard).

Laboratoire local uniquement : le certificat auto-signe de localhost n'est pas verifie.
"""
import base64
import json
import ssl
import urllib.parse
import urllib.request

from common import ROOT

URL = "https://localhost:8443"
ENV = ROOT / "infrastructure/wazuh-docker/single-node/.env"
OUT = ROOT / "wazuh-integration/wazuh/dashboard.ndjson"


def password():
    for line in ENV.read_text().splitlines():
        if line.startswith("WAZUH_ADMIN_PASSWORD="):
            return line.split("=", 1)[1].strip().strip("'\"")
    raise SystemExit("mot de passe admin introuvable dans .env")


AUTH = "Basic " + base64.b64encode(f"admin:{password()}".encode()).decode()
CTX = ssl._create_unverified_context()


def call(method, path, body=None):
    req = urllib.request.Request(URL + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": AUTH, "osd-xsrf": "true",
                                          "Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
        return r.read().decode()


def save(kind, ident, attributes, references=()):
    call("POST", f"/api/saved_objects/{kind}/{ident}?overwrite=true",
         {"attributes": attributes, "references": list(references)})


def index_pattern(ident, pattern):
    query = urllib.parse.urlencode({"pattern": pattern, "meta_fields": ["_source", "_id"]}, doseq=True)
    fields = json.loads(call("GET", f"/api/index_patterns/_fields_for_wildcard?{query}"))["fields"]
    save("index-pattern", ident, {"title": pattern, "timeFieldName": "timestamp", "fields": json.dumps(fields)})


def table(ident, title, index, field, query="", by_key=False):
    bucket = {"field": field, "size": 50, "order": "asc" if by_key else "desc", "orderBy": "_key" if by_key else "1"}
    state = {"title": title, "type": "table", "params": {"perPage": 30, "showTotal": False},
             "aggs": [{"id": "1", "type": "count", "schema": "metric", "params": {}},
                      {"id": "2", "type": "terms", "schema": "bucket", "params": bucket}]}
    search = {"query": {"query": query, "language": "kuery"}, "filter": [],
              "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"}
    save("visualization", ident,
         {"title": title, "visState": json.dumps(state), "uiStateJSON": "{}",
          "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(search)}},
         [{"name": search["indexRefName"], "type": "index-pattern", "id": index}])


def main():
    index_pattern("cg-archives", "wazuh-archives-*")
    index_pattern("cg-alerts", "wazuh-alerts-*")
    cloudtrail = "data.eventSource: \"s3.amazonaws.com\""
    views = [
        ("cg-time", "Evenements par tranche de 10 min (heure d'origine fictive)", "cg-archives",
         "data.replay_time", cloudtrail, True),
        ("cg-op", "Operations", "cg-archives", "data.eventName", cloudtrail, False),
        ("cg-role", "Comptes", "cg-archives", "data.userIdentity.sessionContext.sessionIssuer.userName",
         cloudtrail, False),
        ("cg-bucket", "Buckets", "cg-archives", "data.requestParameters.bucketName", cloudtrail, False),
        ("cg-rules", "Alertes par regle", "cg-alerts", "rule.id", "rule.groups: cloudguard", False),
        ("cg-risk", "Signal de risque : alertes par compte", "cg-alerts", "data.account",
         "rule.groups: cloudguard_baseline", False),
    ]
    panels, refs = [], []
    for i, (ident, title, index, field, query, by_key) in enumerate(views):
        table(ident, title, index, field, query, by_key)
        panels.append({"gridData": {"x": 24 * (i % 2), "y": 15 * (i // 2), "w": 24, "h": 15, "i": str(i)},
                       "panelIndex": str(i), "embeddableConfig": {}, "panelRefName": f"panel_{i}",
                       "version": "2.19.0"})
        refs.append({"name": f"panel_{i}", "type": "visualization", "id": ident})
    save("dashboard", "cloudguard", {"title": "CloudGuard", "panelsJSON": json.dumps(panels),
                                     "optionsJSON": "{}", "timeRestore": True,
                                     "timeFrom": "now-7d", "timeTo": "now",
                                     "kibanaSavedObjectMeta": {"searchSourceJSON": "{}"}}, refs)
    OUT.write_text(call("POST", "/api/saved_objects/_export",
                        {"objects": [{"type": "dashboard", "id": "cloudguard"}],
                         "includeReferencesDeep": True}), encoding="utf-8")
    print(f"Tableau de bord cree : {URL}/app/dashboards#/view/cloudguard")


if __name__ == "__main__":
    main()
