"""Evenements MinIO normalises -> syntheses par compte et fenetre de 5 minutes.

Memes colonnes et meme window_id que data-pipeline/scripts/export_ml_handoff.py (M2),
mais sans aucun label. A executer APRES la fin de la collecte : une fenetre deja
ecrite n'est pas recalculee.
"""
import argparse
import csv
import hashlib
from collections import Counter, defaultdict
from datetime import datetime, timezone

from common import ROOT, SHARED, append_jsonl, read_jsonl


def window_start(timestamp):
    dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    if not dt.tzinfo:
        raise ValueError("timestamp sans fuseau horaire")
    epoch = int(dt.timestamp())
    return datetime.fromtimestamp(epoch - epoch % 300, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_window_id(start, user):
    return start.replace("-", "").replace(":", "") + "__" + user


def aggregate(events):
    groups = defaultdict(dict)
    for e in events:
        groups[(window_start(e["timestamp"]), e["user"])][e["event_id"]] = e  # dedoublonnage
    windows = []
    for (start, user), by_id in sorted(groups.items()):
        es = list(by_id.values())
        windows.append({
            "event_type": "cloudguard_window",
            "timestamp": start,
            "window_id": make_window_id(start, user),
            "account": user,
            "request_count": len(es),
            "successful_requests": sum(e["status"] == "success" for e in es),
            "failed_requests": sum(e["status"] == "failure" for e in es),
            "get_count": sum(e["operation"] == "GetObject" for e in es),
            "head_count": sum(e["operation"] == "HeadObject" for e in es),
            "put_count": sum(e["operation"] == "PutObject" for e in es),
            "delete_count": sum(e["operation"] == "DeleteObject" for e in es),
            "bytes_downloaded": sum(e["bytes_transferred"] for e in es if e["operation"] == "GetObject"),
            "unique_objects": len({(e["bucket"], e["object"]) for e in es}),
            "event_ids": " ".join(sorted(by_id)),
        })
    return windows


def aggregate_aws(events):
    """Evenements AWS normalises (data-pipeline/aws/process.py de M2) -> les 7 variables de M3.

    Meme window_id que data-pipeline/aws/export.py : sha256(debut_epoch + actor).
    """
    groups = defaultdict(dict)
    for e in events:
        if e["error"]:
            continue
        start = int(datetime.fromisoformat(e["utc"].replace("Z", "+00:00")).timestamp()) // 300 * 300
        groups[(start, e["actor"])][e["event_id"]] = e
    windows = []
    for (start, actor), by_id in sorted(groups.items()):
        es = list(by_id.values())
        sizes = [e["nbytes"] for e in es if e["nbytes"] is not None]
        windows.append({
            "event_type": "cloudguard_window",
            "timestamp": datetime.fromtimestamp(start, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "window_id": hashlib.sha256((str(start) + actor).encode()).hexdigest(),
            "account": actor,
            "requests": len(es),
            "distinct_objects": len({e["obj"] for e in es}),
            "max_repeats": max(Counter(e["obj"] for e in es).values()),
            "reads": sum(e["op"] == "GetObject" for e in es),
            "writes": sum(e["op"] == "PutObject" for e in es),
            "known_bytes": sum(sizes) if sizes else None,
            "missing_bytes": len(es) - len(sizes),
            "event_ids": " ".join(sorted(by_id)),
        })
    return windows


def windows_from_map(events, mapping):
    """Evenements CloudTrail du dossier integration/ de M2 + event_window_map.csv."""
    groups = defaultdict(dict)
    for e in events:
        groups[mapping[e["eventID"]]][e["eventID"]] = e
    windows = []
    for window_id, by_id in sorted(groups.items()):
        es = list(by_id.values())
        objects = [e["requestParameters"]["bucketName"] + "/" + e["requestParameters"]["key"] for e in es]
        sizes = []
        for e in es:
            field = "bytesTransferredOut" if e["eventName"] == "GetObject" else "bytesTransferredIn"
            size = (e.get("additionalEventData") or {}).get(field)
            if size is not None:
                sizes.append(int(size))
        windows.append({
            "event_type": "cloudguard_window",
            "timestamp": min(e["eventTime"] for e in es),
            "window_id": window_id,
            "account": es[0]["userIdentity"]["sessionContext"]["sessionIssuer"]["userName"],
            "requests": len(es),
            "distinct_objects": len(set(objects)),
            "max_repeats": max(Counter(objects).values()),
            "reads": sum(e["eventName"] == "GetObject" for e in es),
            "writes": sum(e["eventName"] == "PutObject" for e in es),
            "known_bytes": sum(sizes) if sizes else None,
            "missing_bytes": len(es) - len(sizes),
            "event_ids": " ".join(sorted(by_id)),
        })
    return windows


def windows_from_features(rows):
    """test_features.csv : pas d'evenements bruts, sample_id sert de window_id."""
    names = ["requests", "distinct_objects", "max_repeats", "reads", "writes", "known_bytes", "missing_bytes"]
    return [{"event_type": "cloudguard_window", "window_id": r["sample_id"],
             **{n: int(r[n]) if r[n] != "" else None for n in names}} for r in rows]


def read_csv(path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", choices=["minio", "aws", "cloudtrail", "test"], default="minio")
    p.add_argument("--events")
    p.add_argument("--map", help="event_window_map.csv (source cloudtrail)")
    p.add_argument("--out", default=SHARED / "windows.jsonl")
    p.add_argument("--replay", action="store_true",
                   help="rejouer --events vers le fichier surveille pour que Wazuh les collecte")
    a = p.parse_args()
    dataset = ROOT / "dataset" / "aws-pilot-v1"
    if a.source == "test":  # fenetres de test : rien a rejouer
        windows = windows_from_features(read_csv(a.events or dataset / "test_features.csv"))
    else:
        name, key = {"minio": ("minio-audit.jsonl", "event_id"), "aws": ("aws-events.jsonl", "event_id"),
                     "cloudtrail": ("cloudtrail-events.jsonl", "eventID")}[a.source]
        default = dataset / "integration" / "cloudtrail_dev.jsonl" if a.source == "cloudtrail" else SHARED / name
        events = read_jsonl(a.events or default)
        if a.replay:
            target = SHARED / name
            known = {e[key] for e in read_jsonl(target)}
            new = [e for e in events if e[key] not in known]
            if a.source == "cloudtrail":  # tranche de 10 min de l'heure d'origine (tableau de bord)
                new = [dict(e, replay_time=e["eventTime"][:15] + "0") for e in new]
            append_jsonl(target, new)
            print(f"{len(new)} evenements rejoues")
        if a.source == "cloudtrail":
            rows = read_csv(a.map or dataset / "integration" / "event_window_map.csv")
            windows = windows_from_map(events, {r["event_id"]: r["window_id"] for r in rows})
        else:
            windows = (aggregate if a.source == "minio" else aggregate_aws)(events)
    done = {w["window_id"] for w in read_jsonl(a.out)}
    new = [w for w in windows if w["window_id"] not in done]
    append_jsonl(a.out, new)
    print(f"{len(new)} fenetres ajoutees dans {a.out}")


if __name__ == "__main__":
    main()
