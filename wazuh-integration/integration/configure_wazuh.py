"""Installe la collecte, l'archivage et les regles CloudGuard dans le Wazuh local (Docker).

Sauvegarde les fichiers d'origine dans ~/cloudguard-backups/ et restaure si la
configuration est invalide. A relancer si le conteneur Manager est recree.
"""
import argparse
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from common import ROOT

HERE = Path(__file__).resolve().parents[1] / "wazuh"
CONF = "/var/ossec/etc/ossec.conf"
RULES = "/var/ossec/etc/rules/local_rules.xml"
FILEBEAT = "/etc/filebeat/filebeat.yml"
HOST_CONF = ROOT / "infrastructure/wazuh-docker/single-node/config/wazuh_cluster/wazuh_manager.conf"
MARKER = "<!-- CloudGuard M4 -->"


def patch_conf(text):
    text, n = re.subn(r"(<logall_json>)\s*(?:yes|no)\s*(</logall_json>)", r"\1yes\2", text)
    if n == 0:
        raise ValueError("<logall_json> introuvable")
    if MARKER not in text:
        block = (HERE / "collection.xml").read_text(encoding="utf-8")
        # Ne pas declarer deux fois un fichier deja surveille (script de M2).
        for location in re.findall(r"<location>(.*?)</location>", block):
            if f"<location>{location}</location>" in text:
                block = re.sub(r"\s*<localfile>(?:(?!</localfile>).)*?" + re.escape(location)
                               + r".*?</localfile>", "", block, flags=re.S)
        text = text.rstrip() + "\n\n" + block
    return text


def patch_filebeat(text):
    text, n = re.subn(r"(archives:\s*\n\s*enabled:\s*)(?:true|false)", r"\1true", text)
    if n != 1:
        raise ValueError("section archives introuvable dans filebeat.yml")
    return text


def docker(*args):
    subprocess.run(["docker", *args], check=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--container", default="cloudguard-wazuh-wazuh.manager-1")
    c = p.parse_args().container
    state = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", c], capture_output=True, text=True)
    if state.stdout.strip() != "true":
        sys.exit(f"Le conteneur {c} n'est pas demarre : lancer 'docker compose start' d'abord")
    backup = Path.home() / "cloudguard-backups" / f"m4-{datetime.now():%Y%m%d-%H%M%S}"
    backup.mkdir(parents=True)
    originals = {CONF: backup / "ossec.conf", RULES: backup / "local_rules.xml",
                 FILEBEAT: backup / "filebeat.yml"}
    for remote, local in originals.items():
        docker("cp", f"{c}:{remote}", str(local))

    def push(local, remote, owner="root:wazuh"):
        docker("cp", str(local), f"{c}:{remote}")
        docker("exec", c, "chown", owner, remote)

    new_conf = backup / "ossec.new.conf"
    new_conf.write_text(patch_conf(originals[CONF].read_text(encoding="utf-8")), encoding="utf-8", newline="\n")
    new_fb = backup / "filebeat.new.yml"
    new_fb.write_text(patch_filebeat(originals[FILEBEAT].read_text(encoding="utf-8")), encoding="utf-8", newline="\n")

    push(new_conf, CONF)
    push(HERE / "local_rules.xml", RULES, "wazuh:wazuh")
    if subprocess.run(["docker", "exec", c, "/var/ossec/bin/wazuh-analysisd", "-t"]).returncode:
        push(originals[CONF], CONF)
        push(originals[RULES], RULES, "wazuh:wazuh")
        sys.exit("Configuration refusee par Wazuh : fichiers d'origine restaures")

    if HOST_CONF.exists():  # recopie par le conteneur a chaque demarrage
        HOST_CONF.write_text(patch_conf(HOST_CONF.read_text(encoding="utf-8")), encoding="utf-8", newline="\n")
    docker("restart", c)
    docker("cp", str(new_fb), f"{c}:{FILEBEAT}")
    docker("exec", c, "sh", "-c", "pkill -TERM -x filebeat || true")
    print(f"Termine. Sauvegarde : {backup}")


if __name__ == "__main__":
    main()
