#!/usr/bin/env python3
"""
CryptoCarto - relevé des mises à jour, à lancer sur chaque serveur Debian ou Ubuntu.

Auteur : Kami
Usage  : sudo python3 releve_maj.py > nom-du-serveur.json

Lecture seule : ce script n'installe rien, ne change aucun réglage et n'utilise pas le réseau. Il affiche un relevé
que cryptocarto.py sait lire. Il lit la liste des paquets connue du serveur : la rafraîchir avant, avec « apt update ».
sudo sert à voir les programmes des autres comptes ; sans lui, le relevé marche mais reste incomplet.
À utiliser uniquement avec l'accord du propriétaire du serveur. Dépendance : Python 3.
"""

import csv
import datetime
import email.utils
import glob
import json
import os
import re
import socket
import subprocess
import sys

VERSION = "1.11"

# Paquets qui portent la cryptographie d'un service, et le type de service concerné
PAQUETS = (
    (r"openssl(-provider-legacy)?|libssl[\d.]+(t64)?", ("tls", "ssh")),
    (r"libgnutls30(t64)?|libnss3|nginx|nginx-(core|light|full|extras)|apache2|apache2-bin|haproxy|lighttpd|caddy|"
     r"postfix|dovecot-core|exim4-daemon-\w+|stunnel4|openvpn|proftpd-core", ("tls",)),
    (r"openssh-server|dropbear-bin", ("ssh",)),
)
SANS_CACHE = ("-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=")  # apt ne range rien sur le disque
EFFACE = " (deleted)"  # ce que Linux ajoute au nom d'un fichier remplacé mais encore utilisé
BIBLIOTHEQUES = re.compile(r"/(libssl|libcrypto|libgnutls|libnss3)[^/]*$")


def lancer(*commande):
    """Lance une commande qui ne fait que lire. LC_ALL=C : réponses en anglais, quel que soit le réglage du serveur."""
    r = subprocess.run(commande, capture_output=True, text=True, timeout=120, env={**os.environ, "LC_ALL": "C.UTF-8", "LANGUAGE": "C"})
    if r.returncode:
        sys.exit(f"Échec de {commande[0]} : {r.stderr.strip()}")
    return r.stdout


def usages(paquet):
    return next((u for motif, u in PAQUETS if re.fullmatch(motif, paquet)), None)


def lire_politique(sortie):
    """Lit « apt-cache policy » : pour chaque paquet, la version installée, la version proposée,
    et si une version plus récente que l'installée vient du dépôt de sécurité."""
    paquets = []
    for bloc in re.split(r"\n(?=\S)", sortie):
        installe = re.search(r"^  Installed: (.+)$", bloc, re.M)
        propose = re.search(r"^  Candidate: (.+)$", bloc, re.M)
        if not installe or not propose or "(none)" in (installe[1], propose[1]):
            continue
        # Tableau des versions, la plus récente en premier : [version, [dépôts]]
        versions = []
        for ligne in bloc[bloc.find("  Version table:"):].splitlines()[1:]:
            entete = re.match(r"^(?: \*\*\*|    ) (\S+) -?\d+", ligne)
            if entete:
                versions.append([entete[1], []])
            elif versions and ligne.startswith("        "):
                versions[-1][1].append(ligne)
        noms = [v for v, _ in versions]
        debut, fin = (noms.index(v[1]) if v[1] in noms else 0 for v in (propose, installe))
        paquets.append({
            "paquet": bloc.split(":", 1)[0], "installe": installe[1], "disponible": propose[1],
            "a_jour": debut >= fin,
            "securite": any("-security" in d for _, depots in versions[debut:fin] for d in depots),
            # Aucun dépôt ne connaît ce paquet : apt ne peut pas savoir s'il est à jour
            "suivi": any("/var/lib/dpkg/status" not in d for _, depots in versions for d in depots)})
    return paquets


def date_des_listes():
    """Date de la liste des correctifs de sécurité, écrite par la distribution elle-même. La plus ancienne s'il y en a
    plusieurs. On ne se fie pas à l'heure du dernier « apt update » : il a pu échouer. None sans dépôt de sécurité."""
    dates = []
    for chemin in glob.glob("/var/lib/apt/lists/*-security_*Release"):
        try:
            with open(chemin, encoding="utf-8", errors="replace") as f:
                dates += [email.utils.parsedate_to_datetime(l[6:].strip()) for l in f if l.startswith("Date: ")][:1]
        except (OSError, ValueError):
            continue
    return min(dates).isoformat(timespec="seconds") if dates else None


def programmes_en_ecoute():
    """Pour chaque port TCP ouvert : le programme, son service systemd, et s'il garde en mémoire l'ancienne version
    d'un fichier remplacé par une mise à jour. Sans droits administrateur, on ne voit que ses propres programmes."""
    prises = {}
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(table) as f:
                for champs in (l.split() for l in f.readlines()[1:]):
                    if champs[3] == "0A":  # en écoute
                        prises[f"socket:[{champs[9]}]"] = int(champs[1].rsplit(":", 1)[1], 16)
        except OSError:
            continue
    ports = {port: {"port": port, "programme": None, "service": None, "ancien": None} for port in prises.values()}
    for dossier in glob.glob("/proc/[0-9]*"):
        try:
            ouverts = {prises[c] for c in map(os.readlink, glob.glob(dossier + "/fd/*")) if c in prises}
            if not ouverts or dossier == "/proc/1":  # systemd ouvre parfois le port à la place du service
                continue
            programme = os.readlink(dossier + "/exe")
            with open(dossier + "/maps") as f:
                disparus = [l.split(None, 5)[5].strip()[:-len(EFFACE)] for l in f if l.rstrip().endswith(EFFACE)]
            with open(dossier + "/cgroup") as f:
                unite = re.search(r"/system\.slice/(?:.*/)?([^/\n]+\.service)", f.read())
        except OSError:  # programme d'un autre utilisateur, ou arrêté entre-temps
            continue
        ancien = programme.endswith(EFFACE) or any(BIBLIOTHEQUES.search(d) for d in disparus)
        for port in ouverts:
            ports[port] = {"port": port, "programme": os.path.basename(programme.removesuffix(EFFACE)),
                           "service": unite[1] if unite else None, "ancien": ancien or bool(ports[port]["ancien"])}
    return sorted(ports.values(), key=lambda e: e["port"])


def fin_de_support(systeme):
    """Fin du support standard, lue dans le paquet distro-info-data s'il est installé. None sinon."""
    try:
        with open(f"/usr/share/distro-info/{systeme.get('ID')}.csv", encoding="utf-8") as f:
            for ligne in csv.DictReader(f):
                if ligne["version"].split()[0] == systeme.get("VERSION_ID"):
                    return ligne.get("eol") or None
    except (OSError, KeyError, IndexError):
        pass
    return None


def main():
    with open("/etc/os-release", encoding="utf-8") as f:
        systeme = {c: v.strip().strip('"') for c, _, v in (ligne.partition("=") for ligne in f) if v}
    try:
        installes = lancer("dpkg-query", "-W", "-f", "${db:Status-Status} ${binary:Package}\n").splitlines()
        noms = [l.split()[1] for l in installes if l.startswith("installed ")]
        paquets = lire_politique(lancer("apt-cache", *SANS_CACHE, "policy", *noms))
    except FileNotFoundError:
        sys.exit("Système non pris en charge : ce relevé ne connaît que Debian, Ubuntu et leurs dérivés (apt).")
    suivis, autres = [], []
    for p in paquets:
        u = usages(p["paquet"])
        suivis.append({**p, "usages": u}) if u else autres.append(p)
    json.dump({"releve_maj": VERSION, "machine": socket.gethostname(),
               "date": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
               "systeme": systeme.get("PRETTY_NAME", "inconnu"), "fin_support": fin_de_support(systeme),
               "listes_du": date_des_listes(), "paquets": suivis,
               "autres_mises_a_jour": sum(not p["a_jour"] for p in autres),
               "autres_securite": sum(p["securite"] for p in autres),
               "ecoute": programmes_en_ecoute()},
              sys.stdout, indent=2, ensure_ascii=False)
    print()


if __name__ == "__main__":
    main()
