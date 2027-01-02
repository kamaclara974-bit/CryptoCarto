#!/usr/bin/env python3
"""
Aide à l'inventaire pour CryptoCarto : trouver les serveurs à analyser quand personne n'a la liste.

Usage : python3 inventaire.py cibles.txt

Ouvre une page dans le navigateur, sur cette machine seulement. Trois étapes : l'accord écrit de l'entreprise,
la recherche, puis la liste à relire. La recherche ouvre une simple connexion sur quelques ports connus et la referme :
aucun mot de passe essayé, aucune faille testée. Rien n'est analysé avant que la liste soit relue et enregistrée.
À utiliser uniquement avec l'accord écrit du propriétaire du réseau.
"""

import concurrent.futures
import datetime
import html
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import cryptocarto as cc

# Ports où le chiffrement commence dès la connexion, avec leur usage habituel
PORTS = {443: ("tls", "site web"), 8443: ("tls", "site web ou console"), 9443: ("tls", "console d'administration"),
         10443: ("tls", "console ou VPN"), 8006: ("tls", "Proxmox"), 636: ("tls", "annuaire LDAPS"), 3269: ("tls", "annuaire Active Directory"),
         465: ("tls", "envoi de messagerie"), 993: ("tls", "messagerie IMAP"), 995: ("tls", "messagerie POP"),
         5986: ("tls", "administration Windows"), 22: ("ssh", "administration SSH"), 2222: ("ssh", "administration SSH")}
DELAI_PORT = 1.0       # secondes d'attente par port
ENSEMBLE = 24          # connexions en même temps, une seule à la fois par adresse
MAX_ADRESSES = 1024    # par recherche
ARRET = 3600           # secondes sans activité avant de fermer la page
PRIVES = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]

ENTETE = re.compile(r"# (Entreprise|Accord écrit|Recherche) : (.*)")
NOM_HOTE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*")


class Erreur(Exception):
    """Message destiné à la personne devant la page."""


# ----------------------------------------------------------------------
# Quelles adresses ?
# ----------------------------------------------------------------------
def reseaux_locaux():
    """Réseaux IPv4 privés de cette machine, pour aider à écrire la plage. Les réseaux de conteneurs sont laissés de côté."""
    try:
        sortie = subprocess.run(["ip", "-j", "-4", "addr"], capture_output=True, text=True, timeout=5).stdout
        cartes = json.loads(sortie)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return []
    reseaux = []
    for carte in cartes:
        if re.match(r"lo$|docker|br-|veth|virbr|podman|cni", carte.get("ifname", "")):
            continue
        for a in carte.get("addr_info", []):
            reseau = ipaddress.ip_network(f"{a['local']}/{a['prefixlen']}", strict=False)
            if reseau.prefixlen < 24:  # grand réseau : proposer seulement la partie où se trouve cette machine
                reseau = ipaddress.ip_network(f"{a['local']}/24", strict=False)
            if 24 <= reseau.prefixlen <= 30 and any(reseau.subnet_of(p) for p in PRIVES):
                reseaux.append(str(reseau))
    return list(dict.fromkeys(reseaux))


def lire_plages(texte):
    """Adresses IPv4 d'un texte : 10.0.0.5, 10.0.0.0/24 ou 10.0.0.10-10.0.0.40 (ou 10.0.0.10-40)."""
    adresses = []
    texte = re.sub(r"\s*-\s*", "-", texte)
    for morceau in re.split(r"[\s,;]+", texte.strip()):
        if not morceau:
            continue
        try:
            if "-" in morceau:
                debut, fin = morceau.split("-")
                debut = ipaddress.IPv4Address(debut)
                fin = ipaddress.IPv4Address(fin if "." in fin else str(debut).rsplit(".", 1)[0] + "." + fin)
                taille, premier = int(fin) - int(debut) + 1, int(debut)
            else:
                reseau = ipaddress.IPv4Network(morceau, strict=False)
                bords = 1 if reseau.prefixlen < 31 else 0  # sans l'adresse du réseau ni celle de diffusion
                taille, premier = reseau.num_addresses - 2 * bords, int(reseau.network_address) + bords
        except ValueError:
            raise Erreur(f"« {morceau} » n'est pas une plage d'adresses. Exemple : 192.168.1.0/24")
        if taille < 1:
            raise Erreur(f"La plage « {morceau} » est à l'envers.")
        if taille + len(adresses) > MAX_ADRESSES:
            raise Erreur(f"Trop d'adresses : {MAX_ADRESSES} au plus à la fois. Faire plusieurs recherches plus petites.")
        adresses += [str(ipaddress.IPv4Address(premier + i)) for i in range(taille)]
    return list(dict.fromkeys(adresses))


def lire_inventaire(texte):
    """Serveurs d'une liste existante, quel que soit son format : {hôte: port ou None}.
    Sur chaque ligne on prend les adresses IP ; à défaut, les noms complets ; à défaut, le mot seul sur sa ligne."""
    trouves = {}
    for ligne in texte.splitlines():
        ligne = ligne.split("#")[0].strip()
        morceaux = [m for m in re.split(r"[\s,;\"'|()<>]+", re.sub(r"\b\w+://", " ", ligne)) if m]
        morceaux = [m.split("/")[0] for m in morceaux]
        adresses, noms = [], []
        for m in morceaux:
            hote, _, port = m.partition(":")
            port = int(port) if port.isdigit() and 0 < int(port) < 65536 else None
            hote = hote.rstrip(".")
            if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", hote):
                if cc.est_adresse_ip(hote):
                    adresses.append((hote, port))
            elif NOM_HOTE.fullmatch(hote) and ((re.search(r"\.[A-Za-z][A-Za-z0-9-]+$", hote)) or len(morceaux) == 1):
                noms.append((hote, port))
        for hote, port in adresses or noms:
            trouves.setdefault(hote, set()).add(port)
    if len(trouves) > MAX_ADRESSES:
        raise Erreur(f"Trop de serveurs : {MAX_ADRESSES} au plus à la fois. Coller la liste en plusieurs fois.")
    return trouves


# ----------------------------------------------------------------------
# Recherche : une connexion ouverte puis refermée, rien d'envoyé
# ----------------------------------------------------------------------
def port_ouvert(hote, port):
    try:
        socket.create_connection((hote, port), timeout=DELAI_PORT).close()
        return True
    except (OSError, UnicodeError):
        return False


def type_de_port(hote, port):
    """Port inhabituel : un serveur SSH se présente tout seul dès la connexion, un serveur TLS attend."""
    try:
        with socket.create_connection((hote, port), timeout=DELAI_PORT) as s:
            return "ssh" if s.recv(4) == b"SSH-" else "tls"
    except OSError:
        return "tls"


def nom_dns(hote):
    """Nom enregistré dans le DNS de l'entreprise. Il aide à reconnaître le serveur, sans rien prouver."""
    if not cc.est_adresse_ip(hote):
        return ""
    try:
        nom = socket.gethostbyaddr(hote)[0]
        return "" if cc.est_adresse_ip(nom) else nom[:120]
    except (OSError, UnicodeError):
        return ""


def chercher_hote(hote, ports, arret):
    services = []
    for port in sorted({p for p in ports if p} or PORTS):
        if arret.is_set():
            break
        if port_ouvert(hote, port):
            services.append({"type": PORTS[port][0] if port in PORTS else type_de_port(hote, port), "hote": hote, "port": port})
    nom = nom_dns(hote) if services else ""
    return [{**s, "dns": nom} for s in services]


def chercher(hotes, etat):
    """hotes : {hôte: ports}. Met à jour etat["fait"] pour la page d'attente, et renvoie les services trouvés."""
    trouves = []
    with concurrent.futures.ThreadPoolExecutor(ENSEMBLE) as equipe:
        travaux = [equipe.submit(chercher_hote, h, p, etat["arret"]) for h, p in hotes.items()]
        for travail in concurrent.futures.as_completed(travaux):
            trouves += travail.result()
            etat["fait"] += 1
    ordre = {h: i for i, h in enumerate(hotes)}
    return sorted(trouves, key=lambda s: (ordre[s["hote"]], s["port"]))


# ----------------------------------------------------------------------
# Fichier de cibles
# ----------------------------------------------------------------------
def lire_fichier(chemin):
    """Ce que le fichier contient déjà : on complète la liste, on ne repart pas de zéro."""
    if not os.path.exists(chemin):
        return {}, []
    with open(chemin, encoding="utf-8") as f:
        entete = dict(m.groups() for m in map(ENTETE.match, f) if m)
    return entete, cc.lire_cibles(chemin)


def ecrire_fichier(chemin, entete, cibles):
    """Écrit la liste. L'ancienne est gardée à côté, avec sa date."""
    lignes = [f"# {cle} : {valeur}" for cle, valeur in entete.items() if valeur]
    for c in cibles:
        options = [f"{o}={c[o]}" for o in ("importance", "responsable", "machine", "nom") if c.get(o)]
        lignes.append(" ".join([c["type"], c["hote"], str(c["port"]), *options]))
    copie = None
    if os.path.exists(chemin):
        copie = f"{os.path.splitext(chemin)[0]}-avant-{datetime.datetime.now():%Y%m%d-%H%M%S}.txt"
        shutil.copy2(chemin, copie)
    provisoire = chemin + ".nouveau"
    with open(os.open(provisoire, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        f.write("\n".join(lignes) + "\n")
    os.replace(provisoire, chemin)
    return copie


# ----------------------------------------------------------------------
# Page
# ----------------------------------------------------------------------
STYLE = """*{box-sizing:border-box}body{font:17px/1.5 system-ui,sans-serif;background:#f4f3ef;color:#1f2933;margin:0}
main{max-width:1040px;margin:0 auto;padding:24px}header{background:#1f2a37;color:#fff;border-radius:10px;padding:18px 24px}
header h1{margin:0;font-size:1.4em}ol.etapes{display:flex;gap:8px 28px;flex-wrap:wrap;list-style-position:inside;padding:0;margin:8px 0 0;color:#c9d1da}
ol.etapes .ici{color:#fff;font-weight:700}section{background:#fff;border:1px solid #ddd8cc;border-radius:10px;padding:18px 22px;margin-top:18px}
h2{margin:0 0 10px;font-size:1.2em}label{display:block;font-weight:600;margin:14px 0 4px}label.case{font-weight:400;display:flex;gap:10px;align-items:flex-start}
input[type=text],textarea,select{font:inherit;width:100%;padding:8px 10px;border:1px solid #8b929c;border-radius:6px;background:#fff;color:inherit}
input[type=checkbox]{width:20px;height:20px;flex:none;margin:3px 0 0}button,a.bouton{display:inline-block;font:inherit;font-weight:600;padding:10px 20px;border:0;border-radius:8px;
background:#1f4e79;color:#fff;cursor:pointer;margin-top:16px;text-decoration:none}button.second{background:#4a5568}.aide{color:#4a5260;font-size:.9em;margin:4px 0}
.erreur{background:#9b1c1c;color:#fff;border-radius:8px;padding:12px 16px;margin-top:18px}.bon{background:#2f6f4f;color:#fff;border-radius:8px;padding:12px 16px}
.defile{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:.93em}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #eeeae0;vertical-align:middle}
th{color:#4a5260;border-bottom:2px solid #ddd8cc}td select{min-width:110px}td input[type=text]{min-width:150px}progress{width:100%;height:22px}
code{background:#f4f3ef;padding:2px 6px;border-radius:4px;overflow-wrap:anywhere}"""
EQUIPES = ("Équipe réseau", "Équipe systèmes", "Équipe web", "Équipe messagerie", "Prestataire")
ETAPES = ("Accord écrit", "Recherche", "Liste à relire", "Terminé")


class Assistant:
    """Ce que la page retient entre deux écrans. Une seule recherche à la fois."""

    def __init__(self, chemin):
        self.chemin = chemin
        self.entete, self.cibles = lire_fichier(chemin)
        self.accord = False          # accord confirmé depuis l'ouverture de la page
        self.trouves = []
        self.etat = None             # recherche ou analyse en cours
        self.message = ""
        self.jeton, self.cle, self.nonce = (secrets.token_urlsafe(32) for _ in range(3))
        self.vu = time.monotonic()
        self.verrou = threading.Lock()

    # --- actions ---
    def donner_accord(self, champs):
        valeurs = {c: " ".join(champs.get(c, "").split())[:200] for c in ("entreprise", "accord")}
        if not all(valeurs.values()) or champs.get("certifie") != "oui":
            raise Erreur("Remplir les deux champs et cocher la case : sans accord écrit, la recherche ne démarre pas.")
        self.entete.update({"Entreprise": valeurs["entreprise"], "Accord écrit": valeurs["accord"]})
        self.accord = True
        return "/recherche"

    def lancer_travail(self, titre, total, travail, suite):
        with self.verrou:
            if self.etat and not self.etat["fini"]:
                raise Erreur("Un travail est déjà en cours.")
            etat = self.etat = {"titre": titre, "fait": 0, "total": total, "fini": False, "suite": suite, "arret": threading.Event()}

        def executer():
            try:
                travail(etat)
            except Exception as e:  # la page doit toujours pouvoir continuer
                self.message, etat["suite"] = f"Le travail s'est arrêté : {type(e).__name__} : {e}", "/recherche"
            etat["fini"] = True
        threading.Thread(target=executer, daemon=True).start()
        return "/attente"

    def rechercher(self, champs):
        if not self.accord:
            raise Erreur("Confirmer d'abord l'accord écrit.")
        exclus = set(lire_plages(champs.get("exclus", "")))
        if champs.get("methode") == "plage":
            hotes = {a: () for a in lire_plages(champs.get("plage", ""))}
            dehors = next((a for a in hotes if not any(ipaddress.ip_address(a) in p for p in PRIVES)), None)
            if dehors:
                raise Erreur(f"{dehors} est une adresse publique : la recherche par plage est réservée aux réseaux internes. "
                             "Pour un site public de l'entreprise, le mettre dans la liste existante.")
            resume = "plage " + " ".join(champs.get("plage", "").split())
        else:
            hotes = lire_inventaire(champs.get("liste", ""))
            resume = f"liste fournie par l'entreprise, {len(hotes)} serveur(s)"
        hotes = {h: p for h, p in hotes.items() if h not in exclus}
        if not hotes:
            raise Erreur("Aucune adresse à chercher.")
        resume += f" ; exclus : {' '.join(champs['exclus'].split())}" if exclus else ""
        self.entete["Recherche"] = f"{datetime.datetime.now():%d/%m/%Y à %H:%M}, {resume}"[:300]

        def travail(etat):
            self.trouves = chercher(hotes, etat)
        return self.lancer_travail("Recherche des serveurs", len(hotes), travail, "/liste")

    def lignes(self):
        """Services déjà suivis, puis nouveaux. Un service déjà suivi garde ses réglages."""
        connus = {(c["hote"], c["port"]): c for c in self.cibles}
        dns = {s["hote"]: s["dns"] for s in self.trouves}
        anciens = [{**c, "dns": dns.get(c["hote"], ""), "nouveau": False} for c in self.cibles]
        return anciens + [{**s, "nouveau": True} for s in self.trouves if (s["hote"], s["port"]) not in connus]

    def enregistrer(self, champs):
        if not self.accord:
            raise Erreur("Confirmer d'abord l'accord écrit.")
        gardes, refus = [], []
        for i, s in enumerate(self.lignes()):
            # L'empreinte de la ligne évite d'enregistrer les réglages d'un service sur un autre si la liste a changé entre-temps
            if champs.get(f"id{i}") != f"{s['type']} {s['hote']} {s['port']}":
                raise Erreur("La liste a changé entre-temps : la relire, puis enregistrer à nouveau.")
            if champs.get(f"garder{i}") != "oui":
                continue
            importance = champs.get(f"importance{i}", "")
            responsable = " ".join(champs.get(f"responsable{i}", "").replace("=", " ").split())[:80]
            nom = champs.get(f"nom{i}", "").strip()
            if nom and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", nom):
                refus.append(nom)
            gardes.append({**s, "importance": importance if importance in cc.IMPORTANCES else None,
                           "responsable": responsable or None, "nom": nom or None})
        if refus:
            raise Erreur(f"Nom attendu non valable : {', '.join(refus)}. Exemple : www.exemple.fr")
        if not gardes:
            raise Erreur("Garder au moins un service.")
        self.copie = ecrire_fichier(self.chemin, self.entete, gardes)
        self.entete, self.cibles = lire_fichier(self.chemin)
        self.trouves = []
        return "/fin"

    def analyser(self, _):
        if not self.accord:
            raise Erreur("Confirmer d'abord l'accord écrit.")

        def travail(etat):
            resultats = cc.analyser_tout(self.cibles, lambda fait: etat.update(fait=fait))
            cc.ecrire_resultats(resultats, self.entete)
        return self.lancer_travail("Analyse du chiffrement", len(self.cibles), travail, "/rapport")

    # --- écrans ---
    def ecran_accord(self):
        v = lambda c: html.escape(self.entete.get(c, ""), quote=True)
        return 0, f"""<section><h2>L'entreprise est-elle d'accord, par écrit ?</h2>
<p>Chercher des serveurs sur un réseau sans autorisation peut être puni par la loi (<a href="https://legifrance.gouv.fr/codes/article_lc/LEGIARTI000047052655">article 323-1 du code pénal</a>),
même quand on y travaille. L'accord doit dire quelles adresses, quelles dates et qui prévenir.</p>
<form method="post" action="/accord">{self.cachet()}<label for="e">Entreprise</label><input type="text" id="e" name="entreprise" value="{v("Entreprise")}" required maxlength="200">
<label for="a">Où est l'accord écrit ?</label><input type="text" id="a" name="accord" value="{v("Accord écrit")}" required maxlength="200">
<p class="aide">Par exemple : mail du responsable informatique du 02/01/2027. Ces deux lignes sont écrites en tête du rapport.</p>
<label class="case"><input type="checkbox" name="certifie" value="oui" required><span>J'ai cet accord écrit, il couvre les adresses que je vais chercher, et l'équipe qui surveille le réseau est prévenue.</span></label>
<button>Continuer</button></form></section>"""

    def ecran_recherche(self):
        reseaux = html.escape(" et ".join(reseaux_locaux()))
        ici = f" Cette machine se trouve sur {reseaux}." if reseaux else ""
        fin = ('<p><a class="bouton" href="/liste">Modifier la liste actuelle sans rien chercher</a></p>' if self.cibles else "")
        return 1, f"""<section><h2>A. L'entreprise a déjà une liste (à essayer d'abord)</h2>
<p>Coller ici ce qu'elle a : tableau, export DHCP ou DNS, liste de machines de Zabbix ou Centreon. CryptoCarto y prend les adresses et les noms.
Seules ces machines reçoivent une connexion.</p>
<form method="post" action="/recherche">{self.cachet()}<input type="hidden" name="methode" value="liste">
<label for="f">Choisir un fichier texte ou CSV</label><input type="file" id="f" accept=".txt,.csv,.conf,.json,.zone,.leases">
<label for="l">ou coller la liste</label><textarea id="l" name="liste" rows="6" required></textarea>
<p class="aide">Un site hébergé chez un prestataire demande aussi l'accord de ce prestataire.</p>{self.exclus("x1")}<button>Chercher sur ces machines</button></form></section>
<section><h2>B. Aucune liste : chercher sur une plage interne</h2>
<p>Chaque adresse reçoit {len(PORTS)} connexions, l'une après l'autre, aussitôt refermées : sites web, annuaire, messagerie, consoles et SSH.
Aucun mot de passe essayé, aucune faille testée. Compter au plus quelques minutes pour 250 adresses.</p>
<form method="post" action="/recherche">{self.cachet()}<input type="hidden" name="methode" value="plage">
<label for="p">Plage d'adresses autorisée</label><input type="text" id="p" name="plage" placeholder="192.168.1.0/24" required>
<p class="aide">Recopier la plage écrite dans l'accord.{ici}</p>
{self.exclus("x2")}<button>Chercher sur cette plage</button></form></section>{fin}"""

    def exclus(self, ident):
        return (f'<label for="{ident}">Adresses à ne pas toucher (facultatif)</label><input type="text" id="{ident}" name="exclus" '
                'placeholder="192.168.1.50 192.168.1.200-220"><p class="aide">Imprimantes, automates, matériel médical, caisses : '
                "ces appareils supportent parfois mal une connexion inattendue.</p>")

    def ecran_attente(self):
        t = self.etat
        return (1 if t["suite"] == "/liste" else 3), f"""<section><h2>{t["titre"]}</h2><progress max="{t["total"]}" value="{t["fait"]}"></progress>
<p>{t["fait"]} sur {t["total"]}. La page avance toute seule.</p>{self.bouton("/stop", "Arrêter la recherche", "second") if t["suite"] == "/liste" else ""}</section>"""

    def ecran_liste(self):
        e, lignes = lambda x: html.escape(str(x or ""), quote=True), []
        for i, s in enumerate(self.lignes()):
            choix = "".join(f'<option value="{v}"{" selected" if (s.get("importance") or "") == v else ""}>{t}</option>'
                            for v, t in (("", "à définir"), ("haute", "haute"), ("normale", "normale"), ("basse", "basse")))
            usage = PORTS[s["port"]][1] if s["port"] in PORTS and PORTS[s["port"]][0] == s["type"] else ""
            quoi = f'{e(s["type"].upper())} {s["port"]}' + (f'<br><span class="aide">{usage}</span>' if usage else "")
            hote = f'<strong>{e(s["hote"])}</strong>' + (f'<br><span class="aide">{e(s["dns"])}</span>' if s["dns"] else "") \
                + ("" if s["nouveau"] else '<br><span class="aide">déjà suivi</span>')
            d = f'{s["hote"]}:{s["port"]}'
            lignes.append(f'<tr><td><input type="hidden" name="id{i}" value="{e(s["type"])} {e(s["hote"])} {s["port"]}">'
                          f'<input type="checkbox" name="garder{i}" value="oui" checked aria-label="Garder {e(d)}"></td><td>{hote}</td><td>{quoi}</td>'
                          f'<td><select name="importance{i}" aria-label="Importance de {e(d)}">{choix}</select></td>'
                          f'<td><input type="text" name="responsable{i}" list="equipes" value="{e(s.get("responsable"))}" aria-label="Équipe de {e(d)}"></td>'
                          f'<td>{"" if s["type"] == "ssh" else f"""<input type="text" name="nom{i}" pattern="[A-Za-z0-9][A-Za-z0-9.\\-]*" title="Un nom comme www.exemple.fr" value="{e(s.get("nom"))}" aria-label="Nom attendu de {e(d)}">"""}</td></tr>')
        if not lignes:
            return 2, ('<section><h2>Aucun service trouvé</h2><p>Aucune machine ne répond sur les ports cherchés. Vérifier la plage, ou si un pare-feu '
                       'bloque cette machine.</p><a class="bouton" href="/recherche">Revenir à la recherche</a></section>')
        nouveaux = sum(1 for s in self.lignes() if s["nouveau"])
        return 2, f"""<section><h2>{len(lignes)} service(s), dont {nouveaux} nouveau(x)</h2>
<p>Décocher ce qui n'est pas à l'entreprise ou pas dans l'accord. Mettre « haute » sur les serveurs dont l'arrêt ou le vol de données ferait le plus mal :
c'est ce qui classe les priorités du rapport.</p><form method="post" action="/liste">{self.cachet()}<datalist id="equipes">{"".join(f'<option value="{t}">' for t in EQUIPES)}</datalist>
<div class="defile"><table><thead><tr><th>Garder</th><th>Serveur</th><th>Service</th><th>Importance</th><th>Équipe responsable</th><th>Nom attendu (facultatif)</th></tr></thead>
<tbody>{"".join(lignes)}</tbody></table></div><p class="aide">Nom attendu : l'adresse que tapent les utilisateurs, comme www.exemple.fr. CryptoCarto vérifie alors que le certificat est bien à ce nom.
Le nom gris sous l'adresse vient du DNS, il aide seulement à reconnaître la machine.</p><button>Enregistrer la liste</button></form></section>"""

    def ecran_fin(self):
        copie = f"<p>L'ancienne liste est gardée dans <code>{html.escape(os.path.basename(self.copie))}</code>.</p>" if getattr(self, "copie", None) else ""
        return 3, f"""<section><p class="bon">Liste enregistrée : {len(self.cibles)} service(s) dans {html.escape(os.path.basename(self.chemin))}.</p>{copie}
<p>Si c'est la liste du scan de nuit, Grafana montrera ces serveurs au prochain passage. Pour voir le rapport tout de suite, lancer l'analyse ici.</p>
{self.bouton("/analyse", "Analyser maintenant")} <a class="bouton" href="/recherche">Ajouter d'autres serveurs</a></section>"""

    def cachet(self):
        return f'<input type="hidden" name="jeton" value="{self.jeton}">'

    def bouton(self, action, texte, classe=""):
        return f'<form method="post" action="{action}" style="display:inline">{self.cachet()}<button class="{classe}">{texte}</button></form>'


SCRIPT = """const f=document.getElementById("f");if(f)f.addEventListener("change",async()=>{if(f.files[0])
{const t=document.getElementById("l");t.value=await f.files[0].text();t.focus();}});"""


def fabriquer_page(a):
    """Classe qui répond au navigateur, pour l'assistant « a »."""

    class Page(BaseHTTPRequestHandler):
        timeout = 20

        def repondre(self, code, corps, *entetes, csp=None):
            corps = corps if isinstance(corps, bytes) else corps.encode()
            self.send_response(code)
            for nom, valeur in (("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(corps))), ("Cache-Control", "no-store"),
                                ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
                                ("Content-Security-Policy", csp or "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                                 f"script-src 'nonce-{a.nonce}'; frame-ancestors 'none'; base-uri 'none'"), *entetes):
                self.send_header(nom, valeur)
            self.end_headers()
            self.wfile.write(corps)

        def aller(self, ou, *entetes):
            self.repondre(303, "", ("Location", ou), *entetes)

        def ecran(self, rang, corps, erreur="", attendre=False):
            etapes = "".join(f'<li{" class=ici" if i == rang else ""}>{t}</li>' for i, t in enumerate(ETAPES))
            alerte = f'<p class="erreur" role="alert">{html.escape(erreur)}</p>' if erreur else ""
            self.repondre(200, f'<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
                          f'{"<meta http-equiv=refresh content=2>" if attendre else ""}<title>CryptoCarto - inventaire</title><style>{STYLE}</style></head><body><main>'
                          f'<header><h1>Inventaire des serveurs</h1><ol class="etapes">{etapes}</ol></header>{alerte}{corps}'
                          f'<p>{a.bouton("/fermer", "Fermer CryptoCarto", "second")}</p></main><script nonce="{a.nonce}">{SCRIPT}</script></body></html>')

        def autorise(self):
            """Seul le navigateur ouvert par ce programme a la clé : ni un autre compte de la machine, ni un autre site."""
            if self.headers.get("Host") not in (f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"):
                return False
            cookies = dict(c.strip().partition("=")[::2] for c in self.headers.get("Cookie", "").split(";"))
            return secrets.compare_digest(cookies.get(f"inventaire{self.server.server_port}", "").encode(), a.cle.encode())

        def do_GET(self):
            a.vu = time.monotonic()
            chemin, _, suite = self.path.partition("?")
            if chemin == "/ouvrir" and secrets.compare_digest(suite.encode(), a.cle.encode()):
                return self.aller("/", ("Set-Cookie", f"inventaire{self.server.server_port}={a.cle}; HttpOnly; SameSite=Strict; Path=/"))
            if not self.autorise():
                return self.repondre(403, "Page réservée au navigateur ouvert par inventaire.py.")
            en_cours = a.etat and not a.etat["fini"]
            if chemin == "/attente" and a.etat:
                return self.ecran(*a.ecran_attente(), attendre=True) if en_cours else self.aller(a.etat["suite"])
            if chemin == "/rapport" and os.path.exists("rapport.html"):
                with open("rapport.html", "rb") as f:
                    return self.repondre(200, f.read(), csp="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                                         "sandbox allow-scripts allow-popups allow-top-navigation-by-user-activation")
            ecrans = {"/": a.ecran_accord, "/recherche": a.ecran_recherche, "/liste": a.ecran_liste, "/fin": a.ecran_fin}
            if chemin not in ecrans:
                return self.repondre(404, "Page inconnue.")
            if chemin != "/" and not a.accord:
                return self.aller("/")
            message, a.message = a.message, ""
            self.ecran(*ecrans[chemin](), erreur=message)

        def do_POST(self):
            a.vu = time.monotonic()
            taille = self.headers.get("Content-Length", "")
            if not self.autorise() or not taille.isdigit() or int(taille) > 4_000_000:
                return self.repondre(403, "Demande refusée.")
            champs = dict(urllib.parse.parse_qsl(self.rfile.read(int(taille)).decode("utf-8", "replace"), max_num_fields=20000))
            if not secrets.compare_digest(champs.get("jeton", "").encode(), a.jeton.encode()):
                return self.repondre(403, "Demande refusée : recharger la page.")
            if self.path == "/fermer":
                self.repondre(200, "<p>CryptoCarto est fermé. Cet onglet peut être fermé aussi.</p>")
                return threading.Thread(target=self.server.shutdown, daemon=True).start()
            if self.path == "/stop":
                if a.etat:
                    a.etat["arret"].set()
                return self.aller("/attente")
            actions = {"/accord": (a.donner_accord, "/"), "/recherche": (a.rechercher, "/recherche"),
                       "/liste": (a.enregistrer, "/liste"), "/analyse": (a.analyser, "/fin")}
            if self.path not in actions:
                return self.repondre(404, "Page inconnue.")
            action, retour = actions[self.path]
            try:
                self.aller(action(champs))
            except Erreur as e:
                a.message = str(e)
                self.aller(retour)

        def log_message(self, *_):
            pass

    return Page


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage : python3 inventaire.py cibles.txt")
    os.umask(0o077)  # la liste et le rapport décrivent les faiblesses du réseau : lisibles par ce compte seulement
    a = Assistant(sys.argv[1])
    serveur = ThreadingHTTPServer(("127.0.0.1", 0), fabriquer_page(a))
    serveur.daemon_threads = True

    def surveiller():
        while time.monotonic() - a.vu < ARRET or (a.etat and not a.etat["fini"]):
            time.sleep(30)
        serveur.shutdown()
    threading.Thread(target=surveiller, daemon=True).start()
    adresse = f"http://127.0.0.1:{serveur.server_port}/ouvrir?{a.cle}"
    print(f"Page ouverte dans le navigateur. Sinon, ouvrir cette adresse sur cette machine :\n{adresse}", flush=True)
    webbrowser.open(adresse)
    try:
        serveur.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
