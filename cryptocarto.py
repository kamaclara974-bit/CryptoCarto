#!/usr/bin/env python3
"""
CryptoCarto - version 1.8
Inventaire cryptographique (CBOM) d'un réseau, orienté post-quantique.

Auteur : Kami
Usage  : python3 cryptocarto.py cibles.txt

À utiliser uniquement sur des machines que tu administres.
Dépendances : Python 3, OpenSSL 3.5 ou plus (Debian 13), client OpenSSH.
"""

import datetime
import html
import json
import re
import ssl
import subprocess
import sys
import uuid

# Groupes d'échange de clés TLS post-quantiques (hybrides) connus
GROUPES_PQ = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM")

# Échanges de clés SSH post-quantiques (hybrides) connus
KEX_SSH_PQ = ("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")

# Signatures post-quantiques : la clé du certificat ET la signature de l'autorité doivent en faire partie
SIGNATURES_PQ = ("ml-dsa", "mldsa", "slh-dsa")

DELAI = 10  # secondes avant d'abandonner une connexion

VERSION = "1.8"

# Seuils d'alerte des certificats. On prend le plus petit des deux : un nombre de jours fixe,
# ou une part de la durée de vie. Un certificat de 47 jours n'est donc pas en alerte trop tôt.
ALERTE_JOURS, ALERTE_PART = 30, 1 / 3     # « À renouveler »
URGENT_JOURS, URGENT_PART = 7, 1 / 10     # « Urgent »


# ----------------------------------------------------------------------
# Lecture du fichier de cibles
# ----------------------------------------------------------------------
def lire_cibles(chemin):
    """Chaque ligne : type hôte port   (ex. : tls 10.10.10.1 443)."""
    cibles = []
    with open(chemin, encoding="utf-8") as f:
        for numero, ligne in enumerate(f, 1):
            ligne = ligne.strip()
            if not ligne or ligne.startswith("#"):
                continue
            morceaux = ligne.split()
            if len(morceaux) != 3 or morceaux[0] not in ("tls", "ssh"):
                print(f"Ligne {numero} ignorée (format attendu : tls|ssh hôte port) : {ligne}")
                continue
            cibles.append({"type": morceaux[0], "hote": morceaux[1], "port": int(morceaux[2])})
    return cibles


def lancer(commande, entree=""):
    """Lance une commande système et renvoie sa sortie (stdout + stderr)."""
    try:
        r = subprocess.run(commande, input=entree, capture_output=True, text=True, timeout=DELAI)
        return r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return "ERREUR: délai dépassé"
    except FileNotFoundError:
        return f"ERREUR: commande introuvable ({commande[0]})"


# ----------------------------------------------------------------------
# Analyse TLS
# ----------------------------------------------------------------------
def tester_tls(hote, port, groupes):
    """Négocie une connexion TLS en proposant les groupes donnés."""
    commande = ["openssl", "s_client", "-connect", f"{hote}:{port}",
                "-servername", hote, "-brief", "-groups", groupes]
    return lancer(commande)


def versions_obsoletes_acceptees(hote, port):
    """Se présente comme un vieux client (TLS 1.0, puis TLS 1.1) et regarde si le serveur accepte.
    SECLEVEL=0 est nécessaire : sans lui, OpenSSL 3 refuse lui-même ces vieilles versions."""
    acceptees = []
    for option, nom in (("-tls1", "TLSv1"), ("-tls1_1", "TLSv1.1")):
        sortie = lancer(["openssl", "s_client", "-connect", f"{hote}:{port}", "-servername", hote,
                         "-brief", option, "-cipher", "DEFAULT:@SECLEVEL=0"])
        version = chercher(r"Protocol version:\s*(.+)$", sortie)
        if version == nom:
            acceptees.append(nom)
    return acceptees


def chercher(motif, texte):
    m = re.search(motif, texte, re.MULTILINE)
    return m.group(1).strip() if m else None


def lire_date(texte):
    """Transforme une date OpenSSL (ex. : Jan 17 18:27:07 2028 GMT) en date Python, en UTC."""
    try:
        return datetime.datetime.strptime(texte or "", "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def date_fr(iso):
    """2028-01-17T18:27:07+00:00 devient 17/01/2028."""
    return datetime.datetime.fromisoformat(iso).strftime("%d/%m/%Y") if iso else "inconnue"


def dans_jours(jours):
    return "dans moins de 24 heures" if jours < 1 else f"dans {jours} jour{'s' if jours > 1 else ''}"


def etat_certificat(debut, fin, maintenant):
    """Renvoie l'état du certificat selon le temps qu'il lui reste."""
    un_jour = 86400
    reste = (fin - maintenant).total_seconds() / un_jour
    if reste < 0:
        return "EXPIRÉ"
    if debut and maintenant < debut:
        return "PAS ENCORE VALIDE"
    duree = (fin - debut).total_seconds() / un_jour if debut else 365
    if reste < min(URGENT_JOURS, duree * URGENT_PART):
        return "URGENT"
    if reste < min(ALERTE_JOURS, duree * ALERTE_PART):
        return "À RENOUVELER"
    return "VALIDE"


def est_signature_pq(algo):
    return any(s in (algo or "").lower() for s in SIGNATURES_PQ)


def certificat_post_quantique(cert):
    """Vrai si la clé du serveur et la signature de l'autorité sont toutes les deux post-quantiques.
    Une seule des deux ne suffit pas : l'autre resterait falsifiable par un ordinateur quantique."""
    return est_signature_pq(cert.get("algo_cle")) and est_signature_pq(cert.get("algo_signature"))


def analyser_certificat(hote, port):
    """Récupère le certificat du serveur et le décode avec OpenSSL."""
    try:
        pem = ssl.get_server_certificate((hote, port), timeout=DELAI)
    except Exception as e:
        return {"erreur": str(e)}
    texte = lancer(["openssl", "x509", "-noout", "-text", "-subject", "-issuer", "-startdate", "-enddate"], pem)
    debut = lire_date(chercher(r"^notBefore=(.+)$", texte))
    fin = lire_date(chercher(r"^notAfter=(.+)$", texte))
    if not fin:
        return {"erreur": "date de fin du certificat illisible"}
    maintenant = datetime.datetime.now(datetime.timezone.utc)
    return {
        "sujet": chercher(r"^subject=(.+)$", texte),
        "emetteur": chercher(r"^issuer=(.+)$", texte),
        "debut": debut.isoformat() if debut else None,
        "expiration": fin.isoformat(),
        "jours_restants": int((fin - maintenant).total_seconds() / 86400),
        "etat": etat_certificat(debut, fin, maintenant),
        "algo_cle": chercher(r"Public Key Algorithm:\s*(.+)$", texte),
        "taille_cle": chercher(r"Public-Key:\s*\((\d+) bit\)", texte),
        "algo_signature": chercher(r"Signature Algorithm:\s*(.+)$", texte),
    }


def analyser_tls(hote, port):
    resultat = {"type": "tls", "hote": hote, "port": port, "constats": []}

    # 1. On propose d'abord tous les échanges post-quantiques, puis du classique en secours.
    #    Si le serveur choisit le classique, c'est donc qu'il n'en accepte aucun autre.
    sortie = tester_tls(hote, port, "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:P-256:P-384")
    if "ERREUR" in sortie or "Protocol version" not in sortie:
        # OpenSSL trop ancien (pas de ML-KEM) ou serveur injoignable : on réessaie en classique
        sortie = tester_tls(hote, port, "X25519:P-256:P-384")
        resultat["pq_non_teste"] = True
        resultat["note"] = "Test post-quantique impossible depuis cette machine (OpenSSL < 3.5 ?)"
    if "Protocol version" not in sortie:
        resultat["erreur"] = "Connexion TLS impossible"
        return resultat

    resultat["version_tls"] = chercher(r"Protocol version:\s*(.+)$", sortie)
    resultat["suite"] = chercher(r"Ciphersuite:\s*(.+)$", sortie)
    resultat["groupe"] = (chercher(r"Negotiated TLS1\.3 group:\s*(.+)$", sortie)
                          or chercher(r"(?:Server|Peer) Temp Key:\s*([^,\n]+)", sortie))
    resultat["certificat"] = analyser_certificat(hote, port)
    resultat["versions_obsoletes"] = versions_obsoletes_acceptees(hote, port)

    # 2. Évaluation
    groupe = resultat["groupe"] or ""
    if any(g.lower() in groupe.lower() for g in GROUPES_PQ):
        resultat["constats"].append(("OK", "Échange de clés hybride post-quantique (" + groupe + ")."))
    else:
        resultat["constats"].append(("ÉLEVÉ", "Échange de clés classique (" + (groupe or "inconnu") +
                                     ") : exposé au risque « récolter maintenant, déchiffrer plus tard ». "
                                     "Activer X25519MLKEM768 (OpenSSL 3.5+, nginx/Apache récents)."))

    version = resultat["version_tls"] or ""
    if version in ("TLSv1", "TLSv1.1", "SSLv3"):
        resultat["constats"].append(("CRITIQUE", f"Version {version} obsolète : passer en TLS 1.2 minimum, idéalement 1.3."))
    elif version == "TLSv1.2":
        resultat["constats"].append(("MOYEN", "TLS 1.2 : les groupes post-quantiques demandent TLS 1.3."))

    if resultat["versions_obsoletes"]:
        resultat["constats"].append(("ÉLEVÉ", "Le serveur accepte encore " + ", ".join(resultat["versions_obsoletes"]) +
                                     " : un attaquant peut forcer un repli vers ces versions abandonnées. "
                                     "Les désactiver et n'autoriser que TLS 1.2 et 1.3."))

    cert = resultat["certificat"]
    if "erreur" not in cert:
        signature = (cert.get("algo_signature") or "").lower()
        if "sha1" in signature or "md5" in signature:
            resultat["constats"].append(("CRITIQUE", "Certificat signé avec " + cert["algo_signature"] +
                                         " : algorithme de hachage cassé, une signature peut être falsifiée. "
                                         "Réémettre le certificat en SHA-256 minimum."))
        algo = (cert.get("algo_cle") or "").lower()
        taille = int(cert["taille_cle"]) if cert.get("taille_cle") else None
        if "rsa" in algo and taille and taille < 2048:
            resultat["constats"].append(("CRITIQUE", f"Clé RSA de {taille} bits : trop faible dès aujourd'hui."))
        detail = f"clé {cert.get('algo_cle') or '?'}, signature {cert.get('algo_signature') or '?'}"
        if certificat_post_quantique(cert):
            resultat["constats"].append(("OK", f"Certificat post-quantique ({detail})."))
        else:
            debut = "Certificat en partie classique" if est_signature_pq(cert.get("algo_cle")) \
                or est_signature_pq(cert.get("algo_signature")) else "Certificat classique"
            resultat["constats"].append(("FAIBLE", f"{debut} ({detail})"
                                         " : vulnérable au quantique à terme. Prévoir la migration vers ML-DSA "
                                         "quand l'écosystème le permettra (crypto-agilité)."))
        jours, etat = cert["jours_restants"], cert["etat"]
        if etat == "EXPIRÉ":
            resultat["constats"].append(("CRITIQUE", f"Certificat expiré depuis le {date_fr(cert['expiration'])}."))
        elif etat == "PAS ENCORE VALIDE":
            resultat["constats"].append(("ÉLEVÉ", f"Certificat pas encore valide : il commence le {date_fr(cert['debut'])}."))
        elif etat == "URGENT":
            resultat["constats"].append(("ÉLEVÉ", f"Certificat à renouveler en urgence : il expire {dans_jours(jours)}."))
        elif etat == "À RENOUVELER":
            resultat["constats"].append(("MOYEN", f"Certificat à renouveler : il expire {dans_jours(jours)}."))
    else:
        resultat["constats"].append(("MOYEN", "Certificat non lu : sa date de fin n'est pas surveillée (" +
                                     cert["erreur"] + ")."))
    return resultat


# ----------------------------------------------------------------------
# Analyse SSH
# ----------------------------------------------------------------------
def algos_serveur_ssh(hote, port):
    """Lit les listes d'algorithmes annoncées par le serveur (son message KEXINIT).
    « ssh -vv » affiche la liste du serveur après la ligne « peer server KEXINIT proposal »."""
    sortie = lancer(["ssh", "-vv", "-p", str(port), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                     "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5",
                     f"cryptocarto@{hote}", "exit"])
    if "peer server KEXINIT proposal" not in sortie:
        return [], []
    partie_serveur = sortie.split("peer server KEXINIT proposal", 1)[1]
    kex = chercher(r"KEX algorithms:\s*(.+)$", partie_serveur) or ""
    cles = chercher(r"host key algorithms:\s*(.+)$", partie_serveur) or ""
    return [a for a in kex.split(",") if a], [a for a in cles.split(",") if a]


def tailles_cles_ssh(sortie_keyscan):
    """Donne la taille de chaque clé d'hôte, avec « ssh-keygen -l » (ex. : 1024 bits pour RSA)."""
    lignes = "\n".join(l for l in sortie_keyscan.splitlines() if l and not l.startswith("#"))
    empreintes = lancer(["ssh-keygen", "-l", "-f", "-"], lignes + "\n")
    tailles = {}
    for taille, type_cle in re.findall(r"^(\d+)\s+\S+\s+.*\((\w+)\)\s*$", empreintes, re.MULTILINE):
        tailles[type_cle] = int(taille)
    return tailles


def analyser_ssh(hote, port):
    resultat = {"type": "ssh", "hote": hote, "port": port, "constats": []}

    # 1. Type et taille des clés d'hôte du serveur
    sortie = lancer(["ssh-keyscan", "-T", "5", "-p", str(port), hote])
    cles = sorted(set(re.findall(r"^\S+\s+(ssh-\S+|ecdsa-\S+)", sortie, re.MULTILINE)))
    resultat["cles_hote"] = cles
    if not cles:
        resultat["erreur"] = "Serveur SSH injoignable"
        return resultat
    resultat["tailles_cles"] = tailles_cles_ssh(sortie)

    # 2. Listes complètes annoncées par le serveur (ce qu'on lit dans Wireshark, message KEXINIT)
    kex_serveur, signatures_serveur = algos_serveur_ssh(hote, port)
    resultat["kex_serveur"] = kex_serveur
    resultat["signatures_serveur"] = signatures_serveur

    # 3. Le serveur accepte-t-il un échange de clés post-quantique ?
    #    Sa propre liste fait foi. Sans elle (connexion coupée, par exemple), on ne conclut pas.
    kex_ok = [k for k in KEX_SSH_PQ if k in kex_serveur]
    resultat["kex_pq"] = kex_ok
    resultat["pq_non_teste"] = not kex_serveur

    # 4. Évaluation
    if kex_ok:
        resultat["constats"].append(("OK", "Échange de clés post-quantique accepté : " + ", ".join(kex_ok) + "."))
    elif not kex_serveur:
        resultat["constats"].append(("MOYEN", "Échange de clés non testé : le serveur n'a pas donné sa liste "
                                     "d'algorithmes. Relancer l'analyse."))
    else:
        resultat["constats"].append(("ÉLEVÉ", "Aucun échange de clés post-quantique : mettre à jour OpenSSH "
                                     "(9.9+ pour mlkem768x25519-sha256)."))

    kex_sha1 = [k for k in kex_serveur if k.endswith("-sha1")]
    if kex_sha1:
        resultat["constats"].append(("ÉLEVÉ", "Échange de clés avec SHA-1 encore accepté (" + ", ".join(kex_sha1) +
                                     ") : SHA-1 est cassé. Le retirer de KexAlgorithms dans sshd_config."))
    if "ssh-rsa" in signatures_serveur:
        resultat["constats"].append(("ÉLEVÉ", "Signature « ssh-rsa » (RSA avec SHA-1) encore acceptée : "
                                     "la retirer de HostKeyAlgorithms et garder rsa-sha2-256/512 ou ed25519."))
    if not kex_serveur:
        resultat["note"] = "Listes d'algorithmes du serveur non lues (ssh -vv sans réponse)."

    taille_rsa = resultat["tailles_cles"].get("RSA")
    if taille_rsa and taille_rsa < 2048:
        resultat["constats"].append(("CRITIQUE", f"Clé d'hôte RSA de {taille_rsa} bits : trop faible dès aujourd'hui. "
                                     "Régénérer une clé ed25519 (ou RSA 3072 minimum)."))
    if any(c == "ssh-rsa" for c in cles) or any(c == "ssh-dss" for c in cles):
        resultat["constats"].append(("FAIBLE", "Clé d'hôte RSA/DSA : préférer ed25519 en attendant les signatures post-quantiques."))
    return resultat


# ----------------------------------------------------------------------
# Production de la CBOM (format CycloneDX 1.6)
# ----------------------------------------------------------------------
def produire_cbom(resultats):
    composants = []
    for r in resultats:
        ref = f"{r['type']}-{r['hote']}-{r['port']}"
        proprietes = [{"name": "cryptocarto:constat", "value": f"{niv} - {txt}"} for niv, txt in r["constats"]]
        if r["type"] == "tls":
            composant = {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": f"TLS {r['hote']}:{r['port']}",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {
                        "type": "tls",
                        "version": (r.get("version_tls") or "").replace("TLSv", ""),
                        "cipherSuites": [{"name": r.get("suite") or ""}],
                    },
                },
                "properties": proprietes + [
                    {"name": "cryptocarto:groupe", "value": r.get("groupe") or ""},
                    {"name": "cryptocarto:versions_obsoletes", "value": ", ".join(r.get("versions_obsoletes", []))},
                ],
            }
            composants.append(composant)
            cert = r.get("certificat", {})
            if cert and "erreur" not in cert:
                composants.append({
                    "type": "cryptographic-asset",
                    "bom-ref": ref + "-certificat",
                    "name": f"Certificat {r['hote']}:{r['port']}",
                    "cryptoProperties": {
                        "assetType": "certificate",
                        "certificateProperties": {
                            "subjectName": cert.get("sujet") or "",
                            "issuerName": cert.get("emetteur") or "",
                            "notValidBefore": cert.get("debut") or "",
                            "notValidAfter": cert.get("expiration") or "",
                            "certificateFormat": "X.509",
                        },
                    },
                    "properties": [
                        {"name": "cryptocarto:algo_cle", "value": cert.get("algo_cle") or ""},
                        {"name": "cryptocarto:taille_cle", "value": cert.get("taille_cle") or ""},
                        {"name": "cryptocarto:algo_signature", "value": cert.get("algo_signature") or ""},
                    ],
                })
        else:
            composants.append({
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": f"SSH {r['hote']}:{r['port']}",
                "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "ssh"}},
                "properties": proprietes + [
                    {"name": "cryptocarto:cles_hote", "value": ", ".join(r.get("cles_hote", []))},
                    {"name": "cryptocarto:kex_pq", "value": ", ".join(r.get("kex_pq", []))},
                    {"name": "cryptocarto:kex_serveur", "value": ", ".join(r.get("kex_serveur", []))},
                    {"name": "cryptocarto:signatures_serveur", "value": ", ".join(r.get("signatures_serveur", []))},
                    {"name": "cryptocarto:tailles_cles", "value": ", ".join(f"{t} {b}" for t, b in r.get("tailles_cles", {}).items())},
                ],
            })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "tools": {"components": [{"type": "application", "name": "CryptoCarto", "version": VERSION}]},
        },
        "components": composants,
    }


# ----------------------------------------------------------------------
# Échéances des certificats
# ----------------------------------------------------------------------
COULEURS_ETAT = {"EXPIRÉ": "#9b1c1c", "URGENT": "#b4531a", "PAS ENCORE VALIDE": "#b4531a",
                 "À RENOUVELER": "#8a6d12", "VALIDE": "#2f6f4f"}


def certificats_tries(resultats):
    """Tous les certificats lus, celui qui expire en premier en haut."""
    lus = [r for r in resultats if r.get("certificat") and "erreur" not in r["certificat"]]
    return sorted(lus, key=lambda r: r["certificat"]["expiration"])


def etat_service(r):
    """État d'un service pour la supervision. Il ne parle que du certificat ; la note résume le reste.
    Un service qu'on n'a pas pu contrôler est « NON VÉRIFIÉ », jamais sain.
    SSH n'utilise pas de certificat ici : « SANS CERTIFICAT » veut dire joignable, mais rien à surveiller."""
    if "erreur" in r:
        return "NON VÉRIFIÉ"
    if r["type"] == "ssh":
        return "SANS CERTIFICAT"
    return r["certificat"].get("etat", "NON VÉRIFIÉ")


def pire_constat(r):
    """Niveau du constat le plus grave du service, tous constats confondus : certificat, versions,
    algorithmes et préparation post-quantique, comme dans le rapport. None si rien n'a été mesuré."""
    return min((n for n, _ in r["constats"]), key=NIVEAUX.index, default=None)


def post_quantique(r):
    """OUI ou NON : le service accepte-t-il un échange de clés post-quantique (ML-KEM, ou sntrup761 en SSH) ?
    None si on n'a pas pu le tester : une absence de réponse n'est pas un « non »."""
    if "erreur" in r or r.get("pq_non_teste"):
        return None
    return "OUI" if echange_post_quantique(r) else "NON"


def lister_services(resultats):
    """Tous les services testés, sains compris, dans l'ordre du fichier de cibles.
    Chaque ligne a les mêmes champs (null si l'information n'existe pas), pour être rangée dans une table.
    La note est null si le service est injoignable : sans mesure, elle vaudrait 100 à tort."""
    services = []
    for r in resultats:
        cert = r.get("certificat", {})
        services.append({"service": f"{r['hote']}:{r['port']}", "type": r["type"], "etat": etat_service(r),
                         "note": None if "erreur" in r else note_service(r),
                         "expire_le": cert.get("expiration"), "jours_restants": cert.get("jours_restants"),
                         "raison": r.get("erreur") or cert.get("erreur"), "pire_constat": pire_constat(r),
                         "post_quantique": post_quantique(r)})
    return services


def produire_alertes(resultats):
    """Certificats à traiter, puis état de tous les services testés, pour un outil comme n8n."""
    alertes = []
    for r in certificats_tries(resultats):
        c = r["certificat"]
        if c["etat"] != "VALIDE":
            alertes.append({"service": f"{r['hote']}:{r['port']}", "etat": c["etat"], "sujet": c["sujet"],
                            "expire_le": c["expiration"], "jours_restants": c["jours_restants"]})
    non_lus = [{"service": f"{r['hote']}:{r['port']}", "raison": r.get("erreur") or r["certificat"]["erreur"]}
               for r in resultats if r["type"] == "tls" and ("erreur" in r or "erreur" in r.get("certificat", {}))]
    return {"date": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "nombre_alertes": len(alertes), "alertes": alertes, "non_verifies": non_lus,
            "services": lister_services(resultats)}


def section_echeances(resultats):
    e, lignes = html.escape, []
    for r in certificats_tries(resultats):
        c = r["certificat"]
        j = c["jours_restants"]
        reste = "expiré" if c["etat"] == "EXPIRÉ" else "moins de 24 h" if j < 1 else f"{j} j"
        lignes.append(f'<tr><td><strong>{e(r["hote"])}:{r["port"]}</strong><br><span class="aide">{e(c["sujet"] or "")}</span></td>'
                      f'<td>{e(c["emetteur"] or "")}</td><td>{date_fr(c["expiration"])}</td><td><strong>{reste}</strong></td>'
                      f'<td><span class="niv" style="background:{COULEURS_ETAT[c["etat"]]}">{c["etat"]}</span></td></tr>')
    non_lus = produire_alertes(resultats)["non_verifies"]
    for n in non_lus:
        lignes.append(f'<tr><td><strong>{e(n["service"])}</strong></td><td colspan="3">{e(n["raison"])}</td>'
                      f'<td><span class="niv" style="background:#4a5568">NON VÉRIFIÉ</span></td></tr>')
    if not lignes:
        return '<p class="aide">Aucun service TLS dans cette analyse.</p>'
    return ('<div class="defile"><table class="echeances"><thead><tr><th>Service</th><th>Émetteur</th><th>Expire le</th>'
            f'<th>Reste</th><th>État</th></tr></thead><tbody>{"".join(lignes)}</tbody></table></div>')


# ----------------------------------------------------------------------
# Rapport HTML : tableau de bord autonome (aucune ressource externe, fonctionne hors ligne)
# ----------------------------------------------------------------------
NIVEAUX = ["CRITIQUE", "ÉLEVÉ", "MOYEN", "FAIBLE", "OK"]
COULEURS = {"CRITIQUE": "#9b1c1c", "ÉLEVÉ": "#b4531a", "MOYEN": "#8a6d12", "FAIBLE": "#4a5568", "OK": "#2f6f4f"}
POIDS = {"CRITIQUE": 25, "ÉLEVÉ": 10, "MOYEN": 5, "FAIBLE": 1, "OK": 0}

# Pictogrammes en SVG intégré (pas de fichier ni de lien externe)
ICONES = {
    "tls": '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" '
           'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/>'
           '<path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
    "ssh": '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" '
           'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="4" width="20" height="16" rx="2"/>'
           '<polyline points="6 10 9 13 6 16"/><line x1="12" y1="16" x2="17" y2="16"/></svg>',
    "bouclier": '<svg viewBox="0 0 24 24" width="28" height="28" fill="none" stroke="currentColor" stroke-width="2" '
                'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
}


def calculer_note(resultats):
    """Note de 0 à 100. Chaque service part de 100 et perd des points selon ses constats
    (CRITIQUE 25, ÉLEVÉ 10, MOYEN 5, FAIBLE 1). La note globale est la moyenne des services,
    pour qu'un grand réseau ne soit pas pénalisé juste parce qu'il a plus de machines."""
    notes = [max(0, 100 - sum(POIDS[n] for n, _ in r.get("constats", [])))
             for r in resultats if "erreur" not in r]
    note = round(sum(notes) / len(notes)) if notes else 0
    lettre = "A" if note >= 90 else "B" if note >= 75 else "C" if note >= 50 else "D" if note >= 25 else "E"
    return note, lettre


def note_service(r):
    return max(0, 100 - sum(POIDS[n] for n, _ in r.get("constats", [])))


def echange_post_quantique(r):
    """Ne concerne que l'échange de clés (confidentialité), pas le certificat (identité du serveur)."""
    if r["type"] == "tls":
        return any(g.lower() in (r.get("groupe") or "").lower() for g in GROUPES_PQ)
    return bool(r.get("kex_pq"))


def a_crypto_faible(r):
    """Clé trop courte ou SHA-1 quelque part (certificat, échange de clés, signature SSH)."""
    if r["type"] == "tls":
        c = r.get("certificat", {})
        taille = int(c["taille_cle"]) if c.get("taille_cle") else 9999
        sig = (c.get("algo_signature") or "").lower()
        return ("rsa" in (c.get("algo_cle") or "").lower() and taille < 2048) or "sha1" in sig or "md5" in sig
    taille_rsa = r.get("tailles_cles", {}).get("RSA", 9999)
    return taille_rsa < 2048 or any(k.endswith("-sha1") for k in r.get("kex_serveur", [])) \
        or "ssh-rsa" in r.get("signatures_serveur", [])


def donut(segments, texte_centre, sous_texte):
    """Graphique en anneau (« assiette ») en SVG pur. segments = [(libellé, valeur, couleur), ...]."""
    total = sum(v for _, v, _ in segments) or 1
    rayon, circ = 60, 2 * 3.14159265 * 60
    arcs, decalage = [], 0.0
    for _, valeur, couleur in segments:
        if valeur <= 0:
            continue
        longueur = circ * valeur / total
        arcs.append(f'<circle r="{rayon}" cx="80" cy="80" fill="none" stroke="{couleur}" stroke-width="26" '
                    f'stroke-dasharray="{longueur:.2f} {circ - longueur:.2f}" stroke-dashoffset="{-decalage:.2f}" '
                    f'transform="rotate(-90 80 80)"/>')
        decalage += longueur
    if not arcs:
        arcs.append(f'<circle r="{rayon}" cx="80" cy="80" fill="none" stroke="#ddd8cc" stroke-width="26"/>')
    legende = "".join(f'<li><span class="pastille" style="background:{c}"></span>{html.escape(l)} '
                      f'<strong>{v}</strong></li>' for l, v, c in segments)
    return (f'<div class="donut"><svg viewBox="0 0 160 160" width="170" height="170" role="img" '
            f'aria-label="{html.escape(texte_centre)} {html.escape(sous_texte)}">'
            f'<circle r="{rayon}" cx="80" cy="80" fill="none" stroke="#eeeae0" stroke-width="26"/>{"".join(arcs)}'
            f'<text x="80" y="80" text-anchor="middle" font-size="26" font-weight="800" fill="#1f2933">{html.escape(texte_centre)}</text>'
            f'<text x="80" y="100" text-anchor="middle" font-size="11" fill="#4a5260">{html.escape(sous_texte)}</text>'
            f'</svg><ul class="legende">{legende}</ul></div>')


ICONES_KPI = {
    "serveur": '<path d="M4 4h16v6H4zM4 14h16v6H4z"/><line x1="8" y1="7" x2="8" y2="7"/><line x1="8" y1="17" x2="8" y2="17"/>',
    "alerte": '<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12" y2="17"/>',
    "atome": '<circle cx="12" cy="12" r="1.5"/><ellipse cx="12" cy="12" rx="10" ry="4"/><ellipse cx="12" cy="12" rx="10" ry="4" transform="rotate(60 12 12)"/><ellipse cx="12" cy="12" rx="10" ry="4" transform="rotate(120 12 12)"/>',
    "cle": '<circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 9.3-9.3M17 6l3 3M15 8l2 2"/>',
    "horloge": '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
    "certificat": '<circle cx="12" cy="8" r="6"/><polyline points="8.5 13 7 22 12 19 17 22 15.5 13"/>',
    "histoire": '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><polyline points="3 3 3 8 8 8"/>',
}


def tuile_kpi(valeur, libelle, couleur, icone):
    svg = (f'<svg viewBox="0 0 24 24" width="40" height="40" fill="none" stroke="currentColor" stroke-width="1.8" '
           f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{ICONES_KPI[icone]}</svg>')
    return (f'<div class="kpi" style="background:{couleur}"><div><span class="kpi-val">{html.escape(str(valeur))}</span>'
            f'<span class="kpi-lib">{html.escape(libelle)}</span></div>{svg}</div>')


def tableau_de_bord(resultats, compteurs):
    ok = [r for r in resultats if "erreur" not in r]
    n = len(ok)
    pq = sum(1 for r in ok if echange_post_quantique(r))
    # Les certificats sont comptés à part : ils n'existent que pour TLS, et seuls ceux qu'on a pu lire comptent
    certs = [r["certificat"] for r in certificats_tries(ok)]
    nc, cert_pq = len(certs), sum(1 for c in certs if certificat_post_quantique(c))
    certs_non_lus = sum(1 for r in ok if r["type"] == "tls") - nc
    faibles = sum(1 for r in ok if a_crypto_faible(r))
    obsoletes = sum(1 for r in ok if r.get("versions_obsoletes"))
    expirent = sum(1 for r in certificats_tries(ok) if r["certificat"]["etat"] != "VALIDE")
    kpis = "".join([
        tuile_kpi(n, "Services analysés", "#1f4e79", "serveur"),
        tuile_kpi(compteurs["CRITIQUE"], "Problèmes critiques", "#9b1c1c", "alerte"),
        tuile_kpi(f"{pq}/{n}", "Échanges de clés post-quantiques", "#2f6f4f", "atome"),
        tuile_kpi(f"{cert_pq}/{nc}", "Certificats post-quantiques", "#4d5f8a", "certificat"),
        tuile_kpi(faibles, "Crypto faible (SHA-1, clé courte)", "#b4531a", "cle"),
        tuile_kpi(obsoletes, "Versions TLS obsolètes", "#7a4b2a", "histoire"),
        tuile_kpi(expirent, "Certificats à traiter", "#4a5568", "horloge"),
    ])
    total_constats = sum(compteurs.values())
    d1 = donut([(niv, compteurs[niv], COULEURS[niv]) for niv in NIVEAUX], str(total_constats), "constats")
    pct = round(100 * pq / n) if n else 0
    d2 = donut([("Post-quantique", pq, "#2f6f4f"), ("Classique", n - pq, "#b4531a")], f"{pct} %", "des services")
    pct_cert = f"{round(100 * cert_pq / nc)} %" if nc else "–"
    segments_cert = [("Post-quantique", cert_pq, "#2f6f4f"), ("Classique", nc - cert_pq, "#b4531a")]
    if certs_non_lus:
        segments_cert.append(("Non lus", certs_non_lus, "#9aa3ae"))
    d4 = donut(segments_cert, pct_cert, "des certificats")
    d3 = donut([("TLS", sum(1 for r in ok if r["type"] == "tls"), "#1f4e79"),
                ("SSH", sum(1 for r in ok if r["type"] == "ssh"), "#8a6d12"),
                ("Injoignables", len(resultats) - n, "#9aa3ae")], str(len(resultats)), "services")
    barres = []
    for r in ok:
        note = note_service(r)
        couleur = "#2f6f4f" if note >= 75 else "#8a6d12" if note >= 50 else "#b4531a" if note >= 25 else "#9b1c1c"
        barres.append(f'<div class="barre"><span class="barre-lib">{html.escape(r["type"].upper())} {html.escape(r["hote"])}:{r["port"]}</span>'
                      f'<span class="barre-fond"><span class="barre-plein" style="width:{max(note, 2)}%;background:{couleur}"></span></span>'
                      f'<span class="barre-val">{note}</span></div>')
    return (f'<div class="kpis">{kpis}</div>'
            f'<div class="widgets"><section class="widget"><h3>Constats par gravité</h3>{d1}</section>'
            f'<section class="widget"><h3>Échange de clés post-quantique</h3>{d2}</section>'
            f'<section class="widget"><h3>Certificats post-quantiques</h3>{d4}</section>'
            f'<section class="widget"><h3>Services par protocole</h3>{d3}</section></div>'
            f'<p class="aide">L\'échange de clés post-quantique protège les données enregistrées aujourd\'hui contre un déchiffrement futur. '
            f'Le certificat prouve l\'identité du serveur. Un service TLS n\'est entièrement prêt que si les deux sont post-quantiques.</p>'
            f'<section class="widget large"><h3>Note par service (sur 100)</h3>{"".join(barres)}</section>')


def produire_rapport(resultats, chemin):
    e = html.escape
    compteurs = {n: 0 for n in NIVEAUX}
    for r in resultats:
        for n, _ in r.get("constats", []):
            compteurs[n] += 1
    note, lettre = calculer_note(resultats)
    couleur_note = {"A": "#2f6f4f", "B": "#4d7a3a", "C": "#8a6d12", "D": "#b4531a", "E": "#9b1c1c"}[lettre]

    # Compteurs cliquables (ils servent aussi de filtres)
    tuiles = "".join(
        f'<button class="tuile" data-filtre="{n}" style="border-top:5px solid {COULEURS[n]}">'
        f'<span class="nombre">{compteurs[n]}</span><span class="libelle">{n}</span></button>'
        for n in NIVEAUX)

    # Plan d'action : tous les problèmes, du plus grave au moins grave
    actions = []
    for niveau in NIVEAUX[:-1]:
        for r in resultats:
            for n, texte in r.get("constats", []):
                if n == niveau:
                    actions.append(
                        f'<li data-niv="{n}"><span class="niv" style="background:{COULEURS[n]}">{n}</span> '
                        f'<strong>{e(r["type"].upper())} {e(r["hote"])}:{r["port"]}</strong> : {e(texte)}</li>')
    plan = "".join(actions) or "<li>Aucune action nécessaire.</li>"

    # Une carte par service analysé
    cartes = []
    for r in resultats:
        titre = f'{ICONES.get(r["type"], "")}<span>{e(r["type"].upper())} — {e(r["hote"])}:{r["port"]}</span>'
        if "erreur" in r:
            cartes.append(f'<article class="carte" data-pire="ERREUR"><h3>{titre}</h3>'
                          f'<p class="err">{e(r["erreur"])}</p></article>')
            continue
        details = []
        if r["type"] == "tls":
            c = r.get("certificat", {})
            taille = f' {c["taille_cle"]} bits' if c.get("taille_cle") else ""
            details += [("Version", r.get("version_tls")), ("Suite", r.get("suite")),
                        ("Échange de clés", r.get("groupe")),
                        ("Certificat", f'{c.get("algo_cle") or "non lu"}{taille}'),
                        ("Signature", c.get("algo_signature")), ("Expiration", f'{date_fr(c.get("expiration"))} ({c.get("etat", "non lu")})'),
                        ("Versions obsolètes", ", ".join(r.get("versions_obsoletes", [])) or "aucune")]
        else:
            tailles = r.get("tailles_cles", {})
            details += [("Clés d'hôte", ", ".join(f"{t} {b} bits" for t, b in tailles.items())
                         or ", ".join(r.get("cles_hote", []))),
                        ("Échanges de clés", ", ".join(r.get("kex_serveur", [])) or "non lus"),
                        ("Signatures", ", ".join(r.get("signatures_serveur", [])) or "non lues"),
                        ("Échange post-quantique", ", ".join(r.get("kex_pq", [])) or "aucun")]
        if r.get("note"):
            details.append(("Remarque", r["note"]))
        dl = "".join(f"<dt>{e(k)}</dt><dd>{e(str(v))}</dd>" for k, v in details)
        constats = "".join(
            f'<li data-niv="{n}"><span class="niv" style="background:{COULEURS[n]}">{n}</span> {e(t)}</li>'
            for n, t in sorted(r["constats"], key=lambda x: NIVEAUX.index(x[0])))
        niveaux_carte = " ".join(sorted({n for n, _ in r["constats"]}))
        pire = min((NIVEAUX.index(n) for n, _ in r["constats"]), default=4)
        cartes.append(
            f'<article class="carte" data-niveaux="{niveaux_carte}" style="border-left:6px solid {COULEURS[NIVEAUX[pire]]}">'
            f'<h3>{titre}</h3><dl>{dl}</dl><ul class="constats">{constats}</ul></article>')

    date = datetime.datetime.now().strftime("%d/%m/%Y à %H:%M")
    page = f"""<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CryptoCarto - rapport du {date}</title><style>
*{{box-sizing:border-box}}
body{{font-family:system-ui,"Segoe UI",sans-serif;margin:0;color:#1f2933;background:#f4f3ef;line-height:1.45}}
main{{max-width:1040px;margin:0 auto;padding:24px}}
header{{display:flex;align-items:center;gap:20px;flex-wrap:wrap;background:#1f2a37;color:#fff;padding:24px;border-radius:10px}}
header h1{{margin:0;font-size:1.6em}} header p{{margin:4px 0 0;color:#c9d1da}}
.note{{margin-left:auto;display:flex;align-items:center;gap:14px;background:#fff;color:#1f2933;padding:12px 18px;border-radius:10px}}
.lettre{{font-size:2.4em;font-weight:800;color:#fff;width:64px;height:64px;border-radius:12px;display:flex;align-items:center;justify-content:center}}
.tuiles{{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px;margin:20px 0}}
.tuile{{background:#fff;border:1px solid #ddd8cc;border-radius:10px;padding:14px;cursor:pointer;font:inherit;text-align:left}}
.tuile.actif{{outline:3px solid #1f2a37}} .nombre{{display:block;font-size:2em;font-weight:800}} .libelle{{font-size:.85em;color:#4a5260;font-weight:600}}
h2{{display:flex;align-items:center;gap:10px;margin-top:32px}}
section.bloc{{background:#fff;border:1px solid #ddd8cc;border-radius:10px;padding:18px 22px}}
.cartes{{display:grid;grid-template-columns:repeat(auto-fit,minmax(440px,1fr));gap:16px}}
.carte{{background:#fff;border:1px solid #ddd8cc;border-radius:10px;padding:18px 20px}}
.carte h3{{display:flex;align-items:center;gap:10px;margin:0 0 12px}}
dl{{display:grid;grid-template-columns:max-content 1fr;gap:4px 14px;margin:0 0 12px;font-size:.92em}}
dt{{color:#4a5260;font-weight:600}} dd{{margin:0;word-break:break-word}}
ul.constats,ul.plan{{list-style:none;padding:0;margin:0}} ul.constats li,ul.plan li{{margin:.5em 0}}
.niv{{color:#fff;padding:2px 8px;border-radius:4px;font-size:.78em;font-weight:700;white-space:nowrap}}
.err{{color:#9b1c1c}} .cache{{display:none!important}}
.aide{{font-size:.85em;color:#4a5260}}
.kpis{{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:12px}}
.kpi{{grid-column:span 3}} .kpi:nth-child(n+5){{grid-column:span 4}}
.kpi{{color:#fff;border-radius:10px;padding:16px 18px;display:flex;align-items:center;justify-content:space-between;gap:10px}}
.kpi svg{{opacity:.85;flex:none}} .kpi-val{{display:block;font-size:2.1em;font-weight:800;line-height:1.1}} .kpi-lib{{font-size:.88em;font-weight:600}}
.widgets{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin-top:12px}}
.widget{{background:#fff;border:1px solid #ddd8cc;border-radius:10px;padding:14px 18px}} .widget.large{{margin-top:12px}}
.widget h3{{margin:0 0 8px;font-size:1em;color:#1f2a37}}
.donut{{display:flex;align-items:center;gap:12px;flex-wrap:wrap}} .legende{{list-style:none;padding:0;margin:0;font-size:.88em}}
.legende li{{margin:3px 0;display:flex;align-items:center;gap:6px}} .pastille{{width:12px;height:12px;border-radius:3px;display:inline-block}}
.barre{{display:grid;grid-template-columns:200px 1fr 40px;align-items:center;gap:10px;margin:6px 0;font-size:.9em}}
.barre-fond{{background:#eeeae0;border-radius:6px;height:14px;overflow:hidden}} .barre-plein{{display:block;height:100%;border-radius:6px}}
.barre-val{{font-weight:700;text-align:right}}
.defile{{overflow-x:auto}} .echeances{{width:100%;border-collapse:collapse;font-size:.92em}}
.echeances th{{text-align:left;color:#4a5260;border-bottom:2px solid #ddd8cc;padding:8px 10px}}
.echeances td{{border-bottom:1px solid #eeeae0;padding:8px 10px;vertical-align:top}}
footer{{margin:32px 0 8px;font-size:.85em;color:#4a5260}}
@media (max-width:900px){{.kpis,.widgets{{grid-template-columns:repeat(2,minmax(0,1fr))}} .kpi,.kpi:nth-child(n+5){{grid-column:auto}} .kpi:last-child{{grid-column:1/-1}}}}
@media (max-width:720px){{.kpis,.widgets{{grid-template-columns:minmax(0,1fr)}} .barre{{grid-template-columns:120px 1fr 34px}} .tuiles{{grid-template-columns:repeat(2,minmax(0,1fr))}} .cartes{{grid-template-columns:1fr}}}}
@media print{{body{{background:#fff}} .tuile{{cursor:default}} .aide{{display:none}} .carte,section.bloc{{break-inside:avoid}}
header{{-webkit-print-color-adjust:exact;print-color-adjust:exact}} .kpi,.pastille,.barre-plein,.niv,.lettre{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}}}
</style></head><body><main>
<header>{ICONES["bouclier"]}<div><h1>Inventaire cryptographique</h1>
<p>Analyse du {date} · {len(resultats)} service(s) · CryptoCarto {VERSION}</p></div>
<div class="note"><div class="lettre" style="background:{couleur_note}">{lettre}</div>
<div><strong>Note globale : {note}/100</strong><br><span class="aide">moyenne des services, chacun noté sur 100</span></div></div></header>
<h2>Tableau de bord</h2>{tableau_de_bord(resultats, compteurs)}
<h2>Échéances des certificats</h2><section class="bloc">{section_echeances(resultats)}
<p class="aide">« À renouveler » : moins de 30 jours, ou moins d'un tiers de la durée de vie pour les certificats courts.
« Urgent » : moins de 7 jours, ou moins de 10 %.</p></section>
<h2>Filtrer par gravité</h2><div class="tuiles">{tuiles}</div>
<p class="aide">Cliquez sur un niveau pour n'afficher que ces constats. Cliquez à nouveau pour tout réafficher.</p>
<h2>Plan d'action, par priorité</h2><section class="bloc"><ul class="plan">{plan}</ul></section>
<h2>Détail par service</h2><div class="cartes">{''.join(cartes)}</div>
<footer>Rapport généré localement par CryptoCarto. Analyse limitée aux services listés et autorisés par le client.
Les constats « FAIBLE » concernent la menace quantique à venir et relèvent de la planification, pas de l'urgence.</footer>
</main><script>
let filtre = null;
document.querySelectorAll(".tuile").forEach(function (b) {{
  b.addEventListener("click", function () {{
    filtre = (filtre === b.dataset.filtre) ? null : b.dataset.filtre;
    document.querySelectorAll(".tuile").forEach(function (t) {{ t.classList.toggle("actif", t.dataset.filtre === filtre); }});
    document.querySelectorAll("li[data-niv]").forEach(function (li) {{ li.classList.toggle("cache", filtre !== null && li.dataset.niv !== filtre); }});
    document.querySelectorAll(".carte[data-niveaux]").forEach(function (c) {{
      c.classList.toggle("cache", filtre !== null && c.dataset.niveaux.split(" ").indexOf(filtre) === -1); }});
  }});
}});
</script></body></html>"""
    with open(chemin, "w", encoding="utf-8") as f:
        f.write(page)


# ----------------------------------------------------------------------
def main():
    if len(sys.argv) != 2:
        print("Usage : python3 cryptocarto.py cibles.txt")
        sys.exit(1)
    resultats = []
    for cible in lire_cibles(sys.argv[1]):
        print(f"Analyse {cible['type'].upper()} {cible['hote']}:{cible['port']} ...")
        if cible["type"] == "tls":
            resultats.append(analyser_tls(cible["hote"], cible["port"]))
        else:
            resultats.append(analyser_ssh(cible["hote"], cible["port"]))

    with open("cbom.json", "w", encoding="utf-8") as f:
        json.dump(produire_cbom(resultats), f, indent=2, ensure_ascii=False)
    produire_rapport(resultats, "rapport.html")
    alertes = produire_alertes(resultats)
    with open("alertes.json", "w", encoding="utf-8") as f:
        json.dump(alertes, f, indent=2, ensure_ascii=False)

    for a in alertes["alertes"]:
        print(f"  [{a['etat']}] {a['service']} : fin le {date_fr(a['expire_le'])}")
    for a in alertes["non_verifies"]:
        print(f"  [NON VÉRIFIÉ] {a['service']} : {a['raison']}")
    print("Terminé : cbom.json (CBOM CycloneDX), rapport.html (rapport lisible) et alertes.json (certificats et état des services).")


if __name__ == "__main__":
    main()
