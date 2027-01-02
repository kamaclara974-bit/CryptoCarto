#!/usr/bin/env python3
"""
CryptoCarto - version 1.14
Inventaire cryptographique (CBOM) d'un réseau, orienté post-quantique.

Auteur : Kami
Usage  : python3 cryptocarto.py cibles.txt

À utiliser uniquement sur des machines que tu administres.
Dépendances : Python 3, OpenSSL 3.5 ou plus (Debian 13), client OpenSSH.
"""

import concurrent.futures
import datetime
import html
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import uuid

# Groupes d'échange de clés TLS post-quantiques (hybrides) connus
GROUPES_PQ = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM")

# Groupes classiques proposés en secours. P-521 et X448 évitent de croire injoignable un serveur qui n'accepte qu'eux.
GROUPES_CLASSIQUES = "X25519:P-256:P-384:P-521:X448"

# Échanges de clés SSH post-quantiques (hybrides) connus
KEX_SSH_PQ = ("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")

# Signatures post-quantiques : la clé du certificat ET la signature de l'autorité doivent en faire partie
SIGNATURES_PQ = ("ml-dsa", "mldsa", "slh-dsa")

DELAI = 10  # secondes avant d'abandonner une commande
DELAI_CONNEXION = 5  # secondes avant de dire qu'un serveur ne répond pas

# Services analysés en même temps : au total, et au plus sur une même adresse, pour ne pas la gêner
SIMULTANES, PAR_ADRESSE = 16, 4

# Réglages d'un vieux client, pour reconnaître un serveur qui refuse une connexion moderne
VIEUX_CLIENT = ("-legacy_server_connect", "-cipher", "DEFAULT:@SECLEVEL=0")

# Facultatif : autorités internes de l'entreprise et certificats auto-signés qu'elle a approuvés, au format PEM
AUTORITES = "autorites.pem"

VERSION = "1.14"

# Seuils d'alerte des certificats. On prend le plus petit des deux : un nombre de jours fixe,
# ou une part de la durée de vie. Un certificat de 47 jours n'est donc pas en alerte trop tôt.
ALERTE_JOURS, ALERTE_PART = 30, 1 / 3     # « À renouveler »
URGENT_JOURS, URGENT_PART = 7, 1 / 10     # « Urgent »

# Relevés des mises à jour, faits sur chaque serveur par releve_maj.py : un fichier <machine>.json par serveur
DOSSIER_RELEVES = "releves"
RELEVE_JOURS, LISTE_JOURS = 3, 7  # au-delà, un relevé ou une liste de paquets est trop vieux pour dire « à jour »
CONTENEURS = ("docker-proxy", "rootlessport", "pasta", "slirp4netns")  # programmes qui relaient un port vers un conteneur


# ----------------------------------------------------------------------
# Solutions : une par problème. CryptoCarto conseille, il ne modifie jamais un serveur.
# ----------------------------------------------------------------------
ANSSI_CRYPTO = ("ANSSI, choix et dimensionnement des mécanismes cryptographiques, v3.00",
                "https://messervices.cyber.gouv.fr/documents-guides/anssi-guide-mecanismes-crypto-3.00.pdf")
ANSSI_PQC = ("ANSSI, FAQ sur la cryptographie post-quantique",
             "https://cyber.gouv.fr/enjeux-technologiques/cryptographie-post-quantique/faq-pqc/")
ANSSI_AVIS = ("ANSSI, avis du 18/12/2026 sur les courbes elliptiques et la transition post-quantique",
              "https://cyber.gouv.fr/actualites/courbes-elliptiques-et-transition-post-quantique/")
NIST_PQC = ("NIST, calendrier de transition des algorithmes (30/12/2026)",
            "https://csrc.nist.gov/projects/crypto-transitions/timelines")
RFC_TLS = ("RFC 8996, abandon de TLS 1.0 et 1.1", "https://www.rfc-editor.org/info/rfc8996")
RFC_NOMS = ("RFC 9525, vérification du nom d'un service TLS", "https://www.rfc-editor.org/info/rfc9525")
RFC_CHAINE = ("RFC 5280, validation d'une chaîne de certificats", "https://www.rfc-editor.org/info/rfc5280")
TLSREF = ("TLSRef, configuration TLS des serveurs (suite du guide de Mozilla)",
          "https://docs.tlsref.org/server-side-tls.html")
CABF = ("CA/Browser Forum, durée des certificats publics (SC-081v3)",
        "https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/")
OPENSSH_PQC = ("OpenSSH, cryptographie post-quantique", "https://www.openssh.com/pq.html")
OPENSSH_RSA = ("OpenSSH 8.8, fin des signatures RSA avec SHA-1", "https://www.openssh.com/txt/release-8.8")
DEBIAN_MAJ = ("Debian, questions fréquentes sur la sécurité", "https://www.debian.org/security/faq#buthow")
DEBIAN_SUPPORT = ("Debian, durée du support de sécurité", "https://www.debian.org/security/faq#lifespan")
RFC_KEX = ("RFC 9142, échanges de clés SSH", "https://www.rfc-editor.org/rfc/rfc9142.html")

NOUVELLE_CLE = ("Créer une nouvelle clé, ECDSA P-384 ou RSA d'au moins 3072 bits, puis demander un nouveau certificat avec elle "
                "(avec certbot : --key-type ecdsa --elliptic-curve secp384r1). "
                "Renouveler le certificat en gardant l'ancienne clé ne suffit pas.")
CLE_ATTENDUE = "384 bits ou plus avec une courbe, 3072 bits ou plus en RSA"
NOUVELLE_CLE_SSH = ("Créer une clé ECDSA P-384 : ssh-keygen -t ecdsa -b 384 -N '' -f /etc/ssh/ssh_host_ecdsa384_key. Dans sshd_config, "
                    "écrire une ligne HostKey par clé à garder, la nouvelle comprise, tester avec « sshd -t », puis recharger SSH. "
                    "Laisser l'ancienne clé quelques semaines : les clients OpenSSH récents apprennent la nouvelle en se connectant. "
                    "Retirer ensuite la ligne HostKey de l'ancienne. Un client qui ne connaît pas la nouvelle clé affichera un avertissement.")
LIRE_CERTIFICAT = "openssl s_client -connect {cible} </dev/null 2>/dev/null | openssl x509 -noout "
LIRE_SSH = "ssh -vv -o BatchMode=yes -p {port} {hote} exit 2>&1 | grep "
RENOUVELER = ("Renouveler le certificat, l'installer, puis recharger le service. Automatiser ensuite le renouvellement "
              "(protocole ACME, certbot par exemple) : les certificats publics durent 200 jours au plus, "
              "100 à partir du 15/03/2027 et 47 à partir du 15/03/2029.")

# code du problème : (quoi faire, commande de vérification, résultat attendu, source officielle)
# {cible}, {hote} et {port} sont remplacés par ceux du service ; {machine}, {paquets} et {services} viennent du relevé.
SOLUTIONS = {
    "tls_injoignable": (
        "Vérifier que le serveur est allumé, que le port est le bon et qu'aucun pare-feu ne bloque le scanner. "
        "S'ils sont bons, vérifier que ce port parle TLS dès la connexion.",
        "openssl s_client -connect {cible} -brief </dev/null", "une ligne « Protocol version »", None),
    "tls_reglage_faible": (
        "Chercher ce que le serveur a de trop faible : une clé RSA ou DH de moins de 2048 bits, une signature en SHA-1, ou un logiciel "
        "très ancien. Mettre le logiciel à jour, puis remplacer la clé ou les paramètres DH en cause.",
        "openssl s_client -connect {cible} -brief </dev/null", "une ligne « Protocol version », sans erreur", TLSREF),
    "tls_sans_pq": (
        "Passer à OpenSSL 3.5 ou plus (fourni par Debian 13) et activer TLS 1.3. Si c'est déjà fait, chercher dans la "
        "configuration une liste de groupes qui retire ML-KEM : ssl_ecdh_curve sous nginx, SSLOpenSSLConfCmd sous Apache. "
        "Pour les clients sans ML-KEM, garder P-384 en secours plutôt que X25519 ou P-256 seuls.",
        "openssl s_client -connect {cible} -groups X25519MLKEM768 -brief </dev/null",
        "« Negotiated TLS1.3 group: X25519MLKEM768 »", ANSSI_PQC),
    "tls_version_obsolete": (
        "Mettre à jour le logiciel du serveur, puis n'autoriser que TLS 1.2 et 1.3 : « ssl_protocols TLSv1.2 TLSv1.3; » "
        "sous nginx, « SSLProtocol -all +TLSv1.2 +TLSv1.3 » sous Apache.",
        "openssl s_client -connect {cible} -brief </dev/null", "« Protocol version: TLSv1.3 » (ou TLSv1.2)", RFC_TLS),
    "tls_repli_obsolete": (
        "N'autoriser que TLS 1.2 et 1.3 : « ssl_protocols TLSv1.2 TLSv1.3; » sous nginx, "
        "« SSLProtocol -all +TLSv1.2 +TLSv1.3 » sous Apache. Vérifier avant qu'aucun vieux client n'en dépend.",
        "for v in tls1 tls1_1; do openssl s_client -connect {cible} -$v -cipher DEFAULT:@SECLEVEL=0 -brief </dev/null; done",
        "deux erreurs, et aucune ligne « Protocol version »", RFC_TLS),
    "tls_1_2": (
        "Activer TLS 1.3 en plus de TLS 1.2 (OpenSSL 1.1.1 ou plus) : « ssl_protocols TLSv1.2 TLSv1.3; » sous nginx.",
        "openssl s_client -connect {cible} -tls1_3 -brief </dev/null", "« Protocol version: TLSv1.3 »", TLSREF),
    "cert_hachage": (
        "Demander un nouveau certificat signé en SHA-256 ou plus, l'installer, puis recharger le service.",
        LIRE_CERTIFICAT + "-text | grep 'Signature Algorithm'", "ni md5, ni sha1, ni sha224 (par exemple sha256WithRSAEncryption)",
        ANSSI_CRYPTO),
    "cert_rsa_court": (NOUVELLE_CLE, LIRE_CERTIFICAT + "-text | grep 'Public-Key'", CLE_ATTENDUE, ANSSI_CRYPTO),
    "cert_cle_a_agrandir": (NOUVELLE_CLE, LIRE_CERTIFICAT + "-text | grep 'Public-Key'", CLE_ATTENDUE, ANSSI_AVIS),
    "cert_classique": (
        "Avec une clé ECDSA P-384 ou RSA d'au moins 3072 bits, rien d'autre à changer aujourd'hui : les certificats "
        "post-quantiques ne sont pas encore mûrs, selon l'ANSSI. Noter ce certificat dans le plan de migration et automatiser "
        "son renouvellement : le jour venu, le passage à ML-DSA sera plus simple.",
        LIRE_CERTIFICAT + "-text | grep 'Algorithm'", "ML-DSA, une fois la migration faite", NIST_PQC),
    "cert_nom": (
        "Demander un certificat qui contient ce nom dans son champ SAN (Subject Alternative Name), ou se connecter avec un nom "
        "qui y figure déjà. Si le nom attendu est faux dans le fichier de cibles, corriger l'option nom=.",
        LIRE_CERTIFICAT + "-ext subjectAltName", "le nom « {nom} » dans la liste", RFC_NOMS),
    "cert_autosigne": (
        "Demander un certificat à l'autorité interne de l'entreprise, ou à une autorité publique (Let's Encrypt par exemple). "
        "Si ce certificat est connu et voulu, l'ajouter au fichier autorites.pem, à côté de cryptocarto.py : il ne sera plus signalé.",
        LIRE_CERTIFICAT + "-subject -issuer", "deux noms différents", RFC_CHAINE),
    "cert_chaine": (
        "Si l'autorité est publique, installer le certificat avec ses intermédiaires : fullchain.pem avec certbot. "
        "Si c'est une autorité interne, ajouter son certificat racine au fichier autorites.pem, à côté de cryptocarto.py.",
        "openssl s_client -connect {cible} -CAfile autorites.pem </dev/null 2>/dev/null | grep 'Verify return code'",
        "« 0 (ok) » (sans autorité interne, retirer « -CAfile autorites.pem »)", RFC_CHAINE),
    "cert_autorite_expiree": (
        "Installer les certificats intermédiaires à jour fournis par l'autorité (fullchain.pem avec certbot), puis recharger le service.",
        "openssl s_client -connect {cible} </dev/null 2>/dev/null | grep 'Verify return code'", "« 0 (ok) »", RFC_CHAINE),
    "cert_usage": (
        "Demander un certificat prévu pour un serveur : usage « TLS Web Server Authentication », et pas un certificat d'autorité ou de client.",
        LIRE_CERTIFICAT + "-ext extendedKeyUsage", "« TLS Web Server Authentication »", RFC_CHAINE),
    "cert_a_renouveler": (RENOUVELER, LIRE_CERTIFICAT + "-enddate", "une date « notAfter » plus lointaine", CABF),
    "cert_pas_encore_valide": (
        "Vérifier d'abord la date et l'heure du serveur et de la machine de scan. Si elles sont justes, remettre l'ancien "
        "certificat s'il est encore valide, ou en demander un nouveau.",
        "date ; " + LIRE_CERTIFICAT + "-startdate", "une date « notBefore » déjà passée", None),
    "cert_non_lu": (
        "Relancer l'analyse. Si le problème continue, lire le certificat à la main avec la commande ci-dessous.",
        LIRE_CERTIFICAT + "-subject -enddate", "le nom du serveur et une date « notAfter »", None),
    "ssh_injoignable": (
        "Vérifier que le service SSH est démarré, que le port est le bon et qu'aucun pare-feu ne bloque le scanner.",
        "ssh-keyscan -p {port} {hote}", "au moins une clé affichée", None),
    "ssh_sans_pq": (
        "Mettre à jour OpenSSH : 9.0 ou plus pour sntrup761, 9.9 ou plus pour mlkem768x25519-sha256. Si c'est déjà fait, "
        "chercher dans sshd_config une ligne KexAlgorithms qui les retire.",
        LIRE_SSH + "'KEX algorithms'", "mlkem768x25519-sha256 ou sntrup761x25519-sha512 dans la seconde ligne, celle du serveur",
        OPENSSH_PQC),
    "ssh_liste_non_lue": (
        "Relancer l'analyse. Si le problème continue, vérifier que le serveur ne bloque pas la machine de scan "
        "(fail2ban, MaxStartups).",
        LIRE_SSH + "'KEX algorithms'", "deux lignes, la seconde est celle du serveur", None),
    "ssh_kex_sha1": (
        "Dans sshd_config, retirer de KexAlgorithms les noms qui finissent par « -sha1 ». Tester avec « sshd -t », "
        "puis recharger SSH en gardant une session ouverte pour ne pas s'enfermer dehors.",
        LIRE_SSH + "'KEX algorithms'", "aucun nom en « -sha1 » dans la seconde ligne", RFC_KEX),
    "ssh_rsa_sha1": (
        "Dans sshd_config, retirer « ssh-rsa » de HostKeyAlgorithms et garder rsa-sha2-256, rsa-sha2-512 ou ecdsa-sha2-nistp384. "
        "La clé RSA peut rester : c'est la signature en SHA-1 qui est en cause. Tester avec « sshd -t », puis recharger SSH.",
        LIRE_SSH + "'host key algorithms'", "« ssh-rsa » absent de la seconde ligne", OPENSSH_RSA),
    "ssh_cle_courte": (NOUVELLE_CLE_SSH, "ssh-keyscan -p {port} {hote} | ssh-keygen -lf -", "aucune clé RSA de moins de 3072 bits", ANSSI_CRYPTO),
    "ssh_cle_a_agrandir": (NOUVELLE_CLE_SSH, "ssh-keyscan -p {port} {hote} | ssh-keygen -lf -",
                           "une ligne « 384 … (ECDSA) » et, à la fin, ni ED25519 ni clé de moins de 384 bits (3072 en RSA)", ANSSI_AVIS),
    "ssh_dsa": ("Retirer la clé DSA de sshd_config. " + NOUVELLE_CLE_SSH, LIRE_SSH + "'host key algorithms'",
                "« ssh-dss » absent de la seconde ligne", NIST_PQC),
    "ssh_cle_classique": (
        "Avec une clé ECDSA P-384 ou RSA d'au moins 3072 bits, rien d'autre à changer aujourd'hui. OpenSSH 10.7 sait déjà créer "
        "des clés post-quantiques (ssh-mldsa87-p384) : les prévoir quand le serveur et ses clients auront cette version.",
        LIRE_SSH + "'host key algorithms'", "un nom en « ssh-mldsa », une fois la migration faite", NIST_PQC),
    "maj_securite": (
        "Sur la machine {machine} : sudo apt update, puis sudo apt install --only-upgrade {paquets}. "
        "Redémarrer ensuite les services concernés : jusque-là, ils gardent l'ancienne version en mémoire.",
        "apt-cache policy {paquets}", "sur {machine}, la même version installée et candidate pour chaque paquet", DEBIAN_MAJ),
    "maj_redemarrer": (
        "Sur la machine {machine}, choisir un moment calme et lancer : sudo systemctl restart {services}",
        "sudo python3 releve_maj.py | grep -A 3 '\"port\": {port},'", "sur {machine}, « \"ancien\": false »", DEBIAN_MAJ),
    "maj_fin_support": (
        "Prévoir le passage de {machine} à une version du système encore maintenue. En attendant, vérifier si un support "
        "prolongé existe et s'il couvre les paquets utilisés.",
        "cat /etc/os-release", "sur {machine}, une version encore maintenue", DEBIAN_SUPPORT),
}


# Pour chaque problème : le nom de l'action dans le plan, et le risque en une phrase simple, pour convaincre de la faire.
NOUVEAU_CERTIFICAT = "Remplacer la clé du certificat par une clé plus longue"
ACTIONS = {
    "tls_injoignable": ("Retrouver le service qui ne répond pas", "Ce service n'a pas pu être contrôlé : il peut aller bien ou très mal."),
    "tls_reglage_faible": ("Relever les réglages de sécurité du serveur", "Les logiciels à jour refuseront de s'y connecter, et ses réglages sont plus faciles à casser."),
    "tls_sans_pq": ("Activer l'échange de clés post-quantique (ML-KEM)", "Quelqu'un peut enregistrer les échanges aujourd'hui et les déchiffrer plus tard, "
                    "avec un ordinateur quantique. Cela compte surtout pour les données qui doivent rester secrètes des années."),
    "tls_version_obsolete": ("Abandonner TLS 1.0 et 1.1", "Ces versions ont des failles connues et sont abandonnées depuis 2021 : ce qui passe par ce serveur, "
                             "mots de passe compris, est mal protégé."),
    "tls_repli_obsolete": ("Refuser TLS 1.0 et 1.1", "Un attaquant placé entre le client et le serveur peut chercher à faire utiliser la version la plus faible."),
    "tls_1_2": ("Activer TLS 1.3", "TLS 1.2 reste acceptable, mais la protection post-quantique n'existe qu'avec TLS 1.3."),
    "cert_hachage": ("Remplacer le certificat signé avec un hachage trop faible", "Avec un hachage cassé, un attaquant peut fabriquer un faux certificat et se faire passer pour le serveur."),
    "cert_rsa_court": (NOUVEAU_CERTIFICAT, "Une clé aussi courte peut être cassée : l'attaquant se ferait alors passer pour le serveur."),
    "cert_cle_a_agrandir": (NOUVEAU_CERTIFICAT, "La clé tient encore aujourd'hui, mais elle passe sous la taille recommandée. Le plus simple est de la changer au prochain renouvellement."),
    "cert_classique": ("Prévoir le passage aux certificats post-quantiques", "Aucun danger aujourd'hui. Savoir où sont ces certificats évitera de les chercher dans l'urgence."),
    "cert_nom": ("Corriger le nom du certificat", "Le navigateur affiche une alerte. Les utilisateurs prennent l'habitude de passer outre, et ne verront pas une vraie attaque."),
    "cert_autosigne": ("Remplacer ou approuver le certificat auto-signé", "Rien ne prouve que c'est le bon serveur : un attaquant peut présenter un certificat du même genre."),
    "cert_chaine": ("Faire reconnaître l'autorité du certificat", "Les clients qui ne connaissent pas cette autorité affichent une alerte ou refusent la connexion."),
    "cert_autorite_expiree": ("Mettre à jour les certificats intermédiaires", "L'autorité présentée n'est plus valable : des clients refusent la connexion."),
    "cert_usage": ("Demander un certificat prévu pour un serveur", "Des clients refusent un certificat qui n'est pas prévu pour cet usage."),
    "cert_a_renouveler": ("Renouveler le certificat", "Une fois la date passée, les navigateurs affichent une alerte et les échanges automatiques entre logiciels s'arrêtent."),
    "cert_pas_encore_valide": ("Corriger la date de début du certificat", "Les clients refusent un certificat dont la date de début n'est pas arrivée."),
    "cert_non_lu": ("Lire le certificat à la main", "Sa date de fin est inconnue : il peut expirer sans prévenir."),
    "ssh_injoignable": ("Retrouver le service SSH qui ne répond pas", "Ce service n'a pas pu être contrôlé : il peut aller bien ou très mal."),
    "ssh_sans_pq": ("Activer l'échange de clés post-quantique en SSH", "Quelqu'un peut enregistrer les sessions d'administration aujourd'hui et les déchiffrer plus tard, avec un ordinateur quantique."),
    "ssh_liste_non_lue": ("Relancer l'analyse de ce serveur SSH", "On ne sait pas quelles protections ce serveur accepte."),
    "ssh_kex_sha1": ("Retirer SHA-1 des échanges de clés SSH", "SHA-1 est cassé : le garder laisse une protection faible sur les accès d'administration."),
    "ssh_rsa_sha1": ("Retirer la signature ssh-rsa (SHA-1)", "SHA-1 est cassé : la preuve que c'est le bon serveur n'est plus assez solide."),
    "ssh_cle_courte": ("Remplacer la clé SSH du serveur", "Une clé aussi courte peut être cassée : l'attaquant se ferait passer pour le serveur et lirait ce que tape l'administrateur."),
    "ssh_cle_a_agrandir": ("Remplacer la clé SSH du serveur par une clé plus longue", "La clé tient encore aujourd'hui, mais elle passe sous la taille recommandée."),
    "ssh_dsa": ("Retirer la clé DSA", "DSA n'est plus accepté : sa taille est trop faible."),
    "ssh_cle_classique": ("Prévoir le passage aux clés SSH post-quantiques", "Aucun danger aujourd'hui. Savoir où sont ces clés évitera de les chercher dans l'urgence."),
    "maj_securite": ("Installer les mises à jour de sécurité", "La faille corrigée est publique : tout le monde peut savoir comment l'attaquer."),
    "maj_redemarrer": ("Redémarrer le service mis à jour", "Le correctif est installé, mais le programme en marche a toujours la faille."),
    "maj_fin_support": ("Changer de version du système", "Les nouvelles failles ne seront plus corrigées sur cette machine."),
}

# Ce que CryptoCarto ne contrôle pas : (sujet, question à se poser, chapitre du guide de l'ANSSI)
ANSSI_HYGIENE = "https://messervices.cyber.gouv.fr/guides/guide-dhygiene-informatique"
HORS_CHAMP = (
    ("Serveurs absents de la liste", "Toutes les machines sont-elles connues, y compris les anciennes et celles du Wi-Fi ?", "II. Connaître le système d'information"),
    ("Mots de passe et comptes", "Y a-t-il une double authentification pour les administrateurs ? Des mots de passe par défaut ?", "III. Authentifier et contrôler les accès"),
    ("Droits d'accès", "Qui peut lire ou modifier quoi ? Les comptes des personnes parties sont-ils fermés ?", "III. Authentifier et contrôler les accès"),
    ("Postes de travail", "Ont-ils un antivirus, un disque chiffré, des mises à jour automatiques ?", "IV. Sécuriser les postes"),
    ("Pare-feu et séparation du réseau", "Un poste infecté peut-il atteindre les serveurs et les sauvegardes ?", "V. Sécuriser le réseau"),
    ("Accès d'administration", "Les consoles sont-elles visibles seulement depuis un réseau réservé ?", "VI. Sécuriser l'administration"),
    ("Mises à jour", "Tous les logiciels sont-ils suivis ? CryptoCarto ne regarde que les paquets de cryptographie, là où un relevé existe.", "VIII. Maintenir le système d'information à jour"),
    ("Sauvegardes", "Une copie est-elle hors ligne ? La restauration a-t-elle été essayée ?", "IX. Superviser, auditer, réagir"),
    ("Journaux et alertes", "Qui est prévenu en cas d'attaque, et que fait cette personne ?", "IX. Superviser, auditer, réagir"),
    ("Failles des applications", "Les sites et logiciels métier ont-ils été testés ? CryptoCarto lit le chiffrement, pas l'application derrière.", None),
    ("Chiffrement non vu", "Messagerie en STARTTLS, VPN, bases de données, certificats annulés par leur autorité : à contrôler autrement.", None),
)


def solution(r, code):
    """Solution d'un problème, écrite pour ce service : les commandes sont prêtes à copier."""
    faire, commande, attendu, source = SOLUTIONS[code]
    cible = f"{r['hote']}:{r['port']}" + (f" -servername {r['nom']}" if r.get("nom") else "")
    for repere, valeur in (("{cible}", cible), ("{hote}", r["hote"]), ("{port}", str(r["port"]))):
        commande = commande.replace(repere, valeur)
    attendu = attendu.replace("{nom}", r.get("nom") or r["hote"])
    for repere, valeur in r.get("maj", {}).get("reperes", {}).items():
        faire, commande, attendu = (t.replace(repere, valeur) for t in (faire, commande, attendu))
    titre, pourquoi = ACTIONS[code]
    return {"titre": titre, "pourquoi": pourquoi, "faire": faire, "commande": commande, "attendu": attendu,
            "source": source[0] if source else None, "lien": source[1] if source else None}


# ----------------------------------------------------------------------
# Calendrier des algorithmes. Dates du NIST (30/12/2026), tailles de l'ANSSI (18/12/2026). À revérifier de temps en temps :
# le NIST annonce qu'il mettra son tableau à jour. Ces dates obligent l'administration américaine ; ailleurs, ce sont des repères.
# ----------------------------------------------------------------------
FIN_PETITES_COURBES = datetime.date(2027, 12, 31)  # courbes de moins de 384 bits : interdites après
FIN_SANS_RESERVE = datetime.date(2028, 12, 31)     # RSA, DH et courbes d'au moins 384 bits : déconseillés après
FIN_CLASSIQUE = datetime.date(2032, 12, 31)        # tous les algorithmes cassables par un ordinateur quantique (date prévue)
FIN_SHA224 = datetime.date(2030, 12, 31)

COURBES = {"prime256v1": ("P-256", 256), "secp256r1": ("P-256", 256), "secp384r1": ("P-384", 384), "secp521r1": ("P-521", 521),
           "x25519": ("X25519", 256), "x448": ("X448", 448), "ed25519": ("Ed25519", 256), "ed448": ("Ed448", 448)}


def famille(nom, taille):
    """Famille d'un algorithme classique : « interdit » (déjà trop court), « petite courbe » (moins de 384 bits),
    « RSA court » (moins de 3072 bits) ou « classique »."""
    if taille and taille < (2048 if nom.startswith(("RSA", "DH")) else 224):
        return "interdit"
    if nom.startswith("RSA"):
        return "RSA court" if taille and taille < 3072 else "classique"
    if nom.startswith("DH"):
        return "classique"
    return "petite courbe" if taille and taille < 384 else "classique"


def niveau_echeance(genre, aujourdhui=None):
    """Gravité d'une clé de signature selon sa famille et la date : elle monte toute seule quand une échéance est passée."""
    date = aujourdhui or datetime.date.today()
    if genre == "interdit" or date > FIN_CLASSIQUE or (genre == "petite courbe" and date > FIN_PETITES_COURBES):
        return "ÉLEVÉ"
    return "FAIBLE" if genre == "classique" and date <= FIN_SANS_RESERVE else "MOYEN"


def calendrier_nist(genre, aujourdhui=None):
    """Ce que dit le calendrier du NIST à cette date."""
    date = aujourdhui or datetime.date.today()
    if genre == "interdit":
        return "interdit dès maintenant"
    limite = FIN_PETITES_COURBES if genre == "petite courbe" else FIN_CLASSIQUE
    if date > limite:
        return f"interdit après le {jour(limite)}, date dépassée"
    if genre == "petite courbe":
        return f"déconseillé dès maintenant, interdit après le {jour(limite)}"
    if date > FIN_SANS_RESERVE:
        return f"déconseillé, interdiction prévue après le {jour(limite)}"
    return f"accepté jusqu'au {jour(FIN_SANS_RESERVE)}, puis déconseillé, interdiction prévue après le {jour(limite)}"


# ----------------------------------------------------------------------
# Lecture du fichier de cibles
# ----------------------------------------------------------------------
IMPORTANCES = ("haute", "normale", "basse")


def lire_options(texte, numero):
    """Fin d'une ligne de cible, facultative : importance=haute responsable=Équipe réseau.
    Une faute de frappe est signalée, mais le service est analysé quand même : il ne doit pas disparaître du rapport."""
    options = {"importance": None, "responsable": None, "machine": None, "nom": None}
    for morceau in re.split(r"\s+(?=[^\s=]+\s*=)", texte.strip()):
        cle, egal, valeur = (x.strip() for x in morceau.partition("="))
        if not morceau:
            continue
        if cle.lower() == "importance" and valeur.lower() in IMPORTANCES:
            options["importance"] = valeur.lower()
        elif cle.lower() == "responsable" and valeur:
            options["responsable"] = valeur
        elif cle.lower() == "machine" and re.fullmatch(r"[A-Za-z0-9][\w.-]*", valeur):
            options["machine"] = valeur
        elif cle.lower() == "nom" and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", valeur):
            options["nom"] = valeur
        else:
            print(f"Ligne {numero} : « {morceau} » non compris, le service est analysé quand même "
                  f"(attendu : importance={'|'.join(IMPORTANCES)}, responsable=nom de l'équipe, machine=nom du relevé "
                  "ou nom=nom attendu dans le certificat)")
    return options


def lire_cibles(chemin):
    """Chaque ligne : type hôte port, puis au besoin l'importance, le responsable, la machine (nom du relevé des mises à jour)
    et le nom attendu dans le certificat, utile quand l'hôte est une adresse IP.
    Ex. : tls 10.10.10.1 443 importance=haute responsable=Équipe réseau machine=srv-web"""
    cibles = []
    with open(chemin, encoding="utf-8") as f:
        for numero, ligne in enumerate(f, 1):
            ligne = ligne.strip()
            if not ligne or ligne.startswith("#"):
                continue
            morceaux = ligne.split(maxsplit=3)
            if len(morceaux) < 3 or not morceaux[2].isdigit() or morceaux[0] not in ("tls", "ssh"):
                print(f"Ligne {numero} ignorée (format attendu : tls|ssh hôte port) : {ligne}")
                continue
            cibles.append({"type": morceaux[0], "hote": morceaux[1], "port": int(morceaux[2]),
                           **lire_options(morceaux[3] if len(morceaux) > 3 else "", numero)})
    return cibles


def lire_contexte(chemin):
    """Lignes écrites par inventaire.py en tête du fichier de cibles : entreprise, accord écrit, recherche faite."""
    with open(chemin, encoding="utf-8") as f:
        return dict(m.groups() for m in (re.match(r"# (Entreprise|Accord écrit|Recherche) : (.+)", ligne.strip()) for ligne in f) if m)


def lancer(commande, entree=""):
    """Lance une commande système et renvoie sa sortie (stdout + stderr)."""
    try:
        r = subprocess.run(commande, input=entree, capture_output=True, text=True, errors="replace", timeout=DELAI)
        return r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return "ERREUR: délai dépassé"
    except FileNotFoundError:
        return f"ERREUR: commande introuvable ({commande[0]})"


def joindre(hote, port):
    """Ouvre une simple connexion au port. Renvoie None si elle marche, sinon la raison : inutile d'aller plus loin."""
    try:
        socket.create_connection((hote, port), timeout=DELAI_CONNEXION).close()
    except socket.gaierror:
        return "Nom de serveur introuvable"
    except ConnectionRefusedError:
        return "Connexion refusée : aucun service n'écoute sur ce port"
    except (OSError, UnicodeError):
        return "Aucune réponse du serveur"


# ----------------------------------------------------------------------
# Analyse TLS
# ----------------------------------------------------------------------
def est_adresse_ip(hote):
    try:
        return bool(ipaddress.ip_address(hote))
    except ValueError:
        return False


def client_tls(hote, port, nom, options, entree=""):
    """Lance openssl s_client avec le nom annoncé au serveur (SNI). Une adresse IP ne s'annonce pas."""
    nom = nom or hote
    sni = ["-noservername"] if est_adresse_ip(nom) else ["-servername", nom]
    return lancer(["openssl", "s_client", "-connect", f"{hote}:{port}", *sni, *options], entree)


def lire_groupe(sortie):
    """Nom et taille de l'échange de clés choisi par le serveur : (« P-256 », 256), (« DH 2048 bits », 2048)...
    OpenSSL l'écrit de deux façons : « Negotiated TLS1.3 group: X » ou « Peer Temp Key: ECDH, prime256v1, 256 bits »."""
    nom = chercher(r"Negotiated TLS1\.3 group:\s*(.+)$", sortie)
    if nom:
        return COURBES.get(nom.lower(), (nom, None))
    morceaux = [m.strip() for m in (chercher(r"(?:Server|Peer) Temp Key:\s*(.+)$", sortie) or "").split(",")]
    bits = re.match(r"(\d+) bits", morceaux[-1])
    bits = int(bits.group(1)) if bits else None
    if morceaux[0] == "DH":
        return f"DH {bits} bits", bits
    nom = morceaux[1] if morceaux[0] == "ECDH" and len(morceaux) > 2 else morceaux[0]
    return COURBES.get(nom.lower(), (nom or None, bits))


def versions_obsoletes_acceptees(hote, port, nom):
    """Se présente comme un vieux client (TLS 1.0, puis TLS 1.1) et regarde si le serveur accepte.
    SECLEVEL=0 est nécessaire : sans lui, OpenSSL 3 refuse lui-même ces vieilles versions."""
    acceptees = []
    for option, version in (("-tls1", "TLSv1"), ("-tls1_1", "TLSv1.1")):
        sortie = client_tls(hote, port, nom, ["-brief", option, *VIEUX_CLIENT])
        if chercher(r"Protocol version:\s*(.+)$", sortie) == version:
            acceptees.append(version)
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


def cle_certificat(cert):
    """Nom lisible et taille de la clé du certificat : (« RSA 2048 bits », 2048), (« ECDSA P-256 », 256), (« Ed25519 », 256)..."""
    algo, taille = cert.get("algo_cle") or "?", int(cert["taille_cle"]) if cert.get("taille_cle") else None
    if "rsa" in algo.lower():
        return f"RSA {taille or '?'} bits", taille
    if algo == "id-ecPublicKey":
        return f"ECDSA {COURBES.get((cert.get('courbe') or '').lower(), (cert.get('courbe') or '?',))[0]}", taille
    return COURBES.get(algo.lower(), (algo, taille))


def magasin_vide():
    """Vrai si cette machine n'a aucune autorité publique installée (paquet ca-certificates) : on ne peut alors rien conclure."""
    dossier = chercher(r'OPENSSLDIR:\s*"(.+)"', lancer(["openssl", "version", "-d"])) or ""
    try:
        return not os.path.exists(os.path.join(dossier, "cert.pem")) and not os.listdir(os.path.join(dossier, "certs"))
    except OSError:
        return True


def controler_chaine(pems):
    """Le certificat mène-t-il à une autorité connue de cette machine, ou déclarée dans autorites.pem ?
    Renvoie (code de solution, texte), (None, "reconnue") si tout va bien, ou (None, "non contrôlée…") si on ne peut pas conclure.
    Les dates du certificat lui-même sont jugées ailleurs, d'où -no_check_time."""
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as envoyes:
        envoyes.write("\n".join(pems))
        envoyes.flush()
        commande = ["openssl", "verify", "-auth_level", "0", "-partial_chain", "-purpose", "sslserver", "-untrusted", envoyes.name]
        if os.path.exists(AUTORITES):
            commande += ["-CAfile", AUTORITES]
        sortie = lancer(commande + ["-no_check_time"], pems[0])
        if "stdin: OK" in sortie:
            # Chaîne bonne : reste à voir si une autorité intermédiaire a expiré
            expiree = re.search(r"error 10 at [1-9]\d* depth", lancer(commande, pems[0]))
            return ("cert_autorite_expiree", "une autorité de la chaîne a expiré") if expiree else (None, "reconnue")
    erreur = re.search(r"error (\d+) at (\d+) depth", sortie)
    if not erreur:
        return None, "non contrôlée (réponse d'OpenSSL illisible)"
    code, rang = int(erreur.group(1)), int(erreur.group(2))
    if code == 18:
        return "cert_autosigne", "certificat auto-signé, aucune autorité ne garantit son identité"
    if code in (19, 20, 21) and magasin_vide():
        return None, "non contrôlée (paquet ca-certificates absent de la machine de scan)"
    if code in (20, 21) and rang == 0:
        return "cert_chaine", "autorité inconnue, ou certificat intermédiaire que le serveur n'envoie pas"
    if code in (2, 19, 20, 21):
        return "cert_chaine", "autorité inconnue de la machine de scan"
    if code == 26:
        return "cert_usage", "certificat non prévu pour un serveur"
    return "cert_chaine", "chaîne refusée par OpenSSL (" + (chercher(r"depth lookup:\s*(.+)$", sortie) or f"erreur {code}") + ")"


def controler_nom(pem, texte, nom):
    """Le nom utilisé pour se connecter est-il dans le certificat ? True, False, ou None si on ne connaît que l'adresse IP
    et que le certificat ne parle pas d'adresses : il faut alors donner le nom attendu dans le fichier de cibles."""
    ip = est_adresse_ip(nom)
    if ip and "IP Address:" not in texte:
        return None
    if "X509v3 Subject Alternative Name" not in texte:
        return False  # les clients actuels ne lisent plus l'ancien champ CN
    return "does match certificate" in lancer(["openssl", "x509", "-noout", "-checkip" if ip else "-checkhost", nom], pem)


def analyser_certificat(hote, port, nom, options):
    """Récupère le certificat du serveur et sa chaîne, avec les réglages qui ont permis de se connecter, et les décode."""
    sortie = client_tls(hote, port, nom, ["-showcerts", *options])
    pems = re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", sortie, re.DOTALL)
    if not pems:
        return {"erreur": "le serveur n'a pas envoyé de certificat"}
    pem = pems[0]
    texte = lancer(["openssl", "x509", "-noout", "-text", "-subject", "-issuer", "-startdate", "-enddate"], pem)
    debut = lire_date(chercher(r"^notBefore=(.+)$", texte))
    fin = lire_date(chercher(r"^notAfter=(.+)$", texte))
    if not fin:
        return {"erreur": "date de fin du certificat illisible"}
    maintenant = datetime.datetime.now(datetime.timezone.utc)
    code_chaine, chaine = controler_chaine(pems)
    return {
        "chaine": chaine, "code_chaine": code_chaine, "nom_ok": controler_nom(pem, texte, nom or hote),
        "noms": ", ".join(re.findall(r"(?:DNS|IP Address):([^,\s]+)", chercher(r"Subject Alternative Name:.*\n\s*(.+)$", texte) or "")),
        "sujet": chercher(r"^subject=(.+)$", texte),
        "emetteur": chercher(r"^issuer=(.+)$", texte),
        "debut": debut.isoformat() if debut else None,
        "expiration": fin.isoformat(),
        "jours_restants": int((fin - maintenant).total_seconds() / 86400),
        "etat": etat_certificat(debut, fin, maintenant),
        "algo_cle": chercher(r"Public Key Algorithm:\s*(.+)$", texte),
        "taille_cle": chercher(r"Public-Key:\s*\((\d+) bit\)", texte),
        "courbe": chercher(r"ASN1 OID:\s*(.+)$", texte),
        "algo_signature": chercher(r"Signature Algorithm:\s*(.+)$", texte),
    }


def analyser_tls(hote, port, nom_declare=None):
    resultat = {"type": "tls", "hote": hote, "port": port, "constats": []}
    raison = joindre(hote, port)
    if raison:
        resultat["erreur"] = raison
        return resultat

    # 1. On propose d'abord tous les échanges post-quantiques, puis du classique en secours.
    #    Si le serveur choisit le classique, c'est donc qu'il n'en accepte aucun autre.
    #    En cas d'échec, on redevient un client de plus en plus ancien, jusqu'à TLS 1.0.
    essais = (["-groups", "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:" + GROUPES_CLASSIQUES],
              ["-groups", GROUPES_CLASSIQUES], VIEUX_CLIENT, ("-tls1_1", *VIEUX_CLIENT), ("-tls1", *VIEUX_CLIENT))
    for rang, options in enumerate(essais):
        sortie = client_tls(hote, port, nom_declare, ["-brief", *options])
        # Un serveur muet coûterait DELAI secondes par essai : on s'arrête au deuxième silence
        if "Protocol version" in sortie or (rang and "délai dépassé" in sortie):
            break
    if "Protocol version" not in sortie:
        resultat["erreur"] = "Connexion TLS impossible : le port répond, mais pas en TLS"
        return resultat

    resultat["version_tls"] = chercher(r"Protocol version:\s*(.+)$", sortie)
    resultat["suite"] = chercher(r"Ciphersuite:\s*(.+)$", sortie)
    resultat["groupe"], resultat["taille_groupe"] = lire_groupe(sortie)
    resultat["certificat"] = analyser_certificat(hote, port, nom_declare, options)
    resultat["versions_obsoletes"] = versions_obsoletes_acceptees(hote, port, nom_declare)
    if rang and resultat["version_tls"] == "TLSv1.3":
        # ML-KEM demande TLS 1.3 : avec une version plus ancienne, la réponse est « non », sinon on ne sait pas
        resultat["pq_non_teste"] = True
        resultat["note"] = "Test post-quantique impossible depuis cette machine (OpenSSL < 3.5 ?)"

    # 2. Évaluation
    groupe = resultat["groupe"] or ""
    if any(g.lower() in groupe.lower() for g in GROUPES_PQ):
        resultat["constats"].append(("OK", "Échange de clés hybride post-quantique (" + groupe + ").", None))
    else:
        petite = groupe and famille(groupe, resultat["taille_groupe"]) == "petite courbe"
        resultat["constats"].append(("ÉLEVÉ", "Échange de clés classique (" + (groupe or "inconnu") +
                                     ") : exposé au risque « récolter maintenant, déchiffrer plus tard »." +
                                     (" Sa courbe fait moins de 384 bits, la taille minimale recommandée par l'ANSSI." if petite else ""),
                                     "tls_sans_pq"))

    version = resultat["version_tls"] or ""
    if version in ("TLSv1", "TLSv1.1", "SSLv3"):
        resultat["constats"].append(("CRITIQUE", f"Version {version} obsolète.", "tls_version_obsolete"))
    elif version == "TLSv1.2":
        resultat["constats"].append(("MOYEN", "TLS 1.2 : les groupes post-quantiques demandent TLS 1.3.", "tls_1_2"))

    if rang > 1 and version in ("TLSv1.2", "TLSv1.3"):
        resultat["constats"].append(("ÉLEVÉ", "Le serveur refuse une connexion aux réglages actuels : il a fallu baisser le niveau "
                                     "de sécurité du client.", "tls_reglage_faible"))

    autres = [v for v in resultat["versions_obsoletes"] if v != version]
    if autres:
        resultat["constats"].append(("ÉLEVÉ", "Le serveur accepte encore " + ", ".join(autres) +
                                     " : un attaquant peut forcer un repli vers ces versions abandonnées.",
                                     "tls_repli_obsolete"))

    cert = resultat["certificat"]
    if "erreur" not in cert:
        # La clé d'abord : une nouvelle clé demande un nouveau certificat, ce qui règle aussi une signature trop faible
        nom, taille = cle_certificat(cert)
        genre = famille(nom, taille)
        if nom.startswith("RSA") and genre == "interdit":
            resultat["constats"].append(("CRITIQUE", f"Clé RSA de {taille} bits : trop faible dès aujourd'hui.", "cert_rsa_court"))
        elif genre == "RSA court":
            resultat["constats"].append((niveau_echeance(genre), f"Clé RSA de {taille} bits dans le certificat : l'ANSSI recommande "
                                         "au moins 3072 bits depuis le 18/12/2026.", "cert_cle_a_agrandir"))
        elif genre in ("petite courbe", "interdit"):
            resultat["constats"].append((niveau_echeance(genre), f"Clé {nom} dans le certificat : l'ANSSI recommande au moins 384 bits. "
                                         f"Calendrier du NIST : {calendrier_nist(genre)}.", "cert_cle_a_agrandir"))
        signature = (cert.get("algo_signature") or "").lower()
        if "sha1" in signature or "md5" in signature:
            resultat["constats"].append(("CRITIQUE", "Certificat signé avec " + cert["algo_signature"] +
                                         " : algorithme de hachage cassé, une signature peut être falsifiée.", "cert_hachage"))
        elif "sha224" in signature or "sha512-224" in signature or "sha3-224" in signature:
            resultat["constats"].append(("ÉLEVÉ" if datetime.date.today() > FIN_SHA224 else "MOYEN", "Certificat signé avec "
                                         f"{cert['algo_signature']} : déconseillé par le NIST, interdit après le {jour(FIN_SHA224)}.", "cert_hachage"))
        detail = f"clé {nom}, signature {cert.get('algo_signature') or '?'}"
        if certificat_post_quantique(cert):
            resultat["constats"].append(("OK", f"Certificat post-quantique ({detail}).", None))
        else:
            debut = "Certificat en partie classique" if est_signature_pq(cert.get("algo_cle")) \
                or est_signature_pq(cert.get("algo_signature")) else "Certificat classique"
            resultat["constats"].append((niveau_echeance("classique"), f"{debut} ({detail}) : vulnérable au quantique à terme, "
                                         f"à remplacer par du post-quantique avant le {jour(FIN_CLASSIQUE)} (calendrier du NIST).", "cert_classique"))
        if cert["nom_ok"] is False:
            resultat["constats"].append(("ÉLEVÉ", f"Le certificat n'est pas au nom de « {nom_declare or hote} » "
                                         f"({'noms présents : ' + cert['noms'][:120] if cert['noms'] else 'aucun nom dans son champ SAN'}) : "
                                         "les clients affichent une erreur ou ne vérifient plus rien.", "cert_nom"))
        if cert["code_chaine"]:
            resultat["constats"].append(("ÉLEVÉ" if cert["code_chaine"] == "cert_autorite_expiree" else "MOYEN",
                                         f"Certificat non reconnu : {cert['chaine']}.", cert["code_chaine"]))
        jours, etat = cert["jours_restants"], cert["etat"]
        if etat == "EXPIRÉ":
            resultat["constats"].append(("CRITIQUE", f"Certificat expiré depuis le {date_fr(cert['expiration'])}.", "cert_a_renouveler"))
        elif etat == "PAS ENCORE VALIDE":
            resultat["constats"].append(("ÉLEVÉ", f"Certificat pas encore valide : il commence le {date_fr(cert['debut'])}.",
                                         "cert_pas_encore_valide"))
        elif etat == "URGENT":
            resultat["constats"].append(("ÉLEVÉ", f"Certificat à renouveler en urgence : il expire {dans_jours(jours)}.", "cert_a_renouveler"))
        elif etat == "À RENOUVELER":
            resultat["constats"].append(("MOYEN", f"Certificat à renouveler : il expire {dans_jours(jours)}.", "cert_a_renouveler"))
    else:
        resultat["constats"].append(("MOYEN", "Certificat non lu : sa date de fin n'est pas surveillée (" +
                                     cert["erreur"] + ").", "cert_non_lu"))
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


def cles_ssh(r):
    """Clés d'hôte classiques du serveur : [(nom lisible, taille)]. Les clés post-quantiques et DSA sont traitées à part."""
    cles = []
    for cle in r.get("cles_hote", []):
        if cle == "ssh-rsa":
            taille = r.get("tailles_cles", {}).get("RSA")
            cles.append((f"RSA {taille or '?'} bits", taille))
        elif cle == "ssh-ed25519":
            cles.append(("Ed25519", 256))
        elif cle.startswith("ecdsa-sha2-nistp"):
            cles.append((f"ECDSA P-{cle[16:]}", int(cle[16:])))
    return cles


def analyser_ssh(hote, port):
    resultat = {"type": "ssh", "hote": hote, "port": port, "constats": []}

    # 1. Type et taille des clés d'hôte du serveur
    sortie = lancer(["ssh-keyscan", "-T", "5", "-p", str(port), hote])
    cles = sorted(set(re.findall(r"^\S+\s+(ssh-\S+|ecdsa-\S+)", sortie, re.MULTILINE)))
    resultat["cles_hote"] = cles
    if not cles:
        resultat["erreur"] = joindre(hote, port) or "Le port répond, mais pas en SSH"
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
        resultat["constats"].append(("OK", "Échange de clés post-quantique accepté : " + ", ".join(kex_ok) + ".", None))
    elif not kex_serveur:
        resultat["constats"].append(("MOYEN", "Échange de clés non testé : le serveur n'a pas donné sa liste "
                                     "d'algorithmes.", "ssh_liste_non_lue"))
    else:
        resultat["constats"].append(("ÉLEVÉ", "Aucun échange de clés post-quantique : exposé au risque « récolter "
                                     "maintenant, déchiffrer plus tard ».", "ssh_sans_pq"))

    kex_sha1 = [k for k in kex_serveur if k.endswith("-sha1")]
    if kex_sha1:
        resultat["constats"].append(("ÉLEVÉ", "Échange de clés avec SHA-1 encore accepté (" + ", ".join(kex_sha1) +
                                     ") : SHA-1 est cassé.", "ssh_kex_sha1"))
    if "ssh-rsa" in signatures_serveur:
        resultat["constats"].append(("ÉLEVÉ", "Signature « ssh-rsa » (RSA avec SHA-1) encore acceptée.", "ssh_rsa_sha1"))
    if not kex_serveur:
        resultat["note"] = "Listes d'algorithmes du serveur non lues (ssh -vv sans réponse)."

    taille_rsa = resultat["tailles_cles"].get("RSA")
    if taille_rsa and taille_rsa < 2048:
        resultat["constats"].append(("CRITIQUE", f"Clé d'hôte RSA de {taille_rsa} bits : trop faible dès aujourd'hui.",
                                     "ssh_cle_courte"))
    if "ssh-dss" in cles or "ssh-dss" in signatures_serveur:
        resultat["constats"].append(("ÉLEVÉ", "Clé d'hôte DSA : interdite par le NIST dès maintenant.", "ssh_dsa"))
    classiques = [(nom, famille(nom, taille)) for nom, taille in cles_ssh(resultat)
                  if famille(nom, taille) != "interdit"]
    petites = [nom for nom, genre in classiques if genre == "petite courbe"]
    if petites:
        resultat["constats"].append((niveau_echeance("petite courbe"), f"Clés d'hôte à remplacer ({', '.join(petites)}) : l'ANSSI recommande "
                                     f"au moins 384 bits. Calendrier du NIST : {calendrier_nist('petite courbe')}.", "ssh_cle_a_agrandir"))
    if any(genre == "RSA court" for _, genre in classiques):
        resultat["constats"].append((niveau_echeance("RSA court"), f"Clé d'hôte RSA de {taille_rsa} bits : l'ANSSI recommande au moins "
                                     "3072 bits depuis le 18/12/2026.", "ssh_cle_a_agrandir"))
    signatures_pq = [s for s in signatures_serveur if est_signature_pq(s) and "-cert" not in s]
    if signatures_pq:
        resultat["constats"].append(("OK", "Clé d'hôte post-quantique proposée : " + ", ".join(signatures_pq) + ".", None))
    elif classiques:
        resultat["constats"].append((niveau_echeance("classique"), f"Clés d'hôte classiques ({', '.join(nom for nom, _ in classiques)}) : "
                                     "vulnérables au quantique à terme, à remplacer par du post-quantique avant le "
                                     f"{jour(FIN_CLASSIQUE)} (calendrier du NIST).", "ssh_cle_classique"))
    return resultat


# ----------------------------------------------------------------------
# Production de la CBOM (format CycloneDX 1.6)
# ----------------------------------------------------------------------
def produire_cbom(resultats):
    composants = []
    for r in resultats:
        ref = f"{r['type']}-{r['hote']}-{r['port']}"
        proprietes = [{"name": "cryptocarto:constat", "value": f"{niv} - {txt}"} for niv, txt, _ in r["constats"]]
        proprietes += [{"name": "cryptocarto:solution", "value": f"{txt} {sol['faire']}"} for _, txt, sol in a_corriger(r)]
        proprietes += [{"name": f"cryptocarto:{cle}", "value": r[cle]} for cle in ("importance", "responsable", "machine") if r.get(cle)]
        if r.get("maj"):
            proprietes.append({"name": "cryptocarto:mises_a_jour", "value": " - ".join(filter(None, (r["maj"]["etat"], r["maj"]["detail"])))})
        proprietes += [{"name": "cryptocarto:calendrier_nist", "value": f"{role}, {nom} : {avis_calendrier(role, nom, genre)[0]}"}
                       for role, nom, genre in usages(r)]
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
                        {"name": "cryptocarto:chaine", "value": cert.get("chaine") or ""},
                        {"name": "cryptocarto:nom_verifie", "value": NOM_VERIFIE[cert.get("nom_ok")]},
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
# Mises à jour : lues dans le relevé fait sur chaque serveur. La version vue depuis le réseau ne suffit pas,
# car Debian et Ubuntu corrigent les failles sans changer le numéro de version principal.
# ----------------------------------------------------------------------
def lire_releve(machine):
    """Relevé d'une machine, ou {"erreur": ...}. Son contenu finit dans des commandes à copier : tout nom de paquet,
    de version ou de service inattendu fait donc refuser le relevé entier."""
    try:
        with open(os.path.join(DOSSIER_RELEVES, machine + ".json"), encoding="utf-8") as f:
            releve = json.load(f)
        paquets_ok = all(re.fullmatch(r"[a-z0-9][a-z0-9+.:-]*", p["paquet"])
                         and all(re.fullmatch(r"[\w.+:~-]+", p[c]) for c in ("installe", "disponible"))
                         and {"a_jour", "securite", "suivi", "usages"} <= p.keys() for p in releve["paquets"])
        ecoute_ok = all({"port", "ancien"} <= x.keys() and all(re.fullmatch(r"\w[\w@:.+-]*", x[c] or "aucun") for c in ("programme", "service"))
                        for x in releve["ecoute"])
        if not paquets_ok or not ecoute_ok:
            return {"erreur": "relevé refusé, contenu inattendu"}
        releve["autres_securite"] = int(releve["autres_securite"])
        for champ in ("date", "listes_du", "fin_support"):
            if releve[champ]:
                releve[champ] = datetime.datetime.fromisoformat(releve[champ])
                if not releve[champ].tzinfo:
                    releve[champ] = releve[champ].replace(tzinfo=datetime.timezone.utc)
        return releve if releve["date"] else {"erreur": "relevé sans date"}
    except FileNotFoundError:
        return {"erreur": f"relevé introuvable ({DOSSIER_RELEVES}/{machine}.json)"}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {"erreur": "relevé illisible"}


def jour(date):
    return date.strftime("%d/%m/%Y")


def analyser_maj(r, releve, maintenant):
    """État des mises à jour d'un service, et ses constats. Sans preuve récente, l'état est « À VÉRIFIER », jamais « À JOUR »."""
    if "erreur" in releve:
        return {"etat": "À VÉRIFIER", "detail": releve["erreur"]}, []
    perime = lambda date, jours: date < maintenant - datetime.timedelta(days=jours)
    paquets = [p for p in releve["paquets"] if r["type"] in p["usages"]]
    programme = next((x for x in releve["ecoute"] if x["port"] == r["port"] and x["programme"]), None)
    a_redemarrer = programme and programme["ancien"] and (programme["service"] or programme["programme"])
    manque = [p for p in paquets if not p["a_jour"]]
    securite = [p for p in manque if p["securite"]]

    # Les paquets d'un même logiciel ont la même version : on les regroupe
    groupes = {}
    for p in manque:
        groupes.setdefault((p["installe"], p["disponible"], p["securite"]), []).append(p["paquet"])
    versions = [f"{', '.join(noms)} : {avant} → {apres}{' (sécurité)' if secu else ''}"
                for (avant, apres, secu), noms in sorted(groupes.items(), key=lambda g: not g[0][2])]
    doutes = []
    if perime(releve["date"], RELEVE_JOURS):
        doutes.append(f"relevé trop ancien ({jour(releve['date'])})")
    if not releve["listes_du"]:
        doutes.append("aucune liste de correctifs de sécurité sur cette machine, lancer « sudo apt update »")
    elif perime(releve["listes_du"], LISTE_JOURS):
        doutes.append(f"liste des correctifs trop ancienne ({jour(releve['listes_du'])}), lancer « sudo apt update »")
    sans_depot = [p["paquet"] for p in paquets if not p["suivi"]]
    if sans_depot:
        doutes.append(f"aucun dépôt ne suit {', '.join(sans_depot)}")
    if not paquets:
        doutes.append("aucun paquet de cryptographie connu sur cette machine")
    if not programme:
        doutes.append(f"programme du port {r['port']} non reconnu, relancer le relevé avec sudo")
    elif programme["programme"] in CONTENEURS:
        doutes.append("service dans un conteneur, dont les paquets ne sont pas relevés")

    constats, etat = [], None
    if securite:
        etat = "SÉCURITÉ"
        constats.append(("ÉLEVÉ", f"Correctif de sécurité en attente sur {r['machine']} : "
                                  f"{', '.join(p['paquet'] for p in securite)}.", "maj_securite"))
    if a_redemarrer:
        etat = etat or "À REDÉMARRER"
        constats.append(("ÉLEVÉ", f"Mise à jour installée sur {r['machine']}, mais l'ancienne version tourne encore : "
                                  f"{a_redemarrer}.", "maj_redemarrer"))
    if releve["fin_support"] and releve["fin_support"] < maintenant:
        etat = etat or "FIN DE SUPPORT"
        constats.append(("ÉLEVÉ", f"Système de {r['machine']} en fin de support standard depuis le "
                                  f"{jour(releve['fin_support'])}.", "maj_fin_support"))
    etat = etat or ("À VÉRIFIER" if doutes else "DISPONIBLE" if manque else "À JOUR")
    detail = versions + ([f"{a_redemarrer} garde l'ancienne version en mémoire"] if a_redemarrer else []) + doutes
    if releve["autres_securite"]:
        detail.append(f"hors cryptographie, {releve['autres_securite']} autre(s) correctif(s) de sécurité en attente sur cette machine")
    return {"etat": etat, "detail": " ; ".join(detail) or None,
            "reperes": {"{machine}": r["machine"], "{services}": programme["service"] or f"(le service qui lance {programme['programme']})" if a_redemarrer else "",
                        "{paquets}": " ".join(p["paquet"] for p in securite)}}, constats


def ajouter_mises_a_jour(resultats):
    """Complète les services dont la cible donne une machine. Les constats passent devant ceux de même gravité :
    un correctif déjà publié est le plus simple et le plus urgent à appliquer."""
    maintenant = datetime.datetime.now(datetime.timezone.utc)
    releves = {m: lire_releve(m) for m in {r["machine"] for r in resultats if r.get("machine")}}
    for r in resultats:
        if r.get("machine"):
            r["maj"], constats = analyser_maj(r, releves[r["machine"]], maintenant)
            r["releve"] = releves[r["machine"]]
            if "erreur" not in r:
                r["constats"] = constats + r["constats"]


# ----------------------------------------------------------------------
# Échéances des certificats
# ----------------------------------------------------------------------
COULEURS_ETAT = {"EXPIRÉ": "#9b1c1c", "URGENT": "#b4531a", "PAS ENCORE VALIDE": "#b4531a",
                 "À RENOUVELER": "#8a6d12", "VALIDE": "#2f6f4f"}


NOM_VERIFIE = {True: "correct", False: "ne correspond pas", None: "non contrôlé (ajouter nom= dans le fichier de cibles)"}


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
    return min((n for n, _, _ in r["constats"]), key=NIVEAUX.index, default=None)


def post_quantique(r):
    """OUI ou NON : le service accepte-t-il un échange de clés post-quantique (ML-KEM, ou sntrup761 en SSH) ?
    None si on n'a pas pu le tester : une absence de réponse n'est pas un « non »."""
    if "erreur" in r or r.get("pq_non_teste"):
        return None
    return "OUI" if echange_post_quantique(r) else "NON"


def priorite(niveau, importance):
    """De 1 (à traiter en premier) à 4 : la gravité du problème, puis l'importance du serveur.
    Critique sur un serveur important : 1. Un cran de moins en gravité ou en importance : un rang de plus.
    Sans importance donnée, le serveur compte comme « normale ». Un service non vérifié (niveau None) compte comme élevé.
    Un constat FAIBLE relève de la planification : il n'a pas de priorité."""
    if niveau in ("FAIBLE", "OK"):
        return None
    gravite = {"CRITIQUE": 0, "ÉLEVÉ": 1, None: 1, "MOYEN": 2}[niveau]
    return min(4, 1 + gravite + IMPORTANCES.index(importance or "normale"))


def priorite_service(r):
    """Priorité du service, d'après son constat le plus grave ou sa note si elle est encore plus mauvaise."""
    if etat_service(r) == "NON VÉRIFIÉ" and pire_constat(r) != "CRITIQUE":
        return priorite(None, r.get("importance"))
    note = note_service(r)
    selon_note = "CRITIQUE" if note < 25 else "ÉLEVÉ" if note < 50 else "MOYEN" if note < 75 else "OK"
    return priorite(min(pire_constat(r) or "OK", selon_note, key=NIVEAUX.index), r.get("importance"))


def a_corriger(r):
    """Problèmes du service, du plus grave au moins grave : (niveau, texte, solution).
    Un service injoignable n'a pas de niveau, car rien n'a été mesuré, mais il a quand même une solution."""
    if "erreur" in r:
        return [(None, r["erreur"] + ".", solution(r, r["type"] + "_injoignable"))]
    return [(n, t, solution(r, code)) for n, t, code in sorted(r["constats"], key=lambda c: NIVEAUX.index(c[0])) if code]


def lister_services(resultats):
    """Tous les services testés, sains compris, dans l'ordre du fichier de cibles.
    Chaque ligne a les mêmes champs (null si l'information n'existe pas), pour être rangée dans une table.
    La note est null si le service est injoignable : sans mesure, elle vaudrait 100 à tort."""
    services = []
    for r in resultats:
        cert = r.get("certificat", {})
        problemes = a_corriger(r)
        _, probleme, sol = problemes[0] if problemes else (None, None, {})
        services.append({"service": f"{r['hote']}:{r['port']}", "type": r["type"], "etat": etat_service(r),
                         "note": None if "erreur" in r else note_service(r),
                         "expire_le": cert.get("expiration"), "jours_restants": cert.get("jours_restants"),
                         "raison": r.get("erreur") or cert.get("erreur"), "pire_constat": pire_constat(r),
                         "post_quantique": post_quantique(r),
                         # Le problème le plus grave et sa solution ; les autres sont dans rapport.html
                         "probleme": probleme, "solution": sol.get("faire"),
                         "verification": f"{sol['commande']}  # attendu : {sol['attendu']}" if sol else None,
                         "source": sol.get("lien"),
                         "autres_problemes": sum(1 for n, _, _ in problemes[1:] if n != "FAIBLE"),
                         "importance": r.get("importance"), "responsable": r.get("responsable"),
                         "priorite": priorite_service(r),
                         "mises_a_jour": r.get("maj", {}).get("etat"), "maj_detail": r.get("maj", {}).get("detail")})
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


def usages(r):
    """Algorithmes vus sur un service : [(rôle, nom, famille)]. Échange de clés et signature sont séparés : le premier protège
    les données contre une écoute enregistrée aujourd'hui, la seconde l'identité du serveur au moment de la connexion."""
    if "erreur" in r:
        return []
    echange, cle = "Échange de clés", "Clé du certificat" if r["type"] == "tls" else "Clé d'hôte SSH"
    if r["type"] == "tls":
        nom, cert = r.get("groupe"), r.get("certificat", {})
        liste = [(echange, nom, "hybride" if echange_post_quantique(r) else famille(nom, r.get("taille_groupe")))] if nom else []
        if "erreur" in cert:
            return liste
        nom, taille = cle_certificat(cert)
        return liste + [(cle, nom, "post-quantique" if est_signature_pq(nom) else famille(nom, taille))]
    kex_pq = r.get("kex_pq", [])
    liste = [(echange, k, "hybride") for k in kex_pq if "mlkem" in k] or [(echange, k, "sntrup") for k in kex_pq[:1]]
    if not liste:
        for k in r.get("kex_serveur", []):
            if k.startswith(("curve25519", "ecdh-sha2-nistp256")):
                liste.append((echange, k, "petite courbe"))
            elif k.startswith(("ecdh-", "diffie-", "curve448")) and not k.endswith("-sha1"):
                liste.append((echange, k, "classique"))
    liste += [(cle, nom, famille(nom, taille)) for nom, taille in cles_ssh(r)]
    liste += [(cle, "DSA", "interdit")] if "ssh-dss" in r.get("cles_hote", []) + r.get("signatures_serveur", []) else []
    return liste + [(cle, s, "post-quantique") for s in r.get("signatures_serveur", []) if est_signature_pq(s) and "-cert" not in s]


def avis_calendrier(role, nom, genre):
    """(calendrier du NIST, avis de l'ANSSI) pour un algorithme."""
    if genre == "hybride":
        return "accepté, sans date de fin", "recommandé dès que possible"
    if genre == "sntrup":
        return "non normalisé par le NIST, préférer mlkem768x25519-sha256", "hybride, mais ML-KEM est le choix des normes"
    if genre == "post-quantique":
        return "accepté, sans date de fin", "à combiner avec un algorithme classique"
    nist = calendrier_nist(genre)
    if "25519" in nom and role == "Échange de clés":
        nist = "X25519 n'est pas cité par le NIST ; compté ici avec les petites courbes : " + nist
    if genre == "interdit":
        return nist, "à remplacer tout de suite"
    if genre == "petite courbe":
        return nist, "trop court : 384 bits au moins"
    if genre == "RSA court":
        return nist, "trop court : 3072 bits au moins"
    return nist, "à rendre hybride avec ML-KEM dès que possible" if role == "Échange de clés" \
        else "taille suffisante en attendant le post-quantique"


def section_calendrier(resultats):
    """Un algorithme par ligne, l'échéance la plus proche en haut, avec les services qui l'utilisent."""
    e, lignes, vus = html.escape, [], {}
    for r in resultats:
        for usage in usages(r):
            service = f"{r['type'].upper()} {r['hote']}:{r['port']}"
            if service not in vus.setdefault(usage, []):
                vus[usage].append(service)
    ordre = ["interdit", "petite courbe", "RSA court", "classique", "sntrup", "hybride", "post-quantique"]
    for (role, nom, genre), services in sorted(vus.items(), key=lambda v: (ordre.index(v[0][2]), v[0][0], v[0][1])):
        nist, anssi = avis_calendrier(role, nom, genre)
        lignes.append(f'<tr><td><strong>{e(nom)}</strong><br><span class="aide">{role}</span></td><td>{e(", ".join(services))}</td>'
                      f'<td>{e(nist[0].upper() + nist[1:])}</td><td>{e(anssi[0].upper() + anssi[1:])}</td></tr>')
    if not lignes:
        return '<p class="aide">Aucun algorithme lu dans cette analyse.</p>'
    return ('<div class="defile"><table class="echeances"><thead><tr><th>Algorithme</th><th>Utilisé par</th><th>Calendrier du NIST</th>'
            f'<th>Avis de l\'ANSSI</th></tr></thead><tbody>{"".join(lignes)}</tbody></table></div>')


COULEURS_MAJ = {"SÉCURITÉ": "#b4531a", "À REDÉMARRER": "#b4531a", "FIN DE SUPPORT": "#b4531a", "À VÉRIFIER": "#4a5568",
                "DISPONIBLE": "#4d5f8a", "À JOUR": "#2f6f4f"}


def section_mises_a_jour(resultats):
    e, lignes = html.escape, []
    for r in sorted((r for r in resultats if r.get("maj")), key=lambda r: list(COULEURS_MAJ).index(r["maj"]["etat"])):
        m, releve = r["maj"], r["releve"]
        origine = (f'{e(str(releve.get("systeme")))}<br><span class="aide">relevé du {jour(releve["date"])}</span>'
                   if "erreur" not in releve else "")
        lignes.append(f'<tr><td><span class="niv" style="background:{COULEURS_MAJ[m["etat"]]}">{m["etat"]}</span></td>'
                      f'<td><strong>{e(r["type"].upper())} {e(r["hote"])}:{r["port"]}</strong></td>'
                      f'<td><strong>{e(r["machine"])}</strong><br>{origine}</td><td>{e(m["detail"] or "Rien à installer.")}</td></tr>')
    sans = sum(1 for r in resultats if not r.get("maj"))
    reste = f'<p class="aide">{sans} service(s) sans relevé : leurs mises à jour ne sont pas connues.</p>' if sans else ""
    if not lignes:
        return reste
    return ('<div class="defile"><table class="echeances"><thead><tr><th>État</th><th>Service</th><th>Machine</th>'
            f'<th>Détail</th></tr></thead><tbody>{"".join(lignes)}</tbody></table></div>{reste}')


def section_priorites(resultats):
    """Un service par ligne, le plus urgent en haut. À priorité égale, le problème le plus grave passe devant."""
    e, lignes = html.escape, []
    rang = lambda r: (priorite_service(r) or 9, NIVEAUX.index(pire_constat(r) or "ÉLEVÉ"))
    for r in sorted(resultats, key=rang):
        p, problemes = priorite_service(r), a_corriger(r)
        badge = f'<span class="niv" style="background:{COULEURS_PRIORITE[p]}">PRIORITÉ {p}</span>' if p else "Rien d'urgent"
        lignes.append(f'<tr><td>{badge}</td><td><strong>{e(r["type"].upper())} {e(r["hote"])}:{r["port"]}</strong></td>'
                      f'<td>{e(r.get("responsable") or "à définir")}</td><td>{r.get("importance") or "à définir"}</td>'
                      f'<td>{e(problemes[0][1] if problemes else "Aucun problème")}</td></tr>')
    return ('<div class="defile"><table class="echeances"><thead><tr><th>Priorité</th><th>Service</th><th>Responsable</th>'
            f'<th>Importance</th><th>Problème le plus grave</th></tr></thead><tbody>{"".join(lignes)}</tbody></table></div>')


def plan_d_action(resultats):
    """Une action par problème et par solution, avec tous les serveurs concernés : on la fait une fois pour tous.
    La plus urgente en premier ; à égalité, la plus grave, puis celle qui règle le plus de serveurs."""
    actions = {}
    for r in resultats:
        for niveau, texte, sol in a_corriger(r):
            a = actions.setdefault((sol["titre"], niveau, sol["faire"]), {"niveau": niveau, "sol": sol, "services": []})
            a["services"].append((priorite(niveau, r.get("importance")), r, texte, sol))
    for a in actions.values():
        a["services"].sort(key=lambda s: s[0] or 9)
        a["priorite"] = a["services"][0][0]
    return sorted(actions.values(), key=lambda a: (a["priorite"] or 9, NIVEAUX.index(a["niveau"] or "ÉLEVÉ"), -len(a["services"])))


PERIODES = {1: "À faire en premier (priorité 1)", 2: "Ensuite (priorité 2)", 3: "Puis (priorité 3)", 4: "Quand le reste est fait (priorité 4)",
            None: "À prévoir, sans urgence"}


def section_plan(plan):
    e, page, periode = html.escape, [], 0
    for rang, a in enumerate(plan, 1):
        if a["priorite"] != periode:
            periode = a["priorite"]
            page.append(f'<li class="periode"><h3>{PERIODES[periode]}</h3></li>')
        sol, niveau, n = a["sol"], a["niveau"], len(a["services"])
        filtre, couleur = (f' data-niv="{niveau}"', COULEURS[niveau]) if niveau else ("", "#4a5568")
        serveurs = "".join(
            f'<li><strong>{e(r["type"].upper())} {e(r["hote"])}:{r["port"]}</strong>{e(" (" + r["responsable"] + ")") if r.get("responsable") else ""}'
            f'{f", priorité {p}" if p and p != a["priorite"] else ""} : {e(texte)}<br><code>{e(s["commande"])}</code><br>Attendu : {e(s["attendu"])}</li>'
            for p, r, texte, s in a["services"])
        source = f'<dt>Source</dt><dd><a href="{e(sol["lien"])}">{e(sol["source"])}</a></dd>' if sol["lien"] else ""
        page.append(
            f'<li id="action-{rang}"{filtre}><h4>{rang}. {e(sol["titre"])} <span class="niv" style="background:{couleur}">{niveau or "NON VÉRIFIÉ"}</span></h4>'
            f'<dl class="solution"><dt>Pourquoi</dt><dd>{e(sol["pourquoi"])}</dd><dt>À faire</dt><dd>{e(sol["faire"])}</dd>{source}'
            f'<dt>Où, et comment vérifier</dt><dd><details{" open" if n <= 3 else ""}><summary>{n} service{"s" if n > 1 else ""}</summary>'
            f'<ul class="serveurs">{serveurs}</ul></details></dd></dl></li>')
    return "".join(page) or "<li>Aucune action nécessaire.</li>"


def premieres_actions(plan):
    urgentes = [(rang, a) for rang, a in enumerate(plan, 1) if a["priorite"]][:3]
    if not urgentes:
        return "<p>Rien d'urgent dans ce que CryptoCarto contrôle.</p>"
    lignes = "".join(f'<li><a href="#action-{rang}"><strong>{html.escape(a["sol"]["titre"])}</strong></a> sur {len(a["services"])} '
                     f'service{"s" if len(a["services"]) > 1 else ""}. {html.escape(a["sol"]["pourquoi"])}</li>' for rang, a in urgentes)
    return f'<p>Les premières actions, à lire dans l\'ordre :</p><ol class="premieres">{lignes}</ol>'


def section_hors_champ():
    e = html.escape
    lignes = "".join(f"<tr><td><strong>{e(sujet)}</strong></td><td>{e(question)}</td><td>{e(chapitre or 'à contrôler à part')}</td></tr>"
                     for sujet, question, chapitre in HORS_CHAMP)
    return ('<p>CryptoCarto contrôle seulement le chiffrement des services listés. Une bonne note ici ne veut pas dire que l\'entreprise est bien protégée. '
            f'Le <a href="{ANSSI_HYGIENE}">guide d\'hygiène informatique de l\'ANSSI</a> (42 mesures) aide à contrôler le reste.</p>'
            f'<div class="defile"><table class="echeances"><thead><tr><th>Sujet</th><th>Question à se poser</th><th>Chapitre du guide</th></tr></thead><tbody>{lignes}</tbody></table></div>')


# ----------------------------------------------------------------------
# Rapport HTML : tableau de bord autonome (aucune ressource externe, fonctionne hors ligne)
# ----------------------------------------------------------------------
NIVEAUX = ["CRITIQUE", "ÉLEVÉ", "MOYEN", "FAIBLE", "OK"]
COULEURS = {"CRITIQUE": "#9b1c1c", "ÉLEVÉ": "#b4531a", "MOYEN": "#8a6d12", "FAIBLE": "#4a5568", "OK": "#2f6f4f"}
COULEURS_PRIORITE = {1: "#9b1c1c", 2: "#b4531a", 3: "#8a6d12", 4: "#4a5568"}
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
    notes = [max(0, 100 - sum(POIDS[n] for n, _, _ in r.get("constats", [])))
             for r in resultats if "erreur" not in r]
    note = round(sum(notes) / len(notes)) if notes else 0
    lettre = "A" if note >= 90 else "B" if note >= 75 else "C" if note >= 50 else "D" if note >= 25 else "E"
    return note, lettre


def note_service(r):
    return max(0, 100 - sum(POIDS[n] for n, _, _ in r.get("constats", [])))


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


def produire_rapport(resultats, chemin, contexte=None):
    e = html.escape
    compteurs = {n: 0 for n in NIVEAUX}
    for r in resultats:
        for n, _, _ in r.get("constats", []):
            compteurs[n] += 1
    note, lettre = calculer_note(resultats)
    couleur_note = {"A": "#2f6f4f", "B": "#4d7a3a", "C": "#8a6d12", "D": "#b4531a", "E": "#9b1c1c"}[lettre]

    # Compteurs cliquables (ils servent aussi de filtres)
    tuiles = "".join(
        f'<button class="tuile" data-filtre="{n}" style="border-top:5px solid {COULEURS[n]}">'
        f'<span class="nombre">{compteurs[n]}</span><span class="libelle">{n}</span></button>'
        for n in NIVEAUX)

    plan = plan_d_action(resultats)
    accord = "".join(f"<p>{e(cle)} : {e(valeur)}</p>" for cle, valeur in (contexte or {}).items() if valeur)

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
            details += [("Version", r.get("version_tls")), ("Suite", r.get("suite")),
                        ("Échange de clés", r.get("groupe")),
                        ("Certificat", cle_certificat(c)[0] if c.get("algo_cle") else "non lu"),
                        ("Nom du certificat", NOM_VERIFIE[c.get("nom_ok")] if "erreur" not in c else "non lu"),
                        ("Autorité", c.get("chaine") or "non lue"),
                        ("Signature", c.get("algo_signature")), ("Expiration", f'{date_fr(c.get("expiration"))} ({c.get("etat", "non lu")})'),
                        ("Versions obsolètes", ", ".join(r.get("versions_obsoletes", [])) or "aucune")]
        else:
            tailles = r.get("tailles_cles", {})
            details += [("Clés d'hôte", ", ".join(f"{t} {b} bits" for t, b in tailles.items())
                         or ", ".join(r.get("cles_hote", []))),
                        ("Échanges de clés", ", ".join(r.get("kex_serveur", [])) or "non lus"),
                        ("Signatures", ", ".join(r.get("signatures_serveur", [])) or "non lues"),
                        ("Échange post-quantique", ", ".join(r.get("kex_pq", [])) or "aucun")]
        details += [("Responsable", r.get("responsable") or "à définir"), ("Importance", r.get("importance") or "à définir")]
        if r.get("note"):
            details.append(("Remarque", r["note"]))
        dl = "".join(f"<dt>{e(k)}</dt><dd>{e(str(v))}</dd>" for k, v in details)
        constats = "".join(
            f'<li data-niv="{n}"><span class="niv" style="background:{COULEURS[n]}">{n}</span> {e(t)}</li>'
            for n, t, _ in sorted(r["constats"], key=lambda x: NIVEAUX.index(x[0])))
        niveaux_carte = " ".join(sorted({n for n, _, _ in r["constats"]}))
        pire = min((NIVEAUX.index(n) for n, _, _ in r["constats"]), default=4)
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
dl.solution{{margin:8px 0 18px;padding:10px 14px;background:#f4f3ef;border-radius:8px}}
.plan h3{{margin:22px 0 4px;border-bottom:2px solid #ddd8cc;padding-bottom:4px}} .plan h4{{margin:0;font-size:1em}}
.premieres li{{margin:.4em 0}} summary{{cursor:pointer;font-weight:600}} ul.serveurs{{padding-left:18px;margin:6px 0}}
code{{font-size:.95em;word-break:break-all;user-select:all}}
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
<p>Analyse du {date} · {len(resultats)} service(s) · CryptoCarto {VERSION}</p>{accord}</div>
<div class="note"><div class="lettre" style="background:{couleur_note}">{lettre}</div>
<div><strong>Note globale : {note}/100</strong><br><span class="aide">moyenne des services, chacun noté sur 100</span></div></div></header>
<h2>Tableau de bord</h2>{tableau_de_bord(resultats, compteurs)}
<h2>Par où commencer</h2><section class="bloc">{premieres_actions(plan)}{section_priorites(resultats)}
<p class="aide">La priorité va de 1 à 4 : la gravité du problème, puis l'importance du serveur. Un problème critique sur un serveur important
passe en premier. L'importance et le responsable se notent dans le fichier de cibles ; sans importance, le serveur compte comme « normale ».
Ce rapport parle seulement du chiffrement : voir <a href="#hors-champ">ce que CryptoCarto ne voit pas</a>.</p></section>
<h2>Mises à jour</h2><section class="bloc">{section_mises_a_jour(resultats)}
<p class="aide">Lues dans le relevé fait sur chaque serveur par releve_maj.py. « À JOUR » concerne les paquets de cryptographie
fournis par le système (OpenSSL, OpenSSH, serveurs web et de messagerie), pas un logiciel installé autrement ni dans un conteneur.</p></section>
<h2>Échéances des certificats</h2><section class="bloc">{section_echeances(resultats)}
<p class="aide">« À renouveler » : moins de 30 jours, ou moins d'un tiers de la durée de vie pour les certificats courts.
« Urgent » : moins de 7 jours, ou moins de 10 %.</p></section>
<h2>Calendrier des algorithmes</h2><section class="bloc">{section_calendrier(resultats)}
<p class="aide">Sources : <a href="{NIST_PQC[1]}">calendrier du NIST du 30/12/2026</a> et <a href="{ANSSI_AVIS[1]}">avis de l'ANSSI du 18/12/2026</a>.
Les dates du NIST obligent l'administration américaine ; pour une entreprise française, ce sont des repères. Un algorithme classique reste
accepté quand il est combiné à ML-KEM. Pour un service hybride, l'échange classique encore proposé aux vieux clients n'est pas listé.</p></section>
<h2>Filtrer par gravité</h2><div class="tuiles">{tuiles}</div>
<p class="aide">Cliquez sur un niveau pour n'afficher que ces constats. Cliquez à nouveau pour tout réafficher.</p>
<h2>Plan d'action, par priorité</h2><section class="bloc">
<p>CryptoCarto conseille et ne modifie aucun serveur. Avant une correction : garder une copie de la configuration et essayer
d'abord sur un serveur de test. Les commandes de vérification demandent OpenSSL 3.5 ou plus.</p><ul class="plan">{section_plan(plan)}</ul></section>
<h2 id="hors-champ">Ce que CryptoCarto ne voit pas</h2><section class="bloc">{section_hors_champ()}</section>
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
window.addEventListener("beforeprint", function () {{ document.querySelectorAll("details").forEach(function (d) {{ d.open = true; }}); }});
</script></body></html>"""
    with open(chemin, "w", encoding="utf-8") as f:
        f.write(page)


# ----------------------------------------------------------------------
def analyser(cible, places):
    """Analyse un service. Un imprévu sur un serveur ne doit pas faire perdre les résultats des autres."""
    commun = {cle: cible[cle] for cle in ("importance", "responsable", "machine", "nom")}
    try:
        with places[cible["hote"]]:
            resultat = (analyser_tls(cible["hote"], cible["port"], cible["nom"]) if cible["type"] == "tls"
                        else analyser_ssh(cible["hote"], cible["port"]))
    except Exception as e:
        resultat = {"type": cible["type"], "hote": cible["hote"], "port": cible["port"], "constats": [],
                    "erreur": f"Analyse interrompue ({type(e).__name__} : {e})"}
    return {**resultat, **commun}


def analyser_tout(cibles, suivi=None):
    """Analyse plusieurs services à la fois. Les résultats gardent l'ordre du fichier de cibles.
    suivi : fonction appelée avec le nombre de services terminés (utile à inventaire.py)."""
    places = {c["hote"]: threading.Semaphore(PAR_ADRESSE) for c in cibles}
    with concurrent.futures.ThreadPoolExecutor(SIMULTANES) as equipe:
        travaux = {equipe.submit(analyser, c, places): c for c in cibles}
        for fait, travail in enumerate(concurrent.futures.as_completed(travaux), 1):
            c = travaux[travail]
            print(f"[{fait}/{len(cibles)}] {c['type'].upper()} {c['hote']}:{c['port']}", flush=True)
            if suivi:
                suivi(fait)
        return [t.result() for t in travaux]


def ecrire_resultats(resultats, contexte=None):
    """Écrit cbom.json, rapport.html et alertes.json dans le dossier courant. Renvoie le contenu de alertes.json."""
    ajouter_mises_a_jour(resultats)
    with open("cbom.json", "w", encoding="utf-8") as f:
        json.dump(produire_cbom(resultats), f, indent=2, ensure_ascii=False)
    produire_rapport(resultats, "rapport.html", contexte)
    alertes = produire_alertes(resultats)
    with open("alertes.json", "w", encoding="utf-8") as f:
        json.dump(alertes, f, indent=2, ensure_ascii=False)
    return alertes


def main():
    if len(sys.argv) != 2:
        print("Usage : python3 cryptocarto.py cibles.txt")
        sys.exit(1)
    alertes = ecrire_resultats(analyser_tout(lire_cibles(sys.argv[1])), lire_contexte(sys.argv[1]))

    for a in alertes["alertes"]:
        print(f"  [{a['etat']}] {a['service']} : fin le {date_fr(a['expire_le'])}")
    for a in alertes["non_verifies"]:
        print(f"  [NON VÉRIFIÉ] {a['service']} : {a['raison']}")
    print("Terminé : cbom.json (CBOM CycloneDX), rapport.html (rapport lisible) et alertes.json (certificats et état des services).")


if __name__ == "__main__":
    main()
