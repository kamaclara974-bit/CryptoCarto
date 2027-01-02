#!/bin/bash
# Ouvre ou ferme la lecture des résultats de CryptoCarto par un autre Grafana.
#   bash partage.sh ouvrir 10.0.0.5   (adresse de la machine où tourne l'autre Grafana)
#   bash partage.sh etat
#   bash partage.sh fermer
# Ouvert : une seule adresse, un seul compte, en lecture, sur trois vues, avec une connexion chiffrée (TLS 1.3).
# Tout le reste est refusé par la base avant même le mot de passe. La base redémarre quelques secondes.
umask 077
set -Eeuo pipefail

DOSSIER="$HOME/partage-grafana"
DONNEES=/var/lib/postgresql/data
arret() { echo "ARRÊT : $*" >&2; exit 1; }
d() { sudo docker "$@"; }
sql() { d exec -i postgres psql -v ON_ERROR_STOP=1 -qAt -U postgres -d supervision "$@"; }
dans() { d exec -u postgres postgres sh -c "$1"; }

attendre() {
  for _ in $(seq 40); do d exec postgres pg_isready -q -U postgres -d supervision 2>/dev/null && return 0; sleep 1; done
  return 1
}

publie() { [ -n "$(d port postgres 5432/tcp 2>/dev/null)" ]; }

# Recrée le conteneur avec ou sans port ouvert. Les données restent dans le volume pg_data. Au moindre problème, l'ancien revient.
recreer() {
  local image
  image=$(d inspect -f '{{.Image}}' postgres)
  d rm -f postgres_avant >/dev/null 2>&1 || true
  d stop postgres >/dev/null
  d rename postgres postgres_avant
  if d run -d --name postgres --restart unless-stopped --network chaine "$@" -v pg_data:$DONNEES "$image" >/dev/null && attendre; then
    d rm postgres_avant >/dev/null
  else
    d rm -f postgres >/dev/null 2>&1 || true
    d rename postgres_avant postgres
    d start postgres >/dev/null
    attendre || true
    return 1
  fi
}

verifier_base() {
  [ "$(d inspect -f '{{.State.Running}}' postgres 2>/dev/null)" = true ] || arret "le conteneur postgres ne tourne pas."
  [ "$(d inspect -f '{{range .Mounts}}{{.Name}}:{{.Destination}} {{end}}' postgres)" = "pg_data:$DONNEES " ] || arret "le conteneur postgres n'est pas celui du guide. Envoyer une capture."
  [ "$(d inspect -f '{{range $n, $_ := .NetworkSettings.Networks}}{{$n}} {{end}}' postgres)" = "chaine " ] || arret "le réseau de postgres n'est pas celui du guide. Envoyer une capture."
}

fermer() {
  verifier_base
  if publie; then recreer || arret "la base n'a pas redémarré sans le port. L'ancienne est revenue, le partage est encore ouvert."; fi
  dans "if [ -f $DONNEES/pg_hba.conf.avant-partage ]; then mv $DONNEES/pg_hba.conf.avant-partage $DONNEES/pg_hba.conf; fi; rm -f $DONNEES/partage.crt $DONNEES/partage.key"
  sql <<'SQL'
ALTER SYSTEM RESET ssl; ALTER SYSTEM RESET ssl_cert_file; ALTER SYSTEM RESET ssl_key_file;
ALTER SYSTEM RESET ssl_ecdh_curve; ALTER SYSTEM RESET ssl_min_protocol_version;
SELECT pg_reload_conf() \g /dev/null
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'partage_lit' \g /dev/null
DO $$ BEGIN IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'partage_lit') THEN DROP OWNED BY partage_lit; DROP ROLE partage_lit; END IF; END $$;
GRANT TEMPORARY ON DATABASE supervision TO PUBLIC;
SQL
  rm -f "$DOSSIER/a-transmettre/mot-de-passe.txt" "$DOSSIER/partage.key"
  echo "Le partage est fermé : port retiré, compte supprimé. Les données et les vues restent."
}

echec() { trap - ERR; echo "Un problème est arrivé : je referme tout." >&2; fermer >&2; arret "le partage n'est pas ouvert, la base est comme avant. Envoyer une capture."; }

ouvrir() {
  local autre="${1:-}" ici mdp
  python3 - "$autre" 2>/dev/null <<'PY' || arret "adresse non valable. Il faut une adresse interne, comme 10.0.0.5."
import ipaddress, sys
a = ipaddress.IPv4Address(sys.argv[1])
sys.exit(not any(a in ipaddress.ip_network(r) for r in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
PY
  verifier_base
  [ "$(sql -c "SELECT count(*) FROM pg_views WHERE schemaname = 'partage'")" = 3 ] || arret "les vues manquent. Faire d'abord la partie 1."
  ici=$(ip -4 route get "$autre" | grep -oP 'src \K[0-9.]+') || arret "aucune route vers $autre."
  [ "$ici" != "$autre" ] || arret "c'est l'adresse de cette machine. Il faut celle de l'autre Grafana."
  if ! publie && [ -n "$(sudo ss -Hltn 'sport = :5432')" ]; then arret "le port 5432 est déjà pris sur cette machine."; fi
  install -d -m 700 "$DOSSIER" "$DOSSIER/a-transmettre"
  d exec postgres pg_dump -U postgres supervision > "$DOSSIER/sauvegarde-$(date +%Y%m%d-%H%M%S).sql"

  trap echec ERR
  # 1. Certificat au nom de cette adresse, deux ans. Gardé s'il convient encore.
  local crt="$DOSSIER/a-transmettre/certificat-base.pem" cle="$DOSSIER/partage.key"
  if [ ! -f "$cle" ] || ! openssl x509 -in "$crt" -noout -checkend 5184000 >/dev/null 2>&1 \
    || [[ "$(openssl x509 -in "$crt" -noout -checkip "$ici")" != *"does match"* ]]; then
    openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -days 730 -keyout "$cle" -out "$crt" \
      -subj "/CN=Base CryptoCarto" -addext "subjectAltName=IP:$ici" -addext "basicConstraints=critical,CA:FALSE" 2>/dev/null
    chmod 600 "$cle"
  fi
  d exec -i -u postgres postgres sh -c "umask 077; cat > $DONNEES/partage.key" < "$cle"
  d exec -i -u postgres postgres sh -c "cat > $DONNEES/partage.crt" < "$crt"

  # 2. Le compte : lecture seule, dix connexions au plus, trois vues
  [ -s "$DOSSIER/a-transmettre/mot-de-passe.txt" ] || (umask 077; openssl rand -hex 24 > "$DOSSIER/a-transmettre/mot-de-passe.txt")
  mdp=$(cat "$DOSSIER/a-transmettre/mot-de-passe.txt")
  sql <<SQL
DO \$\$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'partage_lit') THEN CREATE ROLE partage_lit; END IF; END \$\$;
ALTER ROLE partage_lit LOGIN NOINHERIT CONNECTION LIMIT 10 PASSWORD '$mdp';
ALTER ROLE partage_lit SET default_transaction_read_only = on;
ALTER ROLE partage_lit SET statement_timeout = '15s';
REVOKE TEMPORARY ON DATABASE supervision FROM PUBLIC;
GRANT USAGE ON SCHEMA partage TO partage_lit;
GRANT SELECT ON ALL TABLES IN SCHEMA partage TO partage_lit;
ALTER SYSTEM SET ssl_cert_file = 'partage.crt';
ALTER SYSTEM SET ssl_key_file = 'partage.key';
ALTER SYSTEM SET ssl_ecdh_curve = 'secp384r1';
ALTER SYSTEM SET ssl_min_protocol_version = 'TLSv1.3';
ALTER SYSTEM SET ssl = on;
SQL
  sql -c "SELECT pg_reload_conf()" >/dev/null; sleep 1
  [ "$(sql -c 'SHOW ssl')" = on ]

  # 3. Qui peut entrer : la première ligne qui correspond décide, et sans ligne c'est un refus
  dans "[ -f $DONNEES/pg_hba.conf.avant-partage ] || cp -p $DONNEES/pg_hba.conf $DONNEES/pg_hba.conf.avant-partage"
  d exec -i -u postgres postgres sh -c "cat > $DONNEES/pg_hba.conf" <<HBA
# Écrit par partage.sh. L'original est dans pg_hba.conf.avant-partage.
# type    base         compte                 adresse        méthode
local     all          all                                   trust
hostssl   supervision  partage_lit            $autre/32      scram-sha-256
host      supervision  n8n_ecrit,grafana_lit  samenet        scram-sha-256
HBA
  [ -z "$(sql -c "SELECT error FROM pg_hba_file_rules WHERE error IS NOT NULL")" ]

  # 4. Ouvrir le port, seulement maintenant que tout est réglé. IPv4 seul : en IPv6, Docker cacherait l'adresse d'origine.
  if publie; then sql -c "SELECT pg_reload_conf()" >/dev/null; else recreer -p 0.0.0.0:5432:5432; fi
  sleep 1
  openssl s_client -connect "$ici:5432" -starttls postgres -CAfile "$crt" -verify_ip "$ici" -verify_return_error </dev/null >/dev/null 2>&1
  trap - ERR
  cat <<TXT
Partage ouvert pour $autre seulement.
  Adresse à donner : $ici:5432     Base : supervision     Compte : partage_lit
  Certificat valable jusqu'au $(date -d "$(openssl x509 -in "$crt" -noout -enddate | cut -d= -f2)" +%d/%m/%Y)
  Fichiers à transmettre : $DOSSIER/a-transmettre
TXT
}

etat() {
  verifier_base
  if ! publie; then echo "Partage fermé."; return; fi
  echo "Partage ouvert. Règles de la base :"
  dans "grep -v '^#' $DONNEES/pg_hba.conf"
  echo "Connexions en cours depuis l'autre Grafana :"
  sql -c "SELECT client_addr, version, cipher FROM pg_stat_activity JOIN pg_stat_ssl USING (pid) WHERE usename = 'partage_lit'"
}

case "${1:-}" in
  ouvrir) ouvrir "${2:-}";;
  fermer) fermer;;
  etat) etat;;
  *) arret "écrire : bash partage.sh ouvrir ADRESSE, bash partage.sh etat ou bash partage.sh fermer";;
esac
