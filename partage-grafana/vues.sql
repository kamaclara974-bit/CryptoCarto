-- Vues réservées au partage avec un autre Grafana. Elles lisent le dernier scan et ne montrent que ce qui est utile.
-- Rien n'est ouvert sur le réseau par ce fichier. Il peut être relancé sans risque.
\set ON_ERROR_STOP on
BEGIN;
DROP SCHEMA IF EXISTS partage CASCADE;
CREATE SCHEMA partage;

-- Une ligne par service du dernier scan
CREATE VIEW partage.services AS
SELECT date, nom, service, type, gravite, priorite, importance, responsable,
  COALESCE(probleme, raison, etat) AS constat, solution, expire_le, jours_restants, note, post_quantique, mises_a_jour,
  array_position(ARRAY['critique','élevée','moyenne','à vérifier','non vérifié','ok','sans certificat'], gravite) AS ordre
FROM public.dernier_scan;

-- Une seule ligne : le résumé
CREATE VIEW partage.resume AS
SELECT max(date) AS dernier_scan,
  round(extract(epoch FROM now() - max(date)) / 3600)::int AS heures_depuis_scan,
  count(*)::int AS services,
  count(*) FILTER (WHERE gravite = 'critique')::int AS critiques,
  count(*) FILTER (WHERE gravite = 'élevée')::int AS elevees,
  count(*) FILTER (WHERE gravite = 'moyenne')::int AS moyennes,
  count(*) FILTER (WHERE gravite IN ('non vérifié', 'à vérifier'))::int AS non_verifies,
  count(*) FILTER (WHERE jours_restants <= 30)::int AS certificats_sous_30_jours,
  round(100.0 * count(*) FILTER (WHERE post_quantique = 'OUI') / NULLIF(count(*) FILTER (WHERE post_quantique IS NOT NULL), 0))::int AS post_quantique_pourcent
FROM public.dernier_scan;

-- Une ligne par scan : la tendance
CREATE VIEW partage.historique AS
SELECT date, count(*)::int AS services,
  count(*) FILTER (WHERE pire_constat = 'CRITIQUE')::int AS critiques,
  count(*) FILTER (WHERE pire_constat = 'ÉLEVÉ')::int AS eleves,
  count(*) FILTER (WHERE etat = 'NON VÉRIFIÉ')::int AS non_verifies
FROM public.releves GROUP BY date;

-- Le Grafana de la machine peut aussi les lire, pour voir l'aperçu avant d'ouvrir quoi que ce soit
GRANT USAGE ON SCHEMA partage TO grafana_lit;
GRANT SELECT ON ALL TABLES IN SCHEMA partage TO grafana_lit;
-- Si le partage est déjà ouvert, son compte garde son accès
DO $$ BEGIN
  IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'partage_lit') THEN
    GRANT USAGE ON SCHEMA partage TO partage_lit;
    GRANT SELECT ON ALL TABLES IN SCHEMA partage TO partage_lit;
  END IF;
END $$;
COMMIT;
