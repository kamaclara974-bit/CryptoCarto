# Sharing CryptoCarto results with another Grafana

Lets one other Grafana read the last scan, without giving it the database. Made for the n8n, PostgreSQL 17 (container `postgres`, volume `pg_data`, network `chaine`) and Grafana setup on one Debian machine.

| File | Purpose |
|---|---|
| `vues.sql` | three read-only views in a separate schema: `partage.services`, `partage.resume`, `partage.historique`. Opens nothing. |
| `tableau.json` | dashboard to import in Grafana. Its first panel is a summary that can be copied alone to a home page. |
| `partage.sh` | `ouvrir ADDRESS`, `etat` (status), `fermer` (close) |

What `partage.sh ouvrir` allows: one address, one account, `SELECT` on three views, TLS 1.3 only. Anything else coming from the network is refused before the password is checked. It saves the database first, recreates the container with port 5432 published, and goes back to the previous state if a step fails.

Good to know:
- The rest of the database accepts `n8n_ecrit` and `grafana_lit` from the Docker network, as before. Another account would have to be added to `pg_hba.conf`.
- PostgreSQL 17 cannot offer ML-KEM: the key exchange uses P-384. PostgreSQL 18 has the needed setting (`ssl_groups`).
- The certificate lasts two years. Run `ouvrir` again in the last 60 days to get a new one, then give it to the other Grafana.
- Get the written agreement of the owner of the other Grafana first.
