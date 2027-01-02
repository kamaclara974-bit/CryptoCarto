# CryptoCarto

Cryptographic inventory (CBOM) of a network, focused on post-quantum readiness.

![Dashboard](apercu_tableau_de_bord.png)

## Features
- Scans TLS services: protocol version, cipher suite, key exchange, certificate (key algorithm, key size, signature, expiry), and legacy versions still accepted (TLS 1.0 / 1.1). Servers limited to TLS 1.0 or 1.1 are analysed too.
- Checks that the certificate carries the expected name and leads to a known authority, see [Certificate trust](#certificate-trust).
- Scans up to 16 services at the same time, and at most 4 on the same address.
- Scans SSH services: host keys and their size, key exchange and signature algorithms announced by the server, post-quantum support (mlkem768x25519-sha256, sntrup761x25519).
- Detects the X25519MLKEM768 hybrid post-quantum key exchange.
- Reports post-quantum certificates (ML-DSA, SLH-DSA) separately from key exchange. A certificate counts only if both its key and its signature are post-quantum.
- Rates every finding as CRITICAL, HIGH, MEDIUM, LOW or OK.
- Checks key types and sizes against the NIST transition calendar (30 December 2026) and the ANSSI notice (18 December 2026), and shows how long each algorithm found stays acceptable, see [Algorithm calendar](#algorithm-calendar).
- Gives a solution for every problem: what to do, a ready-to-copy command to check the fix, the expected result, and an official source (ANSSI, NIST, RFC, OpenSSH...). It only advises: it never changes a server.
- Ranks services from priority 1 to 4 by combining the severity of the problem with the importance of the server, and names who is responsible for each one.
- Reports pending security updates, services still running an old version after an update, and systems out of support, from a read-only report made on each server (Debian and Ubuntu).
- Helps to build the list of servers, from an existing list or an internal address range, see [Building the list of servers](#building-the-list-of-servers).
- Groups the same fix for several servers into one action, says why it matters, and lists what it does not check.
- Generates a CycloneDX 1.6 CBOM and a self-contained HTML dashboard that works offline.
- Tracks certificate expiry: valid, to renew, urgent, expired, not yet valid. Thresholds adapt to short-lived certificates.
- Exports certificate alerts to `alertes.json`, and lists unreachable TLS services as not verified.
- Lists every tested service in `alertes.json` (`services`), healthy ones included, ready for a dashboard.

## Usage
Recommended: Debian 13 (OpenSSL 3.5+, OpenSSH 10).

    python3 cryptocarto.py targets.txt

Targets file format, one service per line:

    tls 192.168.1.10 443
    ssh 192.168.1.10 22

Optional settings can follow, in any order:

    tls 192.168.1.10 443 importance=haute responsable=Équipe web machine=srv-web

- `importance`: `haute` (high), `normale` or `basse` (low). Without it, the server counts as `normale`.
- `responsable`: the team in charge. Prefer a team to a person's name: this text also goes into the exports.
- `machine`: the name of the update report of this server, see [Available updates](#available-updates).

- `nom`: the name expected in the certificate, useful when the service is listed by IP address, see [Certificate trust](#certificate-trust).

A typing mistake is reported on screen, and the service is still scanned.

## Building the list of servers
`inventaire.py` helps when nobody has the list:

```
python3 inventaire.py targets.txt
```

It opens a page in your browser, reachable only from your own machine, in four steps: the written agreement, the search, the list to review, the report.

- **From an existing list** (spreadsheet saved as CSV, DHCP or DNS export, monitoring tool): only these machines are contacted.
- **From an internal range**, 1024 addresses at most: 13 usual ports are tried one after the other on each address. Each connection is closed at once, no password is tried and no vulnerability is tested. Public ranges are refused.
- Nothing is analysed until you have reviewed the list. Services already in the file keep their settings, and the old file is saved with its date.
- Services on other ports, UDP services and machines that are switched off or behind a firewall are not found.

Linux only for the network hint. The targets file and the results describe the weaknesses of a network: keep them private (`.gitignore` leaves them out).

## Priorities
| Most serious problem | `haute` | `normale` | `basse` |
|---|---|---|---|
| `CRITIQUE` | 1 | 2 | 3 |
| `ÉLEVÉ`, or service not verified | 2 | 3 | 4 |
| `MOYEN` | 3 | 4 | 4 |
| `FAIBLE` or `OK` | none | none | none |

A score below 25, 50 or 75 counts as `CRITIQUE`, `ÉLEVÉ` or `MOYEN` when it is worse than the most serious finding.

## Certificate trust
| Problem found | Finding |
|---|---|
| the expected name is not in the certificate (SAN field) | `ÉLEVÉ` |
| an authority of the chain has expired | `ÉLEVÉ` |
| self-signed certificate | `MOYEN` |
| unknown authority, or intermediate certificate not sent by the server | `MOYEN` |
| certificate not meant for a server | `MOYEN` |

- **Name.** The name checked is the one in the targets file. For a service listed by IP address, add `nom=www.example.com`: this name is also announced to the server (SNI). Without it, the name is checked only if the certificate lists IP addresses; otherwise the report says "non contrôlé".
- **Internal authorities.** Put the root certificates of your company, in PEM format, in a file named `autorites.pem` next to `cryptocarto.py`. A self-signed certificate that you know and accept can go there too: it is no longer reported, until it is replaced by another one.
- Public authorities come from the scanning machine (package `ca-certificates`). If none is installed, an unknown authority is not reported: the report says "non contrôlée".
- Revocation (CRL, OCSP) is not checked.

## Algorithm calendar
Key exchange and signature are judged separately: a recorded key exchange can be decrypted later, while a signature only has to hold at the time of the connection.

| Algorithm | ANSSI notice (18/12/2026) | NIST calendar (30/12/2026) | Finding for a certificate or SSH host key |
|---|---|---|---|
| Curves under 384 bits (P-256, Ed25519) | too short | deprecated now, disallowed after 31/12/2027 | `MOYEN`, then `ÉLEVÉ` from 2028 |
| RSA from 2048 to 3071 bits | too short | acceptable until 31/12/2028, then deprecated, disallowed after 31/12/2032 (planned) | `MOYEN` |
| RSA from 3072 bits, P-384, P-521 | large enough for the transition | same as above | `FAIBLE`, then `MOYEN` from 2029 |
| ML-DSA, SLH-DSA | to combine with a classical algorithm | acceptable, no end date | `OK` |

- A key exchange without ML-KEM stays `ÉLEVÉ` whatever its curve. A hybrid such as X25519MLKEM768 is fine: NIST accepts a classical algorithm combined with ML-KEM.
- NIST does not name X25519. CryptoCarto counts it with the curves under 384 bits, because of its size. This is an interpretation.
- The NIST dates bind US federal agencies. Elsewhere they are a reference. The dates are written in the code: check the [NIST table](https://csrc.nist.gov/projects/crypto-transitions/timelines) from time to time, it will change. The [ANSSI notice](https://cyber.gouv.fr/actualites/courbes-elliptiques-et-transition-post-quantique/) announces new guides.
- Not checked: the key of the certificate authority, and the classical key exchange that a hybrid server still offers to old clients.

## Available updates
Debian and Ubuntu fix security problems without changing the version number seen from the network, so a remote scan cannot tell whether a server is up to date. `releve_maj.py` answers from inside the server, with its owner's agreement:

1. On the server: `sudo apt update`, then `sudo python3 releve_maj.py > srv-web.json`. It needs no installation, writes only to its output and changes nothing on the server.
2. Copy the file to the `releves` folder next to `cryptocarto.py`.
3. Add `machine=srv-web` to the lines of that server in the targets file.

Without `sudo` the report still works, but it may not recognise the programs of other accounts. The file lists software versions: keep it private.

Values of `mises_a_jour`:

| Value | Meaning | Finding |
|---|---|---|
| `SÉCURITÉ` | a security fix for a cryptography package is waiting | `ÉLEVÉ` |
| `À REDÉMARRER` | the fix is installed, but the service still runs the old version | `ÉLEVÉ` |
| `FIN DE SUPPORT` | the system no longer receives standard security fixes | `ÉLEVÉ` |
| `À VÉRIFIER` | no conclusion: report missing or over 3 days old, package lists over 7 days old, service in a container... | none |
| `DISPONIBLE` | an update is waiting, without a security label | none |
| `À JOUR` | nothing waiting for the cryptography packages, and the service runs the current version | none |

Limits:
- Debian, Ubuntu and their derivatives only (`apt`).
- Only packages installed with `apt`: software installed another way or inside a container is not covered.
- Packages are checked per machine, restarts per port.
- The answer is only as recent as the last `apt update` on the server.

## The `services` list in `alertes.json`
One entry per tested service, always with the same fields (`null` when there is no value):

| Field | Meaning |
|---|---|
| `service` | `host:port` |
| `type` | `tls` or `ssh` |
| `etat` | certificate state, see below |
| `note` | score from 0 to 100, as in the report; `null` if the service was unreachable |
| `expire_le` | certificate end date, in UTC |
| `jours_restants` | whole days left |
| `raison` | why the service is not verified |
| `pire_constat` | level of the most serious finding, see below; `null` if the service was unreachable |
| `post_quantique` | `OUI` or `NON`: does the service accept a post-quantum key exchange; `null` if it could not be tested |
| `probleme` | the most serious problem of the service; `null` if there is none |
| `solution` | what to do about it |
| `verification` | command to run after the fix, followed by `# attendu :` and the expected result |
| `source` | link to the official reference; `null` for simple checks such as an unreachable service |
| `autres_problemes` | number of other problems rated `MOYEN` or worse; all of them are in `rapport.html` |
| `importance` | importance given in the targets file; `null` if not given |
| `responsable` | team given in the targets file; `null` if not given |
| `priorite` | from 1 (first) to 4; `null` if nothing is urgent |
| `mises_a_jour` | update state, see [Available updates](#available-updates); `null` if no `machine` is given |
| `maj_detail` | packages, versions or services concerned |

Values of `etat`: `VALIDE`, `À RENOUVELER`, `URGENT`, `EXPIRÉ`, `PAS ENCORE VALIDE`, `NON VÉRIFIÉ` (unreachable, or certificate not read), `SANS CERTIFICAT` (SSH service that answered: there is no certificate to track).

`etat` only covers the certificate. A `VALIDE` service can still have weak cryptography: check `note` and `pire_constat`.

Values of `pire_constat`, from worst to best: `CRITIQUE`, `ÉLEVÉ`, `MOYEN`, `FAIBLE`, `OK`. It covers every finding in the report:
- Certificate dates are included: `EXPIRÉ` gives `CRITIQUE`, `URGENT` and `PAS ENCORE VALIDE` give at least `ÉLEVÉ`, `À RENOUVELER` at least `MOYEN`.
- Post-quantum readiness is included: a service without post-quantum key exchange is at least `ÉLEVÉ`, and a classical TLS certificate is at least `FAIBLE`.

Meaning of `post_quantique`:
- It covers key exchange only (ML-KEM in TLS and SSH, or sntrup761 in SSH), not the certificate.
- `null` is not a `NON`: the service was unreachable, or the test could not be done (OpenSSL older than 3.5 on the scanning machine, or SSH algorithm list not read).

The five solution fields were added in version 1.9, `importance`, `responsable` and `priorite` in version 1.10, and `mises_a_jour` and `maj_detail` in version 1.11. If a database stores this list, add the columns before upgrading. Version 1.12 adds no field, but a service with a P-256, Ed25519 or RSA 2048 key goes from `FAIBLE` to `MOYEN`. Version 1.13 adds no field either, but new problems can appear (name, authority), and a server limited to TLS 1.0 or 1.1 goes from `NON VÉRIFIÉ` to `CRITIQUE`. Version 1.14 changes only the report: one action per problem with all the servers concerned, the reason for each action, and a list of what CryptoCarto does not check.

## Sharing with another Grafana
The folder [`partage-grafana`](partage-grafana/README.md) lets a central Grafana read the results: a read-only account limited to three views, an encrypted connection open to one address, and a dashboard to import.

## Testing method
Each feature was validated in a lab against a deliberately weak server and a hardened one, then checked in Wireshark (TLS Server Hello, SSH KEXINIT messages).

## Disclaimer
Use only on systems you administer, or with the written permission of their owner.

## En français
CryptoCarto dresse l'inventaire cryptographique d'un réseau (TLS et SSH) et évalue sa préparation à la menace quantique. Le rapport et les constats sont en français.

Author: Sabrina de Boisvilliers
