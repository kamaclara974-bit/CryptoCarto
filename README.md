# CryptoCarto

Cryptographic inventory (CBOM) of a network, focused on post-quantum readiness.

![Dashboard](apercu_tableau_de_bord.png)

## Features
- Scans TLS services: protocol version, cipher suite, key exchange, certificate (key algorithm, key size, signature, expiry), and legacy versions still accepted (TLS 1.0 / 1.1).
- Scans SSH services: host keys and their size, key exchange and signature algorithms announced by the server, post-quantum support (mlkem768x25519-sha256, sntrup761x25519).
- Detects the X25519MLKEM768 hybrid post-quantum key exchange.
- Reports post-quantum certificates (ML-DSA, SLH-DSA) separately from key exchange. A certificate counts only if both its key and its signature are post-quantum.
- Rates every finding as CRITICAL, HIGH, MEDIUM, LOW or OK.
- Gives a solution for every problem: what to do, a ready-to-copy command to check the fix, the expected result, and an official source (ANSSI, NIST, RFC, OpenSSH...). It only advises: it never changes a server.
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

Values of `etat`: `VALIDE`, `À RENOUVELER`, `URGENT`, `EXPIRÉ`, `PAS ENCORE VALIDE`, `NON VÉRIFIÉ` (unreachable, or certificate not read), `SANS CERTIFICAT` (SSH service that answered: there is no certificate to track).

`etat` only covers the certificate. A `VALIDE` service can still have weak cryptography: check `note` and `pire_constat`.

Values of `pire_constat`, from worst to best: `CRITIQUE`, `ÉLEVÉ`, `MOYEN`, `FAIBLE`, `OK`. It covers every finding in the report:
- Certificate dates are included: `EXPIRÉ` gives `CRITIQUE`, `URGENT` and `PAS ENCORE VALIDE` give at least `ÉLEVÉ`, `À RENOUVELER` at least `MOYEN`.
- Post-quantum readiness is included: a service without post-quantum key exchange is at least `ÉLEVÉ`, and a classical TLS certificate is at least `FAIBLE`.

Meaning of `post_quantique`:
- It covers key exchange only (ML-KEM in TLS and SSH, or sntrup761 in SSH), not the certificate.
- `null` is not a `NON`: the service was unreachable, or the test could not be done (OpenSSL older than 3.5 on the scanning machine, or SSH algorithm list not read).

The five solution fields were added in version 1.9. If a database stores this list, add the columns before upgrading.

## Testing method
Each feature was validated in a lab against a deliberately weak server and a hardened one, then checked in Wireshark (TLS Server Hello, SSH KEXINIT messages).

## Disclaimer
Use only on systems you administer, or with the written permission of their owner.

## En français
CryptoCarto dresse l'inventaire cryptographique d'un réseau (TLS et SSH) et évalue sa préparation à la menace quantique. Le rapport et les constats sont en français.

Author: Sabrina de Boisvilliers
