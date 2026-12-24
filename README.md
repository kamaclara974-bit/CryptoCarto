# CryptoCarto

Cryptographic inventory (CBOM) of a network, focused on post-quantum readiness.

![Dashboard](apercu_tableau_de_bord.png)

## Features
- Scans TLS services: protocol version, cipher suite, key exchange, certificate (key algorithm, key size, signature, expiry), and legacy versions still accepted (TLS 1.0 / 1.1).
- Scans SSH services: host keys and their size, key exchange and signature algorithms announced by the server, post-quantum support (mlkem768x25519-sha256, sntrup761x25519).
- Detects the X25519MLKEM768 hybrid post-quantum key exchange.
- Reports post-quantum certificates (ML-DSA, SLH-DSA) separately from key exchange. A certificate counts only if both its key and its signature are post-quantum.
- Rates every finding as CRITICAL, HIGH, MEDIUM, LOW or OK, with a recommendation.
- Generates a CycloneDX 1.6 CBOM and a self-contained HTML dashboard that works offline.
- Tracks certificate expiry: valid, to renew, urgent, expired, not yet valid. Thresholds adapt to short-lived certificates.
- Exports certificate alerts to `alertes.json`, and lists unreachable services as not verified.

## Usage
Recommended: Debian 13 (OpenSSL 3.5+, OpenSSH 10).

    python3 cryptocarto.py targets.txt

Targets file format, one service per line:

    tls 192.168.1.10 443
    ssh 192.168.1.10 22

## Testing method
Each feature was validated in a lab against a deliberately weak server and a hardened one, then checked in Wireshark (TLS Server Hello, SSH KEXINIT messages).

## Disclaimer
Use only on systems you administer, or with the written permission of their owner.

## En français
CryptoCarto dresse l'inventaire cryptographique d'un réseau (TLS et SSH) et évalue sa préparation à la menace quantique. Le rapport et les constats sont en français.

Author: Sabrina de Boisvilliers
