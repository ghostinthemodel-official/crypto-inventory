# crypto-inventory

Find hard-coded cryptography in your code. One Python file, no dependencies.

Built after Dossier #8 of Ghost in the Model: if an algorithm is weakened, you need to know where it lives before you can change it.

## Usage

    python crypto_inventory.py PATH
    python crypto_inventory.py PATH --json
    python crypto_inventory.py PATH --fail-on broken

## Levels

- **BROKEN**: weak or deprecated today (MD5, SHA-1, DES/3DES/RC4, ECB, RSA under 2048 bits, hard-coded keys, old TLS)
- **QUANTUM**: fine today, but a large quantum computer would break it (RSA, ECC, DH, DSA)
- **PQ**: post-quantum algorithms already in use (ML-KEM, ML-DSA, SLH-DSA)

## Limits

This is a text search, not a proof. Expect false positives and misses; review every hit. Add `crypto-ok` in a comment to silence a line.

Tested on a small sample with 11 known cases, all found. Not a security audit.

## Disclosure

Written with the help of an AI (Claude), reviewed and published by a human.

MIT License
