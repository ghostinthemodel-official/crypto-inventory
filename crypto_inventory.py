#!/usr/bin/env python3
"""crypto-inventory — Ghost in the Model.

Scans a code base and lists where cryptographic algorithms appear, so you know
what to change if one is weakened. Standard library only, Python 3.8+.

Usage:
    python crypto_inventory.py PATH [--json] [--fail-on broken|quantum]

Levels:
    BROKEN   weak or deprecated today (MD5, SHA-1, DES, RC4, ECB, small RSA,
             hard-coded keys, old TLS). Fix first.
    QUANTUM  fine today, but a large quantum computer would break it
             (RSA, ECC, DH, DSA). Plan the migration.
    PQ       post-quantum algorithms already in use (ML-KEM, ML-DSA...).

This is a text search, not a proof: expect false positives and misses.
Add `crypto-ok` in a comment on a line to silence it.
"""
import argparse
import json
import os
import re
import sys

EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".kt", ".go", ".rs", ".c",
        ".cc", ".cpp", ".h", ".hpp", ".cs", ".rb", ".php", ".swift", ".scala",
        ".sh", ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf",
        ".properties", ".env", ".tf", ".gradle", ".xml"}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist",
             "build", "target", ".idea", ".mypy_cache", "vendor"}
MAX_BYTES = 1_000_000

# (level, name, regex, advice)
RULES = [
    ("BROKEN", "MD5", r"(?i)\bmd5\b", "Use SHA-256 or SHA-3 (passwords: argon2/bcrypt)."),
    ("BROKEN", "SHA-1", r"(?i)\bsha-?1\b(?!\d)", "Use SHA-256 or SHA-3."),
    ("BROKEN", "DES/3DES/RC4",
     r"\b(DESede|3DES|TripleDES|DES3|RC4|ARC4)\b|\bDES\.new\b|[\"']DES[/\"']|Cipher\.DES\b",
     "Use AES-GCM or ChaCha20-Poly1305."),
    ("BROKEN", "ECB mode", r"\bMODE_ECB\b|/ECB/|\bECB\b", "Use an authenticated mode such as GCM."),
    ("BROKEN", "Small RSA key",
     r"(?i)(key_?size|bits|generate)\W{0,4}\(?\s*(512|768|1024)\b",
     "Use at least 3072 bits, or move to ML-KEM / ML-DSA."),
    ("BROKEN", "Hard-coded key",
     r"(?i)\b(secret_?key|aes_?key|enc(ryption)?_?key|iv|nonce)\b\s*[:=]\s*[\"'][0-9a-fA-F]{16,}[\"']",
     "Load keys from a secret manager or environment, never from source."),
    ("BROKEN", "Old TLS/SSL", r"\b(SSLv2|SSLv3|TLSv1(\.0|\.1)?|PROTOCOL_TLSv1(_1)?)\b(?!\.\d)",
     "Require TLS 1.2 or 1.3."),
    ("QUANTUM", "RSA", r"\bRSA\b|\brsa\.|RSA_|\bRSAES|\bRS(256|384|512)\b", "Hybrid with ML-KEM / ML-DSA when your libraries allow."),
    ("QUANTUM", "Elliptic curve",
     r"\b(ECDSA|ECDH|ECIES|Ed25519|Ed448|X25519|X448|secp256[kr]1|prime256v1|P-256|P-384|ES(256|384|512))\b",
     "Same plan: add a post-quantum or hybrid option."),
    ("QUANTUM", "DH/DSA", r"\b(DiffieHellman|DSA)\b|\bdh\.generate", "Plan a post-quantum replacement."),
    ("PQ", "Post-quantum",
     r"(?i)\b(ML-?KEM|ML-?DSA|SLH-?DSA|Kyber|Dilithium|SPHINCS\+?|liboqs|oqs)\b",
     "Good. Keep it behind an interface so it can be swapped."),
]
COMPILED = [(lv, nm, re.compile(rx), adv) for lv, nm, rx, adv in RULES]
ORDER = {"BROKEN": 0, "QUANTUM": 1, "PQ": 2}


def iter_files(root):
    if os.path.isfile(root):
        yield root
        return
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        for f in files:
            if os.path.splitext(f)[1].lower() in EXTS or f.startswith(".env"):
                yield os.path.join(d, f)


def scan_file(path):
    out = []
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return out
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for n, line in enumerate(fh, 1):
                if "crypto-ok" in line:
                    continue
                for lv, nm, rx, adv in COMPILED:
                    if rx.search(line):
                        out.append({"level": lv, "algo": nm, "file": path,
                                    "line": n, "code": line.strip()[:120],
                                    "advice": adv})
    except OSError:
        pass
    return out


def main():
    ap = argparse.ArgumentParser(description="List cryptography used in a code base.")
    ap.add_argument("path")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--fail-on", choices=["broken", "quantum"],
                    help="exit 1 if findings of this level (or worse) exist")
    a = ap.parse_args()

    if not os.path.exists(a.path):
        print(f"Path not found: {a.path}", file=sys.stderr)
        return 2

    res = []
    for f in iter_files(a.path):
        res += scan_file(f)
    res.sort(key=lambda r: (ORDER[r["level"]], r["file"], r["line"]))

    counts = {k: sum(1 for r in res if r["level"] == k) for k in ORDER}
    if a.json:
        print(json.dumps({"summary": counts, "findings": res}, indent=2))
    else:
        for lv in ORDER:
            rows = [r for r in res if r["level"] == lv]
            if not rows:
                continue
            print(f"\n== {lv} ({len(rows)}) ==")
            for r in rows:
                print(f"{r['file']}:{r['line']}  [{r['algo']}]  {r['code']}")
            seen = {}
            for r in rows:
                seen.setdefault(r["algo"], r["advice"])
            for algo, adv in seen.items():
                print(f"  -> {algo}: {adv}")
        print(f"\nSummary: {counts['BROKEN']} broken, {counts['QUANTUM']} quantum-vulnerable, "
              f"{counts['PQ']} post-quantum.")
        print("Text search only: review each hit. Add 'crypto-ok' in a comment to silence a line.")

    if a.fail_on == "broken" and counts["BROKEN"]:
        return 1
    if a.fail_on == "quantum" and (counts["BROKEN"] or counts["QUANTUM"]):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
