# PQCScan — Post-Quantum Cryptography Discovery Scanner

A tool that finds where quantum-vulnerable public-key cryptography lives in an
environment and reports the exposure, so migration to the NIST post-quantum
standards can be planned. Built as a security portfolio project.

## Why this matters

A large quantum computer running **Shor's algorithm** breaks the public-key
cryptography the internet runs on today — **RSA, elliptic-curve (ECC), DSA and
Diffie-Hellman**. The threat is already live: an adversary can capture encrypted
traffic today and decrypt it once the hardware exists ("harvest now, decrypt
later"). NIST published the replacement standards in 2024:

| Standard | Name | Replaces |
|----------|------|----------|
| FIPS 203 | ML-KEM | RSA / ECDH key establishment |
| FIPS 204 | ML-DSA | RSA / ECDSA signatures |
| FIPS 205 | SLH-DSA | a conservative hash-based signature backup |

The first step any organization has to take is **discovery**: find every place
these algorithms are used. That inventory is called a Cryptographic Bill of
Materials (CBOM). PQCScan produces one.

## What it does

It inspects three sources and classifies every finding:

1. **Live TLS endpoints** — connects, reads the X.509 certificate, and records the
   public-key algorithm, signature algorithm and negotiated TLS version.
2. **Certificate files** — parses `.pem` / `.crt` / `.der` files on disk.
3. **Source code** — scans a codebase for calls to cryptographic primitives
   (RSA, ECC, Diffie-Hellman, and the already-weak MD5, SHA-1, DES, RC4, AES-ECB).

For each finding it decides whether a quantum computer breaks it, maps it to the
NIST replacement, and assigns a 0–100 risk score (algorithm + key size +
signature hash + TLS version + expiry). It outputs:

- a console table,
- a **CycloneDX 1.6 CBOM** (`cbom.json`) using `cryptographic-asset` components, and
- a one-page **HTML dashboard** (`report.html`).

## Scope and ethics

PQCScan **classifies** cryptography; it never breaks, weakens or attacks it. It
reads public metadata — certificates are public by design. Scan only hosts you
own or public test endpoints such as those at <https://badssl.com>.

## Usage

```bash
# Live endpoints (use public test hosts or your own)
python3 pqcscan.py --hosts badssl.com github.com expired.badssl.com

# Certificate files on disk
python3 pqcscan.py --certs sample_certs/rsa2048.pem sample_certs/ecp256.pem

# A codebase
python3 pqcscan.py --code ../Project2_Smart_Lock

# Everything at once, custom output paths
python3 pqcscan.py --hosts github.com --code . --cbom cbom.json --html report.html
```

Requires Python 3.9+ and the `cryptography` package (`pip install cryptography`).

## Sample run

`sample_output.txt`, `sample_cbom.json` and `sample_report.html` are a run against
three locally generated certificates (RSA-2048, a deliberately weak RSA-1024, and
EC P-256) in `sample_certs/`. `dashboard.png` is a screenshot of the HTML report.

## Example: real-host scan (`examples/`)

`examples/` holds a live run against five public HTTPS endpoints — github.com,
api.github.com, pypi.org, files.pythonhosted.org and registry.npmjs.org. Every one
serves an RSA-2048 certificate over TLS 1.3, so all five are flagged
quantum-vulnerable and mapped to their ML-KEM / ML-DSA replacements. See
`examples/example_run.txt`, `examples/example_cbom.json`, `examples/example_report.html`
and `examples/example_dashboard.png`.

## Files

| File | Role |
|------|------|
| `pqcscan.py` | the scanner (single file, standard library + `cryptography`) |
| `sample_certs/` | locally generated test certificates |
| `sample_output.txt` | console output of the sample run |
| `sample_cbom.json` | CycloneDX CBOM from the sample run |
| `sample_report.html` / `dashboard.png` | HTML dashboard and a screenshot |

## Possible extensions

- Flag certificates expiring inside the migration window.
- Add a crypto-agility check: does a server offer a hybrid PQC key-exchange group
  (e.g. X25519MLKEM768) in its TLS handshake?
- Feed the CBOM into a diff so re-scans show migration progress over time.
