#!/usr/bin/env python3
"""
PQCScan - Post-Quantum Cryptography discovery and risk scanner.

What it does
------------
Finds where quantum-vulnerable public-key cryptography lives in an environment
and reports the exposure. It inspects three sources:

  1. Live TLS endpoints  - connects, reads the X.509 certificate, and records the
                           public-key algorithm, signature algorithm and TLS version.
  2. Certificate files   - parses .pem / .crt / .der files on disk.
  3. Source code         - greps a codebase for calls to cryptographic primitives
                           (RSA, ECC, MD5, DES, RC4, ...), the "libraries and
                           applications" part of a cryptographic inventory.

For every finding it decides whether the algorithm is broken by a large quantum
computer (Shor's algorithm breaks RSA, ECC, DSA and Diffie-Hellman), maps it to
the NIST replacement standard, and assigns a risk score. It then emits:

  * a console table,
  * a CycloneDX cryptographic bill of materials (CBOM) in JSON, and
  * a one-page HTML dashboard.

What it does NOT do
-------------------
It never breaks, weakens or attacks any cryptography. It reads public metadata
(certificates are public) and classifies it by algorithm. Scan only hosts you
own or public test endpoints such as those at https://badssl.com.

Standards referenced
--------------------
  FIPS 203  ML-KEM   (key establishment, replaces RSA/ECDH key exchange)
  FIPS 204  ML-DSA   (digital signatures, replaces RSA/ECDSA signatures)
  FIPS 205  SLH-DSA  (hash-based signatures, a conservative signature backup)
"""

import argparse
import datetime
import json
import os
import re
import socket
import ssl
import sys

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, ed25519, ed448

# --------------------------------------------------------------------------- #
# Classification tables
# --------------------------------------------------------------------------- #

# Public-key families and whether a cryptographically relevant quantum computer
# (CRQC) breaks them, plus the NIST post-quantum replacement.
QUANTUM_BROKEN = {
    "RSA":   ("ML-KEM (FIPS 203) for key transport, ML-DSA (FIPS 204) for signatures"),
    "EC":    ("ML-KEM (FIPS 203) for ECDH, ML-DSA (FIPS 204) for ECDSA"),
    "DSA":   ("ML-DSA (FIPS 204)"),
    "DH":    ("ML-KEM (FIPS 203)"),
    "Ed25519": ("ML-DSA (FIPS 204)"),
    "Ed448":   ("ML-DSA (FIPS 204)"),
}

# Source-code patterns: name -> (regex, weakness note). "quantum" marks algorithms
# a quantum computer breaks; "classical" marks algorithms already weak today.
CODE_PATTERNS = [
    ("RSA",       r"\bRSA\b|rsa\.generate|RSA/|RSAES|RSASSA",           "quantum"),
    ("ECC/ECDSA", r"\bECDSA\b|EllipticCurve|secp256|prime256|ec\.generate", "quantum"),
    ("DSA",       r"\bDSA\b|dsa\.generate",                             "quantum"),
    ("DiffieHellman", r"Diffie.?Hellman|\bDH\b|dh\.generate",           "quantum"),
    ("MD5",       r"\bMD5\b|hashlib\.md5|MessageDigest.*MD5|PBEWithMD5", "classical"),
    ("SHA-1",     r"\bSHA-?1\b|hashlib\.sha1",                          "classical"),
    ("DES/3DES",  r"\bDES\b|TripleDES|DESede|3DES",                     "classical"),
    ("RC4",       r"\bRC4\b|ARCFOUR|ARC4",                              "classical"),
    ("AES-ECB",   r"AES/ECB|MODE_ECB|ECBmode",                          "classical"),
]

CODE_EXTS = {".py", ".java", ".kt", ".js", ".ts", ".go", ".c", ".cpp", ".h",
             ".cs", ".rb", ".php", ".swift", ".xml", ".json"}


# --------------------------------------------------------------------------- #
# TLS / certificate inspection
# --------------------------------------------------------------------------- #

def fetch_tls(host, port=443, timeout=6):
    """Open a TLS connection and return (DER-encoded cert bytes, TLS version).

    Certificate verification is turned OFF on purpose: we want to inspect even
    expired or self-signed certificates rather than refuse them.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            version = tls.version()
    return der, version


def describe_public_key(pubkey):
    """Return (family, detail, bits) for a certificate's public key."""
    if isinstance(pubkey, rsa.RSAPublicKey):
        return "RSA", f"RSA-{pubkey.key_size}", pubkey.key_size
    if isinstance(pubkey, ec.EllipticCurvePublicKey):
        return "EC", f"ECDSA {pubkey.curve.name}", pubkey.curve.key_size
    if isinstance(pubkey, dsa.DSAPublicKey):
        return "DSA", f"DSA-{pubkey.key_size}", pubkey.key_size
    if isinstance(pubkey, ed25519.Ed25519PublicKey):
        return "Ed25519", "Ed25519", 256
    if isinstance(pubkey, ed448.Ed448PublicKey):
        return "Ed448", "Ed448", 448
    return "Unknown", type(pubkey).__name__, 0


def analyze_certificate(der, source, tls_version=None):
    """Turn a DER certificate into a finding dict."""
    cert = x509.load_der_x509_certificate(der)
    family, key_detail, bits = describe_public_key(cert.public_key())

    try:
        sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "n/a"
    except Exception:
        sig_hash = "n/a"
    sig_algo = cert.signature_algorithm_oid._name

    not_after = cert.not_valid_after_utc
    expired = not_after < datetime.datetime.now(datetime.timezone.utc)

    broken = family in QUANTUM_BROKEN
    replacement = QUANTUM_BROKEN.get(family, "already quantum-safe / n/a")

    # Risk score 0-100: algorithm risk + modifiers.
    score = 60 if broken else 10
    reasons = []
    if broken:
        reasons.append(f"{family} is broken by Shor's algorithm on a quantum computer")
    if family == "RSA" and bits and bits < 2048:
        score += 20; reasons.append(f"RSA key {bits} bits is below the 2048-bit minimum")
    if sig_hash and sig_hash.lower() in ("md5", "sha1"):
        score += 15; reasons.append(f"signature hash {sig_hash} is deprecated")
    if tls_version and tls_version in ("TLSv1", "TLSv1.1", "SSLv3"):
        score += 15; reasons.append(f"negotiated {tls_version} is obsolete")
    if expired:
        score += 10; reasons.append("certificate is expired")
    score = min(score, 100)

    return {
        "source": source,
        "subject": cert.subject.rfc4514_string(),
        "key_family": family,
        "key_detail": key_detail,
        "key_bits": bits,
        "signature": f"{sig_algo} ({sig_hash})",
        "tls_version": tls_version or "n/a",
        "expires": not_after.date().isoformat(),
        "expired": expired,
        "quantum_vulnerable": broken,
        "nist_replacement": replacement,
        "risk_score": score,
        "risk_reasons": reasons,
    }


# --------------------------------------------------------------------------- #
# Source-code inventory
# --------------------------------------------------------------------------- #

def scan_code(root):
    """Grep a directory tree for cryptographic-primitive usage."""
    findings = []
    counts = {}
    for dirpath, _dirs, files in os.walk(root):
        for fname in files:
            if os.path.splitext(fname)[1].lower() not in CODE_EXTS:
                continue
            path = os.path.join(dirpath, fname)
            try:
                with open(path, "r", errors="ignore") as fh:
                    text = fh.read()
            except OSError:
                continue
            for name, pattern, kind in CODE_PATTERNS:
                hits = len(re.findall(pattern, text, flags=re.IGNORECASE))
                if hits:
                    key = (name, kind)
                    counts[key] = counts.get(key, 0) + hits
    for (name, kind), n in sorted(counts.items(), key=lambda x: -x[1]):
        findings.append({
            "primitive": name,
            "occurrences": n,
            "class": "quantum-vulnerable" if kind == "quantum" else "weak-today",
            "note": ("broken by a quantum computer; migrate to a NIST PQC standard"
                     if kind == "quantum"
                     else "already considered weak; replace regardless of quantum"),
        })
    return findings


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #

def print_report(cert_findings, code_findings):
    line = "=" * 78
    print(line)
    print("PQCScan - cryptographic inventory and quantum-risk report")
    print(line)
    if cert_findings:
        print("\nCERTIFICATES / TLS ENDPOINTS")
        for f in sorted(cert_findings, key=lambda x: -x["risk_score"]):
            flag = "QUANTUM-VULNERABLE" if f["quantum_vulnerable"] else "ok"
            print(f"\n  {f['source']}")
            print(f"    key         : {f['key_detail']}   signature: {f['signature']}")
            print(f"    TLS         : {f['tls_version']}   expires: {f['expires']}"
                  f"{'  [EXPIRED]' if f['expired'] else ''}")
            print(f"    risk        : {f['risk_score']}/100   [{flag}]")
            print(f"    replace with: {f['nist_replacement']}")
            for r in f["risk_reasons"]:
                print(f"       - {r}")
    if code_findings:
        print("\nSOURCE-CODE CRYPTO USAGE")
        for f in code_findings:
            print(f"    {f['primitive']:12} x{f['occurrences']:<4} "
                  f"[{f['class']}]  {f['note']}")
    print("\n" + line)
    vuln = sum(1 for f in cert_findings if f["quantum_vulnerable"])
    qcode = sum(1 for f in code_findings if f["class"] == "quantum-vulnerable")
    print(f"Summary: {len(cert_findings)} certificate(s) scanned, {vuln} quantum-vulnerable; "
          f"{qcode} quantum-vulnerable primitive(s) in code.")
    print(line)


def write_cbom(cert_findings, code_findings, path):
    """Emit a CycloneDX-style cryptographic bill of materials."""
    components = []
    for f in cert_findings:
        components.append({
            "type": "cryptographic-asset",
            "name": f["key_detail"],
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "algorithmProperties": {
                    "primitive": "pke/signature",
                    "parameterSetIdentifier": str(f["key_bits"]),
                    "quantumVulnerable": f["quantum_vulnerable"],
                },
                "oid": f["signature"],
            },
            "evidence": {"source": f["source"], "subject": f["subject"]},
            "properties": [
                {"name": "risk_score", "value": str(f["risk_score"])},
                {"name": "nist_replacement", "value": f["nist_replacement"]},
            ],
        })
    for f in code_findings:
        components.append({
            "type": "cryptographic-asset",
            "name": f["primitive"],
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {"quantumVulnerable": f["class"] == "quantum-vulnerable"},
            },
            "properties": [
                {"name": "occurrences", "value": str(f["occurrences"])},
                {"name": "class", "value": f["class"]},
            ],
        })
    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "tools": [{"name": "PQCScan", "version": "1.0"}],
        },
        "components": components,
    }
    with open(path, "w") as fh:
        json.dump(cbom, fh, indent=2)
    return path


def write_html(cert_findings, code_findings, path):
    rows = ""
    for f in sorted(cert_findings, key=lambda x: -x["risk_score"]):
        colour = "#c0392b" if f["quantum_vulnerable"] else "#27ae60"
        rows += (f"<tr><td>{f['source']}</td><td>{f['key_detail']}</td>"
                 f"<td>{f['signature']}</td><td>{f['tls_version']}</td>"
                 f"<td style='color:{colour};font-weight:600'>{f['risk_score']}/100</td>"
                 f"<td>{f['nist_replacement']}</td></tr>")
    code_rows = "".join(
        f"<tr><td>{f['primitive']}</td><td>{f['occurrences']}</td><td>{f['class']}</td></tr>"
        for f in code_findings)
    vuln = sum(1 for f in cert_findings if f["quantum_vulnerable"])
    html = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>PQCScan report</title>
<style>
body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem;color:#222}}
h1{{font-size:1.4rem}} h2{{font-size:1.05rem;margin-top:1.6rem}}
table{{border-collapse:collapse;width:100%;margin-top:.5rem;font-size:.86rem}}
th,td{{border:1px solid #ddd;padding:.45rem .6rem;text-align:left}}
th{{background:#f5f5f7}} .kpi{{display:inline-block;background:#f5f5f7;border-radius:8px;
padding:.7rem 1.1rem;margin-right:.8rem}} .kpi b{{font-size:1.5rem;display:block}}
</style></head><body>
<h1>PQCScan - cryptographic inventory and quantum-risk report</h1>
<div class="kpi"><b>{len(cert_findings)}</b>certificates scanned</div>
<div class="kpi"><b style="color:#c0392b">{vuln}</b>quantum-vulnerable</div>
<div class="kpi"><b>{len(code_findings)}</b>code primitives flagged</div>
<h2>Certificates / TLS endpoints</h2>
<table><tr><th>Source</th><th>Public key</th><th>Signature</th><th>TLS</th>
<th>Risk</th><th>NIST replacement</th></tr>{rows}</table>
<h2>Source-code crypto usage</h2>
<table><tr><th>Primitive</th><th>Occurrences</th><th>Class</th></tr>{code_rows}</table>
<p style="color:#888;font-size:.78rem;margin-top:1.5rem">Harvest-now-decrypt-later:
data encrypted with the vulnerable algorithms above can be captured today and
decrypted once a cryptographically relevant quantum computer exists, so inventory
and migration planning start now. PQCScan classifies algorithms; it does not break them.</p>
</body></html>"""
    with open(path, "w") as fh:
        fh.write(html)
    return path


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def main():
    ap = argparse.ArgumentParser(description="Post-quantum cryptography discovery scanner")
    ap.add_argument("--hosts", nargs="*", default=[], help="host[:port] TLS endpoints to scan")
    ap.add_argument("--certs", nargs="*", default=[], help=".pem/.crt/.der files to parse")
    ap.add_argument("--code", help="directory to scan for crypto-primitive usage")
    ap.add_argument("--cbom", default="cbom.json", help="output CycloneDX CBOM path")
    ap.add_argument("--html", default="report.html", help="output HTML report path")
    args = ap.parse_args()

    cert_findings, code_findings = [], []

    for hostspec in args.hosts:
        host, _, port = hostspec.partition(":")
        port = int(port) if port else 443
        try:
            der, version = fetch_tls(host, port)
            cert_findings.append(analyze_certificate(der, f"{host}:{port}", version))
        except Exception as exc:  # noqa: BLE001 - report and continue
            print(f"[warn] {hostspec}: {exc}", file=sys.stderr)

    for certfile in args.certs:
        try:
            with open(certfile, "rb") as fh:
                data = fh.read()
            try:
                cert = x509.load_pem_x509_certificate(data)
                der = cert.public_bytes(__import__("cryptography.hazmat.primitives.serialization",
                                                   fromlist=["Encoding"]).Encoding.DER)
            except ValueError:
                der = data  # already DER
            cert_findings.append(analyze_certificate(der, os.path.basename(certfile)))
        except Exception as exc:  # noqa: BLE001
            print(f"[warn] {certfile}: {exc}", file=sys.stderr)

    if args.code:
        code_findings = scan_code(args.code)

    if not cert_findings and not code_findings:
        ap.error("nothing to scan: pass --hosts, --certs and/or --code")

    print_report(cert_findings, code_findings)
    cbom = write_cbom(cert_findings, code_findings, args.cbom)
    html = write_html(cert_findings, code_findings, args.html)
    print(f"\nWrote CBOM  -> {cbom}")
    print(f"Wrote HTML  -> {html}")


if __name__ == "__main__":
    main()
