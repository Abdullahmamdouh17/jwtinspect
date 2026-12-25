#!/usr/bin/env python3
"""
jwtinspect - decode a JSON Web Token and flag weak configuration.

Decodes header and payload (base64url, no signature verification) and runs a
set of checks an attacker would run first: alg=none, symmetric HS* on a
public-key deployment, missing or endless expiry, missing issuer/audience,
injectable key ids, remote key URLs, and sensitive data in the claims.

No third-party dependencies: Python 3.8+ standard library only.
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
import time

SENSITIVE = ("password", "passwd", "secret", "api_key", "apikey", "ssn", "credit_card",
             "card_number", "cvv", "private_key", "token", "pin")

RISKY_KID = set("\"'/\\<>&;|` ")


def b64url_decode(part: str) -> bytes:
    padding = "=" * (-len(part) % 4)
    return base64.urlsafe_b64decode(part + padding)


def decode_part(part: str) -> dict:
    return json.loads(b64url_decode(part).decode("utf-8", "replace"))


def walk_claims(obj, path="") -> list[tuple[str, object]]:
    out = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            out.extend(walk_claims(value, f"{path}.{key}" if path else key))
    elif isinstance(obj, list):
        for i, value in enumerate(obj):
            out.extend(walk_claims(value, f"{path}[{i}]"))
    else:
        out.append((path, obj))
    return out


def inspect(token: str, now: int | None = None) -> dict:
    now = now or int(time.time())
    parts = token.strip().split(".")
    findings: list[dict] = []

    def flag(severity: str, title: str, detail: str) -> None:
        findings.append({"severity": severity, "title": title, "detail": detail})

    if len(parts) < 2:
        raise ValueError("not a JWT: expected at least header.payload")

    header = decode_part(parts[0])
    payload = decode_part(parts[1])
    signed = len(parts) == 3 and parts[2] != ""

    alg = str(header.get("alg", "")).lower()
    if alg == "none":
        flag("critical", "alg=none", "Token declares no signature algorithm; any payload is accepted by a naive verifier.")
    elif alg.startswith("hs"):
        flag("medium", f"symmetric algorithm ({header.get('alg')})",
             "HS* means the signing secret is shared with every verifier; if the service also publishes an RSA key, "
             "alg-confusion to HS256 is the classic attack.")
    elif alg.startswith("rs") or alg.startswith("es") or alg.startswith("ps"):
        flag("info", f"asymmetric algorithm ({header.get('alg')})", "Normal choice for tokens verified by multiple services.")

    if not signed:
        flag("critical", "unsigned token", "The signature segment is empty.")

    for hdr in ("jku", "x5u", "jwk"):
        if hdr in header:
            flag("high", f"header {hdr} present",
                 f"Verifier may fetch keys from {header[hdr]!r}; an attacker-controlled value is SSRF or key injection.")

    kid = header.get("kid")
    if isinstance(kid, str):
        if RISKY_KID & set(kid):
            flag("high", "unsafe kid", f"kid {kid!r} contains path or query characters; often used for path traversal or SQL injection.")
        if kid.startswith("../") or "/" in kid:
            flag("high", "kid looks like a path", f"kid {kid!r} may be used to load a key file from disk.")

    exp = payload.get("exp")
    if exp is None:
        flag("high", "no exp claim", "Token never expires; a stolen token is valid forever.")
    elif isinstance(exp, (int, float)):
        if exp < now:
            flag("info", "expired", f"exp was {int((now - exp) / 60)} minutes ago.")
        elif exp - now > 60 * 60 * 24 * 30:
            flag("medium", "long lifetime", f"Token stays valid for {(exp - now) / 86400:.0f} days; shorten it and use refresh tokens.")
    if "iat" not in payload:
        flag("low", "no iat claim", "Issue time missing, so age and revocation windows cannot be judged.")
    if "nbf" in payload and isinstance(payload["nbf"], (int, float)) and payload["nbf"] > now:
        flag("low", "not yet valid", "nbf is in the future; check clock skew between issuer and verifier.")

    if "iss" not in payload:
        flag("medium", "no iss claim", "Without an issuer check a token minted by another system can be replayed here.")
    if "aud" not in payload:
        flag("medium", "no aud claim", "Without an audience check a token for another service is accepted here.")

    claims = walk_claims(payload)
    hits = [(p, v) for p, v in claims if any(s in p.lower() for s in SENSITIVE)]
    if hits:
        listed = ", ".join(f"{p}={v!r}" for p, v in hits[:5])
        flag("high", "sensitive data in payload", f"JWT payloads are readable by anyone: {listed}")
    if str(payload.get("role", "")).lower() in ("admin", "administrator", "root"):
        flag("medium", "privilege in claims", f"role={payload.get('role')!r} is trusted by the app if it does not re-check server side.")

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: order.get(f["severity"], 9))
    verdict = "weak" if any(f["severity"] in ("critical", "high") for f in findings) else "acceptable"
    return {"header": header, "payload": payload, "signed": signed, "findings": findings, "verdict": verdict}


def main() -> int:
    parser = argparse.ArgumentParser(description="Decode a JWT and flag weak configuration.")
    parser.add_argument("-t", "--token", help="the JWT (or pass it on stdin with -)")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    parser.add_argument("--quiet", action="store_true", help="only print the findings")
    args = parser.parse_args()

    token = args.token if args.token and args.token != "-" else sys.stdin.read().strip()
    if not token:
        parser.error("no token given")

    report = inspect(token)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    if not args.quiet:
        print("HEADER")
        print(json.dumps(report["header"], indent=2))
        print("\nPAYLOAD")
        print(json.dumps(report["payload"], indent=2))
        print(f"\nSignature present: {report['signed']}")
        print("\nFINDINGS")
    if not report["findings"]:
        print("  none")
    for f in report["findings"]:
        print(f"  [{f['severity'].upper():<8}] {f['title']}: {f['detail']}")
    print(f"\nVerdict: {report['verdict'].upper()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
