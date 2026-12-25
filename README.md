# jwtinspect

Decode a JSON Web Token and flag the weak configuration an attacker would try first. Python standard library only.

## What it does

Decodes the header and payload (base64url, no signature verification) and reports findings by severity:

- `alg: none`, an empty signature segment
- symmetric `HS*` algorithms, the setup for alg-confusion attacks against services that also publish an RSA key
- `jku` / `x5u` / `jwk` headers, which can make a verifier fetch an attacker-controlled key
- `kid` values containing path characters (`../../etc/passwd`) or query characters
- missing `exp`, expired tokens, tokens that live for months
- missing `iss` and `aud`, so a token minted by another system is accepted
- sensitive claims (`password`, `ssn`, `card_number`, ...) sitting in a payload anyone can read
- `role: admin` style privilege claims

Exits with a `WEAK` or `ACCEPTABLE` verdict, and `--json` returns the same report as data.

## Requirements

Python 3.8 or newer. No third-party packages.

```bash
git clone https://github.com/Abdullahmamdouh17/jwtinspect.git
cd jwtinspect
python3 jwtinspect.py --help
```

## Usage

```bash
python3 jwtinspect.py -t eyJhbGciOiJIUzI1NiJ9...
cat token.txt | python3 jwtinspect.py -
python3 jwtinspect.py -t "$TOKEN" --json | jq '.findings[] | select(.severity=="high")'
```

## Example run

Real output for a deliberately weak test token (HS256, path-traversal `kid`, no `exp`, `role: admin`, a password in the payload), 25 December 2026:

```console
$ python3 jwtinspect.py -t "$(cat /tmp/weak.jwt)"
HEADER
{
  "alg": "HS256",
  "typ": "JWT",
  "kid": "../../../../dev/null"
}

PAYLOAD
{
  "sub": "1042",
  "name": "test user",
  "role": "admin",
  "password": "hunter2",
  "iat": 1766700000
}

Signature present: True

FINDINGS
  [HIGH    ] unsafe kid: kid '../../../../dev/null' contains path or query characters; often used for path traversal or SQL injection.
  [HIGH    ] kid looks like a path: kid '../../../../dev/null' may be used to load a key file from disk.
  [HIGH    ] no exp claim: Token never expires; a stolen token is valid forever.
  [HIGH    ] sensitive data in payload: JWT payloads are readable by anyone: password='hunter2'
  [MEDIUM  ] symmetric algorithm (HS256): HS* means the signing secret is shared with every verifier; if the service also publishes an RSA key, alg-confusion to HS256 is the classic attack.
  [MEDIUM  ] no iss claim: Without an issuer check a token minted by another system can be replayed here.
  [MEDIUM  ] no aud claim: Without an audience check a token for another service is accepted here.
  [MEDIUM  ] privilege in claims: role='admin' is trusted by the app if it does not re-check server side.

Verdict: WEAK
```

## How it works

Splits on `.`, base64url-decodes header and payload with padding restored, walks the claims tree, and applies the checks above. It never verifies a signature: that needs the issuer's key, and this tool is for inspecting what a token claims and how it is configured.

## Limits

No signature verification by design. A token can pass every check here and still be forgeable if the verifier is broken.

## Legal

Use it on tokens you issued or were given for testing. Decoding someone else's token you obtained without permission is a different problem entirely.

## Licence

MIT, see [LICENSE](LICENSE).
