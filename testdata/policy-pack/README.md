# Policy pack — SCA & export control

A curated set of policies covering common SCA (license, cryptography, known-bad
components, maintenance) and export-control review needs. Every policy is
expressed entirely with the engine's catalogs — no extensions required.

## What's in the pack

| # | ID | Severity | Catches |
|---|---|---|---|
| 01 | `POL-LIC-INCOMPAT` | FAIL | Component licenses incompatible with the project license (OSADL matrix). |
| 02 | `POL-LIC-NO-GPL` | FAIL | Any GPL / AGPL component. |
| 03 | `POL-LIC-WEAK-COPYLEFT` | WARN | LGPL / MPL components — surfaced for legal review. |
| 04 | `POL-LIC-COMMERCIAL-BAN` | FAIL | Source-available / commercial licenses (SSPL, BUSL, Elastic-2.0, …). |
| 05 | `POL-LIC-PROD-ONLY` | FAIL | Same OSADL check as #01, but only on projects tagged `production` (demonstrates `match`). |
| 06 | `POL-CRYP-NO-MD5` | FAIL | Components advertising MD5. |
| 07 | `POL-CRYP-NO-SHA1` | FAIL | Components advertising SHA-1. |
| 08 | `POL-CRYP-NO-INSECURE` | FAIL | NIST-deprecated algorithms (MD4/5, SHA-1, DES, 3DES, RC4). |
| 09 | `POL-CRYP-WEAK-STRENGTH` | FAIL | Advertised cryptographic strength below 128 bits. |
| 10 | `POL-COMP-LOG4J-VULN` | FAIL | `log4j-core` versions 2.0–2.14.x (Log4Shell family). Uses an AND composite. |
| 11 | `POL-COMP-STALE` | WARN | Components older than 5 years. |
| 12 | `POL-EXPCTL-STRONG-CRYPTO` | INFO | Advertised strength above 256 bits — flagged for export review. |
| 13 | `POL-EXPCTL-CONTROLLED-ALGOS` | INFO | Algorithms that often trigger dual-use review (AES-256, RSA-4096, ECDSA-P521, …). |
| 14 | `POL-EXPCTL-DUAL-USE-NAMES` | INFO | Components whose name matches well-known dual-use crypto libraries (openssl, libsodium, …). |
| 15 | `POL-EXPCTL-RESTRICTED-PROJECT` | FAIL | On projects tagged `export-controlled`, any deprecated algorithm fails (stricter than the enterprise-wide WARN). |

## Catalog coverage

Between them, the 15 policies exercise every subject worth covering:

- `project.licenses`, `project.tags`
- `component.name`, `component.version`, `component.licenses`,
  `component.age`, `component.cryptography.algorithms`,
  `component.cryptography.strength`

…and every operator: `EQUALS`, `GREATER_THAN`, `LESS_THAN`, `CONTAINS_ANY`,
`ANY_INCOMPATIBLE_WITH`, `MATCHES_REGEX`, plus the `AND` composite (#10) and
the `match` expression (#05, #15).

## Quick load

With the server running on `:8080`:

```bash
for f in testdata/policy-pack/[0-9]*.json; do
  echo "POST $f"
  curl -s -o /dev/null -w '  → %{http_code}\n' \
    -X POST --data-binary @"$f" http://localhost:8080/api/v1/policies
done
```

## Try them with the sample input

`sample-input.json` is a single input crafted to exercise most of the pack at
once. The project is tagged `production` + `export-controlled` and includes:

- `log4j-core@2.14.1` (Apache, MD5, strength 64, P7Y old) — fires
  **POL-CRYP-NO-MD5**, **POL-CRYP-NO-INSECURE**, **POL-CRYP-WEAK-STRENGTH**,
  **POL-COMP-LOG4J-VULN**, **POL-COMP-STALE**, and
  **POL-EXPCTL-RESTRICTED-PROJECT**.
- `gpl-utility@1.0.0` (GPL-3.0-only) — fires **POL-LIC-NO-GPL**,
  **POL-LIC-INCOMPAT** and **POL-LIC-PROD-ONLY** (MIT × GPL-3.0 is "No" in
  the OSADL matrix).
- `openssl@3.2.0` (AES-256 / RSA-4096) — fires **POL-EXPCTL-CONTROLLED-ALGOS**
  and **POL-EXPCTL-DUAL-USE-NAMES**.
- `modern-lib@2.0.0` — clean control, fires nothing.

```bash
curl -s -X POST http://localhost:8080/api/v1/evaluate \
  --data-binary @testdata/policy-pack/sample-input.json | python3 -m json.tool
```

## Notes

- A policy's `evidence.fields` lists what to capture into each violation. The
  engine reconstructs the violation's `component` reference from those
  fields, so each policy here keeps the list minimal (the fields it actually
  reads). Inputs missing one of those fields on a given component will not
  produce a violation **for that policy** on that component.
- Severities here are starting points. Use **project overrides**
  (`POST /api/v1/overrides`) to soften (`change_severity`) or switch off
  (`disable`) any rule for a specific project without editing the policy.
