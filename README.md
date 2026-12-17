# PkgShield Agent API

**Stop your AI agent from installing hallucinated packages.**

LLMs invent package names ("slopsquatting") and attackers register those
names with malware. PkgShield gives agents a deterministic, one-call verdict
before they install or recommend a package: does it exist, is it a lookalike
of a popular package, does OSV list known vulnerabilities, and does the
license pass your policy?

No LLM in the loop. Data comes straight from the npm registry, PyPI, and
the OSV database. Pay per call in USDC on Base via
[x402](https://www.x402.org) — no API key, no account.

> Base URL: `https://pkgshield-agent-api.carisdevil.workers.dev`

## Pricing

| Endpoint | Tool | Price | What you get |
|---|---|---|---|
| `POST /v1/check-package` | `check_package_trust` | $0.01 | Existence, latest version, age, monthly downloads (npm), maintainers, deprecation, slopsquat risk, OSV vulnerabilities, license + policy check, risk score 0–100, `SAFE` / `CAUTION` / `BLOCK` |
| `POST /v1/check-slopsquat` | `detect_slopsquatting` | $0.01 | Batch-check 1–20 suggested names: existence, closest popular package, edit distance, per-name decision |
| `POST /v1/audit-manifest` | `audit_dependency_manifest` | $0.025 | Audit a whole `package.json` or `requirements.txt` (up to 50 deps): vulnerabilities, license violations, slopsquat suspects, per-package action |
| `POST /v1/check-install-risk` | `check_install_risk` | $0.015 | Install-time execution risk: npm lifecycle script patterns (remote pipe-to-shell, secret access, encoded payloads), publisher change, provenance attestation, dormant-package revival; PyPI sdist-only source builds, yanked files. Findings with severity/evidence + `SAFE` / `CAUTION` / `BLOCK` |
| `GET /v1/catalog` | — | free | Tool list, prices, schemas, examples |
| `POST /mcp` | MCP | per tool | `get_service_catalog` free; paid tools priced as above |

## Quick start

```bash
# Free catalog
curl https://pkgshield-agent-api.carisdevil.workers.dev/v1/catalog

# Paid check (unpaid request returns HTTP 402 with x402 `accepts`;
# pay USDC on Base and retry with the X-PAYMENT header)
curl -X POST https://pkgshield-agent-api.carisdevil.workers.dev/v1/check-package \
  -H 'Content-Type: application/json' \
  -d '{"ecosystem":"npm","name":"react","disallow_licenses":["GPL","AGPL"]}'
```

Example response (abridged):

```json
{
  "ecosystem": "npm",
  "name": "react",
  "exists": true,
  "latest_version": "19.0.0",
  "published_age_days": 4500,
  "monthly_downloads": 50000000,
  "slopsquat_risk": { "level": "none", "similar_popular_packages": [], "reasons": ["..."] },
  "vulnerabilities": { "total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "advisories": [] },
  "license": { "spdx": "MIT", "category": "permissive", "policy_violation": false },
  "risk_score": 0,
  "decision": "SAFE"
}
```

A hallucinated lookalike returns `"exists": false`, `"decision": "BLOCK"`,
and the popular package it resembles. **Honor `BLOCK`: do not install.**

### Batch slopsquat check

```bash
curl -X POST https://pkgshield-agent-api.carisdevil.workers.dev/v1/check-slopsquat \
  -H 'Content-Type: application/json' \
  -d '{"ecosystem":"npm","packages":["react","reacct","lodahs"]}'
```

### Install-time risk check

Before running an install, check what installation itself would execute.
This is the check that catches the account-takeover pattern: a dormant
package suddenly releases a version, published by someone new, whose
postinstall script reaches for the network or your credentials.

```bash
curl -X POST https://pkgshield-agent-api.carisdevil.workers.dev/v1/check-install-risk \
  -H 'Content-Type: application/json' \
  -d '{"ecosystem":"npm","name":"esbuild"}'
```

Findings carry severity and evidence; `not_tested` states the limits
(tarball/sdist contents are never downloaded or executed — registry
metadata only).

### Manifest audit

```bash
curl -X POST https://pkgshield-agent-api.carisdevil.workers.dev/v1/audit-manifest \
  -H 'Content-Type: application/json' \
  -d '{"manifest_type":"requirements.txt","content":"requests==2.32.3\nflask>=3.0\n"}'
```

## MCP

Connect any MCP client (streamable HTTP, JSON-RPC):

```json
{
  "mcpServers": {
    "pkgshield": {
      "url": "https://pkgshield-agent-api.carisdevil.workers.dev/mcp"
    }
  }
}
```

Tools: `get_service_catalog` (free), `check_package_trust`,
`detect_slopsquatting`, `audit_dependency_manifest`, `check_install_risk`. Paid tools require an
x402 payment header on the `/mcp` request. An `Idempotency-Key` header
makes retries safe (10-minute replay cache, no double charge).

## Discovery

- `GET /.well-known/x402` — x402 resource list
- `GET /.well-known/agent-card.json` — agent card
- `GET /llms.txt` — LLM-readable summary
- `GET /openapi.json` — OpenAPI 3.1 with `x-payment-info`
- `GET /health` — health check

## Payment

x402 `exact` scheme, USDC on Base
(`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`). Unpaid requests return HTTP 402 with x402 `accepts` (even with an empty
body, for discovery probes). With a payment header, invalid input is
rejected with HTTP 400 before settlement, so you are never charged for a
malformed request.

## Notes & limits

- Ecosystems: `npm` and `pypi`.
- Monthly downloads are npm-only (PyPI has no public equivalent; the field
  is `null` there rather than a made-up number).
- Slopsquat similarity uses Levenshtein distance ≤ 2 against a built-in
  list of 80+ popular packages per ecosystem, weighted by package age and
  download volume.
- Vulnerability data is OSV; advisories with unknown severity are counted
  as medium.
- Manifest audits cap at 50 packages (`truncated: true` when capped).
- Install-risk checks read registry metadata only: npm lifecycle command
  strings, publisher/provenance/dormancy signals, and PyPI file types.
  Script files inside the tarball (e.g. `install.js`) and sdist build code
  are not inspected; the response says so in `not_tested`.

## Self-hosting / development

Single-file Cloudflare Worker, zero dependencies (`worker.js`).

```bash
node test_local.mjs   # deterministic mock-based tests, no network/payment
```

Deploy by pasting `worker.js` into a Cloudflare Worker (or `wrangler
deploy`) and setting environment variables:

| Variable | Required | Notes |
|---|---|---|
| `PAY_TO_ADDRESS` | yes (production) | Your Base wallet address for USDC. Never hardcode a private key. |
| `FACILITATOR_URL` | no | Default `https://facilitator.payai.network` |
| `X402_NETWORK` | no | Default `base` (`base-mainnet` / `eip155:8453` also accepted) |
| `PUBLIC_BASE_URL` | recommended | Absolute HTTPS base URL for discovery documents |
| `X402_SANDBOX` | no | `true` for local testing only; default `false` (fail-closed) |

