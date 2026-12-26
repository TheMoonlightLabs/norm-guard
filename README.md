# norm-guard

AI Safety & Governance Auditing Worker + Interactive Console.

## Endpoints
- `GET /health` — Service health & version (`1.0.0`)
- `GET /openapi.json` — OpenAPI 3.1.0 specification
- `GET /api/rules` — Active safety & governance audit rules
- `POST /api/audit/policy` — Audit policy/prompt text for injection, unbounded autonomy, missing due-process, and secret exposure
- `POST /api/audit/attestations` — Audit attestation graphs for reciprocal back-scratching and concentration risk

## Tests
```bash
node --test test/worker.test.js
```
