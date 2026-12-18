# Fintech OWASP API Security Suite

Automated **OWASP API Security Top 10 (2023)** verification suite targeting a local SQLite-backed financial REST API (`ThreadingHTTPServer`), covering authentication hardening, BOLA/IDOR controls, mass assignment, rate limiting, SQL injection parameterization, and idempotency replay protection.

## Covered OWASP API Security Controls

| OWASP Category | Security Control Verified | Expected HTTP Outcome |
|---|---|---|
| **API1:2023** BOLA / IDOR | Cross-account `/balance` and `/transfers` isolation | `403 Forbidden` |
| **API2:2023** Broken Auth | Reject `alg:none`, tampered signatures, and expired JWTs | `401 Unauthorized` |
| **API3:2023** Mass Assignment / PII | Allowlist request fields (`role`/`balance` rejected); strip internal KYC fields | `400 Bad Request` |
| **API4:2023** Rate Limiting | Sliding-window request throttling per subscriber (`Retry-After`) | `429 Too Many Requests` |
| **API8:2023** Misconfig & Replay | `Idempotency-Key` deduplication, SQLi parameterization, `nosniff`/`no-store` headers | `200` cached replay / `404` SQLi |

## Quick Start

```bash
python -m unittest discover -s tests -v
```

## Author
**Tufel Ali Qureshi** — Financial Services SDET · Microsoft Security Fundamentals  
GitHub: https://github.com/TufelAli
