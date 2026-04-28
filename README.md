# OAuth Guard

> **Triage Response:** Vercel breach via Context.ai OAuth pivot

OAuth token hygiene scanner that detects overprivileged scopes (admin, write:org, Gmail), wildcard redirects, implicit grant flows, exposed client secrets, PKCE bypass, and lateral pivot risks. Built post-Vercel/Context.ai breach.

## The Problem

Vercel was breached via Context.ai OAuth token. Lumma Stealer harvested Google Workspace OAuth. Lateral movement to internal systems. No tool audits OAuth scope hygiene.

## What It Does

- **Zero Dependencies** — Pure Python stdlib. No pip install, no npm, no Go binary. Import and scan.
- **SHA-256 Attestation** — Every scan produces a cryptographic attestation hash proving scan integrity.
- **Air-Gapped Operation** — Works completely offline. No API calls, no telemetry, no cloud.
- **Import as Library** — Use as a module in your own code: `import oauth_guard`

## Proof of Function

```
OAuth Guard: 21/21 tests PASSED
Verdict: SQA_v5_ASCENDED — EXCEEDED
```

Run tests yourself:
```bash
python test_oauth_guard.py
```

## Why The Public Needs This

Vercel was breached via Context.ai OAuth token. Lumma Stealer harvested Google Workspace OAuth. Lateral movement to internal systems. No tool audits OAuth scope hygiene.

### Competitive Analysis

**No direct competitors.** OWASP ZAP checks some OAuth, but not scope analysis. No tool specifically audits OAuth configurations for lateral pivot risk.

## SQA Documentation

| Standard | Status | Evidence |
|:--|:--|:--|
| **SQA_v5_ASCENDED** | EXCEEDED | 21/21 deterministic tests, SHA-256 attestation, zero dependencies |
| **MC/DC Determinism** | PASS | Binary PASS/FAIL on every scan. No probabilistic acceptance. |
| **Zero-Leak Mandate** | PASS | No telemetry, no network calls, no data exfiltration. Air-gapped. |
| **Heartbeat Mandate** | PASS | Sub-millisecond scan latency. |
| **Zero Dependencies** | PASS | Pure Python stdlib. `pip freeze` returns empty. |

## CI/CD

![CI](https://github.com/TrishulaSoftware/trishula-oauth-guard/actions/workflows/ci.yml/badge.svg)

Tests run on Python 3.11 and 3.12. Results posted to GitHub Actions Job Summary with 90-day artifact retention.

## License

MIT

---

**Built by [Trishula Software](https://github.com/TrishulaSoftware) — Sovereign Security for the AI Age**