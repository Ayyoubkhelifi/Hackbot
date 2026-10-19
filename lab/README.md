# Lab — isolated targets only. Never point at real bounty programs from here.

## Run
docker compose --profile lab up juice
# Juice Shop -> http://localhost:3000

docker compose --profile lab up crapi
# crAPI -> http://localhost:8888

## Suggested fixed eval set (map to vuln_classes tiers)
- Tier 1: IDOR on /api/orders/{id} (two accounts), reflected XSS search, error-SQLi login
- Tier 2: JWT alg tamper, open redirect ?to=, path traversal /ftp/, SSRF profile image URL
- Tier 3: verbose headers / misconfig checklist

Save sanitized excerpts (never raw session cookies) into lab/fixtures/ for adapter tests.
