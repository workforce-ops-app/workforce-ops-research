# Hand tests, inside audit (P2 and P3)

Evidence for the inside-attacker hand tests with Burp Suite Community, 2026-12-03 23:00 to 2026-12-04 04:20 UTC, on backend `d22e23f` and frontend `36e90f1`. Every test and its result: [final-audit-results.md](../final-audit-results.md).

| File | What it is |
|---|---|
| `proxy-history.redacted.xml` | Burp's Proxy > HTTP history, saved with "Save items" (266 requests). Session cookies, CSRF tokens, passwords and link tokens replaced with `<redacted>` by [`audit/redact_burp.py`](../../../audit/redact_burp.py); `Content-Length` headers still show the original sizes. Requests sent from Repeater and Intruder are not in this history; their results are in the results list and in the log exports below |
| `app-audit-events.tsv` | the company audit log (`audit_events`), everything from 2026-12-03 17:10 UTC (after the seed) |
| `app-security-events.tsv` | the company security events (`security_events`): refusals and detections from signed-in requests |
| `app-platform-security-events.tsv` | the platform security events (`platform_security_events`): signed-out traffic, including the step 2 tool runs |

The log exports come from the local database with `docker compose exec db mysql`. They hold attack excerpts as the detector stored them (at most 200 characters, never passwords, tokens or cookies).
